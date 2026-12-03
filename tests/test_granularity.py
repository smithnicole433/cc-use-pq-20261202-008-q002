"""按口径版本的证据粒度批准、互认范围和撤回的端到端回归。"""

from copy import deepcopy

from fixture import Bench
from trustledger.store import Store
from trustledger.values import Fault, hash_of


COARSE = {
    "family": "granularity", "revision": 1, "label": "笼统对端校验",
    "controls": [{"code": "trust", "field": "peer-trust", "values": ["verified"]}],
    "scenarios": [{"code": "s01", "label": "首次握手", "controls": ["trust"]}],
}


def fine(*, chain=True, name=True):
    requires = []
    if chain:
        requires.append({"field": "chain", "values": ["verified"]})
    if name:
        requires.append({"field": "service-name", "values": ["matched"]})
    return {
        "family": "granularity", "revision": 2, "label": "细分对端校验",
        "controls": [{"code": "trust", "field": "peer-trust", "values": ["verified"], "requires": requires}],
        "scenarios": [{"code": "s01", "label": "首次握手", "controls": ["trust"]}],
    }


MAPPING = [
    {"from": "peer-trust", "to": "chain",
     "values": {"verified": "verified", "unverified": "unverified", "not-checked": "not-checked"}},
    {"from": "peer-trust", "to": "service-name",
     "values": {"verified": "matched", "unverified": "unmatched", "not-checked": "not-checked"}},
]


class GranularityTests(Bench):
    def publish(self, lab, code):
        self.ask(lab + "-auditor", "freeze-profile", {"profile": code, "document": COARSE})

    def publish_fine(self, lab, code):
        self.ask(lab + "-auditor", "freeze-profile", {"profile": code, "document": fine()})

    def run_with(self, lab, profile, code, client, server):
        self.start_run(lab, profile, code)
        row = self.run_row(code)
        for side, facts in (("client", client), ("server", server)):
            actor = lab + "-" + side
            self.ask(actor, "submit-segment", self.packet(code, actor, side, row, facts, 1, "0" * 64))
            end = {"format": 1, "run": code, "sensor": actor, "side": side, "epoch": row[side + "_epoch"],
                   "challenge": row["challenge"], "sequence": 2, "previous": self.head(code, side),
                   "final": self.now}
            self.ask(actor, "submit-segment", {"body": end, "proof": self.proof(actor, end)})
        return self.ask(lab + "-operator", "freeze-run", {"run": code})

    def packet(self, run, actor, side, row, facts, sequence, previous):
        item = self.observation("east") | {"facts": facts}
        body = {"format": 1, "run": run, "sensor": actor, "side": side, "epoch": row[side + "_epoch"],
                "challenge": row["challenge"], "sequence": sequence, "previous": previous,
                "observation": item}
        return {"body": body, "proof": self.proof(actor, body)}

    def proof(self, actor, body):
        from trustledger.values import mac
        return mac(self.keys[actor], body, "segment")

    def head(self, run, side):
        from trustledger.values import hash_of
        with self.db.transaction() as db:
            return db.execute("SELECT head FROM streams WHERE run=? AND side=?", (run, side)).fetchone()[0]

    def statement(self, lab, result):
        return self.ask(lab + "-auditor", "issue-statement",
                        {"run": result["run"], "findings_digest": hash_of(result["findings"])})

    def propose(self, code="align-one", case="s01", own="east-granule-1", partner="west-granule-2", mapping=MAPPING):
        return self.ask("east-auditor", "propose-alignment", {
            "alignment": code, "own_profile": own, "partner_profile": partner, "case": case,
            "own_control": "trust", "partner_control": "trust", "mapping": mapping,
            "basis": "已审阅的对应表", "expires": self.now + 300})

    def approve(self, proposal, code="align-one"):
        return self.ask("west-auditor", "decide-alignment", {
            "alignment": code, "digest": hash_of(proposal["proposal"]), "decision": "approve"})

    def setUp(self):
        super().setUp()
        self.publish("east", "east-granule-1")
        self.publish_fine("west", "west-granule-2")

    def test_same_coarse_result_stays_pending_until_required_observation_arrives(self):
        incomplete = self.run_with("east", "east-granule-1", "run-thin",
                                   {"peer-trust": "verified"}, {"version": "tls13"})
        self.assertEqual(incomplete["summary"]["result"], "conforming")
        thin = self.statement("east", incomplete)
        self.assertEqual(thin["statement"]["checks"][0]["state"], "pass")

        partial = self.run_with("west", "west-granule-2", "run-partial",
                                {"chain": "verified"}, {"version": "tls13"})
        self.equal(partial["summary"], {"pass": 0, "fail": 0, "undetermined": 1, "result": "inconclusive"})
        self.assertEqual(partial["findings"][0]["controls"][0]["reason"], "missing_observation")
        self.assertEqual(partial["findings"][0]["controls"][0]["missing"], ["service-name"])

        whole = self.run_with("west", "west-granule-2", "run-whole",
                              {"chain": "verified", "service-name": "matched"}, {"version": "tls13"})
        self.equal(whole["summary"], {"pass": 1, "fail": 0, "undetermined": 0, "result": "conforming"})
        self.equal(whole["findings"][0]["controls"][0]["observations"],
                   [{"field": "chain", "value": "verified"},
                    {"field": "service-name", "value": "matched"}])

    def equal(self, actual, expected):
        self.assertEqual(actual, expected)

    def test_unaligned_names_are_not_silently_merged_by_label(self):
        result = self.run_with("east", "east-granule-1", "run-coarse",
                               {"peer-trust": "verified"}, {"version": "tls13"})
        other = self.run_with("west", "west-granule-2", "run-fine",
                              {"chain": "verified", "service-name": "matched"}, {"version": "tls13"})
        left, right = self.statement("east", result), self.statement("west", other)
        candidate = self.ask("east-auditor", "compare", {"left": left, "right": right})
        self.equal(candidate["totals"], {"granularity_gap": 1})
        self.assertFalse(candidate["equivalent"])
        self.expect_error("comparable", self.ask, "east-auditor", "offer-recognition",
                          {"recognition": "too-early", "own": left, "partner": right, "expires": self.now + 90})

    def test_alignment_turns_granularity_gap_into_shared_scope_and_is_verifiable(self):
        result = self.run_with("east", "east-granule-1", "run-coarse",
                               {"peer-trust": "verified"}, {"version": "tls13"})
        other = self.run_with("west", "west-granule-2", "run-fine",
                              {"chain": "verified", "service-name": "matched"}, {"version": "tls13"})
        left, right = self.statement("east", result), self.statement("west", other)
        proposal = self.propose()
        self.assertEqual(proposal["state"], "offered")
        self.assertEqual(proposal["fine_side"], "right")
        self.expect_error("alignment_changed", self.ask, "west-auditor", "decide-alignment",
                          {"alignment": "align-one", "digest": hash_of({}), "decision": "approve"})
        approved = self.approve(proposal)
        checked = self.desk.verify(approved["approval"], "alignment")
        self.assertTrue(checked["valid"])
        self.assertTrue(checked["active"])
        joined = self.ask("east-auditor", "compare", {"left": left, "right": right})
        self.equal(joined["totals"], {"agreed": 1})
        self.assertEqual(joined["checks"][0]["via_alignment"], "align-one")
        offer = self.ask("east-auditor", "offer-recognition", {
            "recognition": "granular-rec", "own": left, "partner": right, "expires": self.now + 200})
        accepted = self.ask("west-auditor", "decide-recognition", {
            "recognition": "granular-rec", "comparison": offer["comparison_hash"], "decision": "accept",
            "scope": [{"case": "s01", "control": "trust"}]})
        receipt = self.desk.verify(accepted["signed"], "recognition")
        self.assertTrue(receipt["eligible"])
        self.equal(receipt["scope"], [{"case": "s01", "control": "trust"}])
        self.assertTrue(self.desk.check()["ok"])

    def test_lossy_mapping_cannot_stand_in_for_a_missing_observation(self):
        self.expect_error("missing_observation", self.propose, "lossy-one", "s01",
                          "east-granule-1", "west-granule-2",
                          [{"from": "peer-trust", "to": "chain", "values": {"verified": "verified"}}])
        self.expect_error("alignment_granularity", self.propose, "same-rule", "s01",
                          "east-granule-1", "east-granule-1", MAPPING)
        self.expect_error("alignment_scope", self.ask, "west-auditor", "propose-alignment", {
            "alignment": "foreign", "own_profile": "east-granule-1", "partner_profile": "west-granule-2",
            "case": "s01", "own_control": "trust", "partner_control": "trust", "mapping": MAPPING,
            "basis": "越权发起", "expires": self.now + 100})
        self.assertTrue(self.desk.check()["ok"])

    def test_withdrawing_alignment_revokes_only_the_supported_scope(self):
        result = self.run_with("east", "east-granule-1", "run-coarse",
                               {"peer-trust": "verified"}, {"version": "tls13"})
        other = self.run_with("west", "west-granule-2", "run-fine",
                              {"chain": "verified", "service-name": "matched"}, {"version": "tls13"})
        left, right = self.statement("east", result), self.statement("west", other)
        approved = self.approve(self.propose())
        offer = self.ask("east-auditor", "offer-recognition", {
            "recognition": "rec-through-alignment", "own": left, "partner": right, "expires": self.now + 200})
        receipt = self.ask("west-auditor", "decide-recognition", {
            "recognition": "rec-through-alignment", "comparison": offer["comparison_hash"],
            "decision": "accept", "scope": [{"case": "s01", "control": "trust"}]})["signed"]
        self.assertTrue(self.desk.verify(receipt, "recognition")["eligible"])
        self.ask("east-auditor", "withdraw-alignment", {"alignment": "align-one", "reason": "发现语义差异"})
        after = self.desk.verify(receipt, "recognition")
        self.assertTrue(after["valid"])
        self.assertFalse(after["eligible"])
        self.equal(after["retired_alignments"], ["align-one"])
        self.assertTrue(self.desk.check()["ok"])

        # 直接一致、不依赖任何转换的其他结果仍可办理另一个互认。
        identical = self.run_with("east", "east-granule-1", "run-coarse-2",
                                  {"peer-trust": "verified"}, {"version": "tls13"})
        peer = self.run_with("west", "east-granule-1", "run-coarse-3",
                             {"peer-trust": "verified"}, {"version": "tls13"})
        plain_left, plain_right = self.statement("east", identical), self.statement("west", peer)
        plain = self.ask("east-auditor", "compare", {"left": plain_left, "right": plain_right})
        self.equal(plain["totals"], {"agreed": 1})
        second = self.ask("east-auditor", "offer-recognition", {
            "recognition": "rec-direct", "own": plain_left, "partner": plain_right, "expires": self.now + 200})
        direct = self.ask("west-auditor", "decide-recognition", {
            "recognition": "rec-direct", "comparison": second["comparison_hash"], "decision": "accept",
            "scope": [{"case": "s01", "control": "trust"}]})["signed"]
        self.assertTrue(self.desk.verify(direct, "recognition")["eligible"])
        self.assertTrue(self.desk.check()["ok"])

    def test_previous_ledger_upgrades_and_keeps_approved_conclusions_verifiable(self):
        result = self.run_with("east", "east-granule-1", "run-one",
                               {"peer-trust": "verified"}, {"version": "tls13"})
        signed = self.statement("east", result)
        with self.db.transaction(write=True) as db:
            db.execute("DROP TABLE checks")
            db.execute("DROP TABLE alignments")
            db.execute("PRAGMA user_version=1")
        Store(self.db.path).initialise()
        with self.db.transaction() as db:
            rows = db.execute("SELECT run,case_name,control FROM checks").fetchall()
        self.equal([tuple(row) for row in rows], [("run-one", "s01", "trust")])
        self.assertTrue(self.desk.verify(signed)["valid"])
        self.assertTrue(self.desk.check()["ok"])

    def test_tampered_mapping_or_scope_is_reported_by_inspection(self):
        self.run_with("east", "east-granule-1", "run-one", {"peer-trust": "verified"}, {"version": "tls13"})
        self.run_with("west", "west-granule-2", "run-two", {"chain": "verified", "service-name": "matched"},
                      {"version": "tls13"})
        self.approve(self.propose())
        self.assertTrue(self.desk.check()["ok"])
        with self.db.transaction(write=True) as db:
            db.execute("UPDATE alignments SET mapping=? WHERE code='align-one'", (b"[]",))
        checked = self.desk.check()
        self.assertFalse(checked["ok"])
        self.assertIn("mapping", {item["cause"] for item in checked["findings"]})

    def test_later_decision_cannot_rely_on_withdrawn_alignment(self):
        result = self.run_with("east", "east-granule-1", "run-coarse",
                               {"peer-trust": "verified"}, {"version": "tls13"})
        other = self.run_with("west", "west-granule-2", "run-fine",
                              {"chain": "verified", "service-name": "matched"}, {"version": "tls13"})
        left, right = self.statement("east", result), self.statement("west", other)
        self.approve(self.propose())
        offer = self.ask("east-auditor", "offer-recognition", {
            "recognition": "stale", "own": left, "partner": right, "expires": self.now + 200})
        self.ask("east-auditor", "withdraw-alignment", {"alignment": "align-one", "reason": "语义复核"})
        self.expect_error("alignment_withdrawn", self.ask, "west-auditor", "decide-recognition",
                          {"recognition": "stale", "comparison": offer["comparison_hash"],
                           "decision": "accept", "scope": [{"case": "s01", "control": "trust"}]})
        self.assertTrue(self.desk.check()["ok"])

    def test_new_profile_version_keeps_prior_approval_bound_to_its_own_version(self):
        later = fine(chain=True, name=False) | {"revision": 3, "label": "再版口径"}
        self.ask("west-auditor", "freeze-profile", {"profile": "west-granule-3", "document": later})
        applied = self.approve(self.propose())
        payload = deepcopy(applied["approval"])
        self.assertEqual(payload["receipt"]["partner_profile"], "west-granule-2")
        delta = self.ask("east-operator", "profile-delta",
                         {"left_profile": "west-granule-2", "right_profile": "west-granule-3"})
        self.assertEqual([row["status"] for row in delta["items"]], ["granularity_gap"])
        newer = self.ask("east-auditor", "list-alignments", {})
        self.equal([item["state"] for item in newer["items"]], ["approved"])
        self.equal(newer["items"][0]["partner_profile"], "west-granule-2")
        self.assertTrue(self.desk.check()["ok"])
