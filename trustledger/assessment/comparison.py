"""验证双方证明后比较公共口径，显式保留不可比部分。"""

from collections import Counter

from ..identity import need
from ..values import hash_of, parse, shape
from . import alignment, statements

INCOMPATIBLE = {"only_left", "only_right", "different_rule", "granularity_gap", "no_evidence"}


def compare(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("left", "right"))
    return resolve(db, raw, audit.key, at=at, observing_lab=person.lab)


def resolve(db, raw, key, *, at, observing_lab=None):
    shape(raw, ("left", "right"))
    left, left_status, left_doc = side(db, key, raw["left"])
    right, right_status, right_doc = side(db, key, raw["right"])
    if left is None or right is None:
        return {"eligible": False, "reason": "proof_unavailable", "checks": []}
    if observing_lab and observing_lab not in {left["lab"], right["lab"]}:
        return {"eligible": False, "reason": "not_participant", "checks": []}
    if left["lab"] == right["lab"]:
        return {"eligible": False, "reason": "not_independent", "checks": []}
    if left_doc["family"] != right_doc["family"]:
        return {"eligible": False, "reason": "different_family", "checks": []}
    rows = merge(db, measures(left_doc), measures(right_doc), left_doc, right_doc, at)
    totals = dict(sorted(Counter(item["state"] for item in rows).items()))
    eligible = left_status == right_status == "current"
    any_comparable = any(item["state"] not in INCOMPATIBLE for item in rows)
    complete_sources = left_doc["streams_complete"] and right_doc["streams_complete"]
    equivalent = eligible and complete_sources and any_comparable and all(item["state"] == "agreed" for item in rows)
    reason = "complete" if equivalent else "partial" if eligible and any_comparable else "no_current_comparison"
    return {"eligible": eligible, "equivalent": equivalent, "reason": reason,
            "left": {"run": left["run"], "status": left_status, "lab": left["lab"],
                     "profile": left_doc["profile"], "profile_digest": left_doc["profile_digest"]},
            "right": {"run": right["run"], "status": right_status, "lab": right["lab"],
                      "profile": right_doc["profile"], "profile_digest": right_doc["profile_digest"]},
            "complete_sources": complete_sources, "checks": rows, "totals": totals}


def merge(db, first, second, left_doc, right_doc, at):
    rows = []
    for case, control in sorted(first.keys() | second.keys()):
        rows.append(compared(db, case, control, first.get((case, control)), second.get((case, control)),
                             left_doc, right_doc, at))
    approved = [(row["case_name"], row["own_control"], row["partner_control"])
                for row in db.execute("SELECT * FROM alignments WHERE status='approve' AND withdrawn IS NULL")]
    known = {(item["case"], item["control"]) for item in rows}
    for case, own_control, partner_control in sorted(set(approved)):
        for fine, coarse in ((partner_control, own_control), (own_control, partner_control)):
            if (case, coarse) in first and (case, fine) in second and (case, fine) not in known:
                rows.append(compared(db, case, fine, first[(case, coarse)], second[(case, fine)],
                                     left_doc, right_doc, at, different_names=True))
                known.add((case, fine))
    return sorted(rows, key=lambda item: (item["case"], item["control"]))


def compared(db, case, control, left, right, left_doc, right_doc, at, *, different_names=False):
    row = {"case": case, "control": control,
           "left_control": left["control"] if left else None,
           "right_control": right["control"] if right else None,
           "left_rule": left["rule"] if left else None,
           "right_rule": right["rule"] if right else None,
           "left_state": left["state"] if left else None,
           "right_state": right["state"] if right else None}
    if left is None or right is None:
        return row | {"state": "only_right" if right else "only_left"}
    if left["rule"] == right["rule"]:
        return row | {"state": pair(left, right)}
    if different_names or granular(db, left_doc, right_doc, left, right):
        return resolved(db, row | {"state": "granularity_gap"}, left_doc, right_doc, at)
    return row | {"state": "different_rule"}


def pair(first, second):
    if first["state"] == "undetermined" or second["state"] == "undetermined":
        return "no_evidence"
    return "agreed" if first["state"] == second["state"] else "different_outcome"


def granular(db, left_doc, right_doc, left, right):
    left_rule, right_rule = rule_of(db, left_doc, left), rule_of(db, right_doc, right)
    return bool(left_rule and right_rule and alignment.relation(left_rule, right_rule)[0] in {"left", "right"})


def rule_of(db, statement, measure):
    from ..intake import runs
    from .profiles import rules
    document = runs.profile_document(db, {"profile": statement["profile"],
                                          "profile_digest": statement["profile_digest"]})
    return rules(document).get(measure["control"])


def resolved(db, row, left_doc, right_doc, at):
    """为粒度差附上已经生效的批准；未见批准时保持不可比。"""
    if row["left_control"] is None or row["right_control"] is None:
        return row
    found = alignment.cover(db,
                            {"case": row["case"], "control": row["left_control"], "rule": row["left_rule"],
                             "profile_digest": left_doc["profile_digest"]},
                            {"case": row["case"], "control": row["right_control"], "rule": row["right_rule"],
                             "profile_digest": right_doc["profile_digest"]})
    if found and alignment.state(found, at) == "approved":
        return row | {"state": "agreed", "via_alignment": found["code"], "fine_side": found["fine_side"],
                      "coarse_control": row["left_control"] if found["fine_side"] == "right" else row["right_control"]}
    return row


def side(db, key, raw):
    row, error = statements.external(db, key, raw)
    if error:
        return None, None, None
    status = "withdrawn" if statements.withdrawal(db, row["run"]) else "current"
    return row, status, raw["statement"]


def measures(document):
    return {(item["case"], item["control"]): item for item in document["checks"]}


def scope_delta(db, person, at, raw, audit):
    """从口径直接预检可比面，在采集前说明需要做哪些场景。"""
    from . import profiles
    from .profiles import cases, rules
    from ..values import unavailable
    need(person, "operator", "auditor")
    shape(raw, ("left_profile", "right_profile"))
    left = profiles.by_code(db, raw["left_profile"])
    right = profiles.by_code(db, raw["right_profile"])
    if not left or not right:
        unavailable()
    if left["family"] != right["family"]:
        return {"compatible": False, "reason": "different_family", "items": []}
    a, b = parse(left["document"]), parse(right["document"])
    scope_a = coverage_by_id(cases(a), rules(a))
    scope_b = coverage_by_id(cases(b), rules(b))
    rows = []
    for case, rule in sorted(scope_a.keys() | scope_b.keys()):
        first, second = scope_a.get((case, rule)), scope_b.get((case, rule))
        if first is None:
            status = "only_right"
        elif second is None:
            status = "only_left"
        elif first == second:
            status = "comparable"
        else:
            relation = alignment.relation(rules(a)[rule], rules(b)[rule])[0]
            status = "granularity_gap" if relation in {"left", "right"} else "different_rule"
        rows.append({"case": case, "control": rule, "status": status})
    return {"compatible": any(row["status"] == "comparable" for row in rows),
            "left": left["digest"], "right": right["digest"], "items": rows}


def coverage_by_id(scenarios, definitions):
    return {(code, rule): hash_of(definitions[rule]) for code, scenario in scenarios.items() for rule in scenario["controls"]}
