"""可复查的两实验室合成互认流程。"""

from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import time

from . import files, identity
from .desk import Desk
from .intake import exchange
from .store import Store
from .values import Fault, hash_of, key_text


def proof_policy(changed=False):
    return {
        "family": "safe-session", "revision": 2 if changed else 1, "label": "合成会话互操作口径",
        "controls": [
            {"code": "tls-floor", "field": "version", "values": ["tls13"] if changed else ["tls12", "tls13"]},
            {"code": "verify-peer", "field": "peer-trust", "values": ["verified"]},
            {"code": "confirm-name", "field": "service-name", "values": ["matched"]},
        ],
        "scenarios": [{"code": "fresh-session", "label": "合成首次连接", "controls": [
            "tls-floor", "verify-peer", "confirm-name",
        ]}],
    }


def granular_policy(mode):
    if mode == "coarse":
        controls = [{"code": "trust-checks", "field": "peer-trust", "values": ["verified"]}]
    else:
        controls = [{"code": "trust-checks", "field": "peer-trust", "values": ["verified"],
                     "requires": [{"field": "chain", "values": ["verified"]},
                                  {"field": "service-name", "values": ["matched"]}]}]
    return {"family": "safe-session", "revision": 1 if mode == "coarse" else 2,
            "label": "合成证据粒度口径", "controls": controls,
            "scenarios": [{"code": "fresh-session", "label": "合成首次连接", "controls": ["trust-checks"]}]}


def observations(lab, now, granular=None):
    facts = {"version": "tls13", "peer-trust": "verified", "service-name": "matched"}
    if granular == "coarse":
        facts = {"peer-trust": "verified"}
    elif granular == "fine":
        facts = {"chain": "verified", "service-name": "matched"}
    return {"specimen": "fresh-session", "connection": hash_of(lab + "/simulated-connection"),
            "transcript": hash_of(lab + "/public-handshake-summary"), "at": now,
            "facts": facts}


class Bench:
    def __init__(self, desk):
        self.desk = desk
        self.keys = {}

    def enroll(self, lab, names=None):
        self.desk.register_lab({"lab": lab, "title": "合成技术实验室 " + lab})
        for item in names or ("operator", "auditor", "client", "server"):
            mode = item if item in {"operator", "auditor"} else "sensor"
            key = secrets.token_bytes(32)
            name = lab + "-" + item
            self.desk.register_actor({"actor": name, "lab": lab, "role": mode, "material": key_text(key)} |
                                     ({"side": item} if mode == "sensor" else {}))
            self.keys[name] = key
        return lab

    def ask(self, who, operation, body, request=None):
        chosen = request or "req-" + secrets.token_hex(8)
        return self.desk.apply(identity.build_request(self.keys[who], who, self.desk.at(), chosen, operation, body))

    def publish(self, lab, profile, changed=False):
        return self.ask(lab + "-auditor", "freeze-profile", {"profile": profile, "document": proof_policy(changed)})

    def begin(self, lab, profile, run, opens=None, ends=None):
        now = self.desk.at()
        return self.ask(lab + "-operator", "start-run", {
            "run": run, "profile": profile, "title": "合成边界会话",
            "client": lab + "-client", "server": lab + "-server",
            "opens": now if opens is None else opens, "ends": now + 120 if ends is None else ends,
        })

    def signed(self, lab, side, plan, observations, final):
        actor = lab + "-" + side
        origin = {"actor": actor, "side": side, "epoch": plan[side + "_epoch"]}
        return exchange.notices(self.keys[actor], origin, plan, observations, final)

    def freeze(self, lab, run):
        return self.ask(lab + "-operator", "freeze-run", {"run": run})

    def attest(self, lab, run):
        result = self.ask(lab + "-auditor", "findings", {"run": run})
        return self.ask(lab + "-auditor", "issue-statement",
                        {"run": run, "findings_digest": hash_of(result["findings"])})


def conformity(bench, directory, lab, profile, run, changed, granular=None):
    bench.enroll(lab)
    if granular:
        bench.ask(lab + "-auditor", "freeze-profile", {"profile": profile, "document": granular_policy(granular)})
    else:
        bench.publish(lab, profile, changed)
    manifest = bench.begin(lab, profile, run)
    now = bench.desk.at()
    observation = observations(lab, now, granular)
    for side in ("client", "server"):
        who = lab + "-" + side
        meta = [observation]
        if side == "server" and granular is None:
            meta = [observation | {"facts": {"version": "tls13"}}]
        body = bench.signed(lab, side, manifest, meta, now)
        requests = exchange.sign_messages(list(reversed(body)), bench.keys[who], who, now)
        data = files.save_records(directory / (who + ".local.jsonl"), requests)
        receipt = exchange.import_file(bench.desk, data)
        if receipt["accepted"] != 2 or receipt["records"][0]["result"]["result"] != "staged":
            raise RuntimeError("乱序收件回归未通过")
    result = bench.freeze(lab, run)
    if result["summary"]["result"] != "conforming":
        raise RuntimeError("双侧合成证据未通过")
    return bench.attest(lab, run)


def demonstration():
    with TemporaryDirectory(prefix="trustledger-demo-") as name:
        folder = Path(name)
        store = Store(folder / "bench.sqlite")
        store.initialise()
        stamp = int(time.time())
        desk = Desk(store, secrets.token_bytes(32), lambda: stamp)
        bench = Bench(desk)
        left = conformity(bench, folder, "lab-east", "east-v01", "east-run", False)
        right = conformity(bench, folder, "lab-west", "west-v02", "west-run", True)
        preview = bench.ask("lab-east-auditor", "compare", {"left": left, "right": right})
        if preview["totals"] != {"agreed": 2, "different_rule": 1}:
            raise RuntimeError("不同口径的范围未被区分")
        offer = bench.ask("lab-east-auditor", "offer-recognition", {
            "recognition": "cross-recognition", "own": left, "partner": right, "expires": stamp + 100,
        })
        accepted = bench.ask("lab-west-auditor", "decide-recognition", {
            "recognition": "cross-recognition", "decision": "accept", "comparison": offer["comparison_hash"],
            "scope": [{"case": "fresh-session", "control": "confirm-name"}],
        })["signed"]
        if not desk.verify(accepted, "recognition")["eligible"]:
            raise RuntimeError("选定的互认项未完成")
        bench.ask("lab-west-auditor", "withdraw-statement", {"run": "west-run", "reason": "合成来源收到复核申请"})
        prior = desk.verify(accepted, "recognition")
        healthy = desk.check()
        if not prior["valid"] or prior["eligible"] or not healthy["ok"]:
            raise RuntimeError("撤回以后仍错误采信或者历史无法核验")
        return {"comparison": preview["totals"], "original": prior, "integrity": healthy["ok"],
                "counts": healthy["counts"]}


def granularity():
    with TemporaryDirectory(prefix="trustledger-demo-") as name:
        folder = Path(name)
        store = Store(folder / "bench.sqlite")
        store.initialise()
        stamp = int(time.time())
        desk = Desk(store, secrets.token_bytes(32), lambda: stamp)
        bench = Bench(desk)
        coarse = conformity(bench, folder, "lab-east", "east-coarse", "east-run", False, "coarse")
        fine = conformity(bench, folder, "lab-west", "west-fine", "west-run", False, "fine")
        preview = bench.ask("lab-east-auditor", "compare", {"left": coarse, "right": fine})
        if preview["totals"] != {"granularity_gap": 1}:
            raise RuntimeError("笼统结果与细分观察未被区分")
        mapping = [{"from": "peer-trust", "to": field, "values": rule}
                   for field, rule in (("chain", {"verified": "verified", "unverified": "unverified",
                                                  "not-checked": "not-checked"}),
                                       ("service-name", {"verified": "matched", "unverified": "unmatched",
                                                         "not-checked": "not-checked"}))]
        proposal = bench.ask("lab-east-auditor", "propose-alignment", {
            "alignment": "trust-granularity", "own_profile": "east-coarse", "partner_profile": "west-fine",
            "case": "fresh-session", "own_control": "trust-checks", "partner_control": "trust-checks",
            "mapping": mapping, "basis": "笼统结果按已审阅的对应表细分", "expires": stamp + 100,
        })
        approved = bench.ask("lab-west-auditor", "decide-alignment", {
            "alignment": "trust-granularity", "digest": hash_of(proposal["proposal"]), "decision": "approve",
        })
        if not desk.verify(approved["approval"], "alignment")["active"]:
            raise RuntimeError("证据粒度批准未生效")
        mine = bench.ask("lab-east-auditor", "list-alignments", {})
        theirs = bench.ask("lab-west-auditor", "list-alignments", {})
        if len(mine["items"]) != 1 or theirs["items"][0]["code"] != mine["items"][0]["code"]:
            raise RuntimeError("双方未能各自复核同一批准边界")
        joined = bench.ask("lab-east-auditor", "compare", {"left": coarse, "right": fine})
        if joined["totals"] != {"agreed": 1} or joined["checks"][0].get("via_alignment") != "trust-granularity":
            raise RuntimeError("批准后仍不能按同一控制项对照")
        offer = bench.ask("lab-east-auditor", "offer-recognition", {
            "recognition": "granular-recognition", "own": coarse, "partner": fine, "expires": stamp + 100,
        })
        accepted = bench.ask("lab-west-auditor", "decide-recognition", {
            "recognition": "granular-recognition", "decision": "accept",
            "comparison": offer["comparison_hash"], "scope": [{"case": "fresh-session", "control": "trust-checks"}],
        })["signed"]
        if not desk.verify(accepted, "recognition")["eligible"]:
            raise RuntimeError("粒度转换未支撑互认")
        try:
            bench.ask("lab-east-auditor", "propose-alignment", {
                "alignment": "lossy-alignment", "own_profile": "east-coarse", "partner_profile": "west-fine",
                "case": "fresh-session", "own_control": "trust-checks", "partner_control": "trust-checks",
                "mapping": [{"from": "peer-trust", "to": "chain", "values": {"verified": "verified"}}],
                "basis": "只用一项观察", "expires": stamp + 100,
            })
        except Fault as error:
            if error.code != "missing_observation":
                raise
        else:
            raise RuntimeError("缺少观察的转换被错误批准")
        bench.ask("lab-east-auditor", "withdraw-alignment", {
            "alignment": "trust-granularity", "reason": "复核发现语义差异",
        })
        after = desk.verify(accepted, "recognition")
        healthy = desk.check()
        if not after["valid"] or after["eligible"] or after["retired_alignments"] != ["trust-granularity"] or not healthy["ok"]:
            raise RuntimeError("撤回以后仍错误采信或者历史无法核验")
        return {"comparison": preview["totals"], "converted": joined["totals"],
                "after_withdrawal": after, "integrity": healthy["ok"], "counts": healthy["counts"]}
