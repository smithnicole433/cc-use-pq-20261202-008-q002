"""按口径版本批准证据粒度：哪些观察足以支撑同一个控制项。"""

from ..identity import need
from ..values import (
    canonical, digest, hash_of, ident, mac, number, option, parse, same, shape, stop, text, unavailable, vector,
)
from . import profiles

MAX_DECISION_WINDOW = 7 * 86_400


def requirement_set(rule):
    return rule.get("requires") or [{"field": rule["field"], "values": rule["values"]}]


def requirement_map(rule):
    return {item["field"]: set(item["values"]) for item in requirement_set(rule)}


def fields(rule):
    return set(requirement_map(rule))


def finer(candidate, coarse):
    """候选侧的每项观察都由粗侧一项观察（或它可细分出的项目）支撑。"""
    for field in fields(candidate):
        if field in fields(coarse):
            continue
        if not any(field in profiles.DECOMPOSABLE.get(name, set()) for name in fields(coarse)):
            return False
    return True


def relation(left_rule, right_rule):
    """说明一侧的观察是否严格细于另一侧，以及粗侧缺了哪些观察。"""
    left, right = fields(left_rule), fields(right_rule)
    if left == right:
        return None, {}
    if finer(right_rule, left_rule) and not finer(left_rule, right_rule):
        return "right", {"right": sorted(right - left)}
    if finer(left_rule, right_rule) and not finer(right_rule, left_rule):
        return "left", {"left": sorted(left - right)}
    return "incomparable", {"left": sorted(right - left), "right": sorted(left - right)}


def lookup(db, code):
    return db.execute("SELECT * FROM alignments WHERE code=?", (ident(code, "对齐办理"),)).fetchone()


def state(row, at):
    if row["withdrawn"] is not None:
        return "withdrawn"
    if row["status"] == "offered" and at >= row["expires"]:
        return "expired"
    return {"approve": "approved", "decline": "declined"}.get(row["status"], row["status"])


def pinned(db, raw, person):
    shape(raw, ("alignment", "own_profile", "partner_profile", "case", "own_control", "partner_control",
                "mapping", "basis", "expires"))
    code = ident(raw["alignment"], "对齐办理")
    own = profiles.by_code(db, raw["own_profile"])
    partner = profiles.by_code(db, raw["partner_profile"])
    if not own or not partner:
        unavailable()
    if own["owner"] != person.lab:
        stop("alignment_scope", "只可为本实验室持有的口径版本批准证据范围")
    if own["family"] != partner["family"]:
        stop("alignment_scope", "不同口径系列不参与同一证据范围")
    return code, own, partner


def rule_pair(own, partner, case, own_control, partner_control):
    left = parse(own["document"])
    right = parse(partner["document"])
    known_l, known_r = profiles.cases(left), profiles.cases(right)
    if case not in known_l or own_control not in known_l[case]["controls"]:
        stop("alignment_scope", "本侧口径版本没有该场景中的控制项")
    if case not in known_r or partner_control not in known_r[case]["controls"]:
        stop("alignment_scope", "对侧口径版本没有该场景中的控制项")
    return profiles.rules(left)[own_control], profiles.rules(right)[partner_control], left, right


def mapping(raw, coarse_rule, fine_rule):
    entries = []
    seen_to = set()
    coarse_fields, fine_fields = fields(coarse_rule), fields(fine_rule)
    for item in vector(raw, 8):
        shape(item, ("from", "to", "values"))
        source = option(item["from"], coarse_fields, "粗侧观察")
        target = option(item["to"], fine_fields, "细侧观察")
        if target in seen_to:
            stop("alignment_mapping", "每项细侧观察须由一项独立的粗侧观察支撑")
        seen_to.add(target)
        if not isinstance(item["values"], dict) or not 1 <= len(item["values"]) <= 8:
            stop("alignment_mapping", "观察值对应表超出范围")
        pairs = {}
        for old, new in item["values"].items():
            option(old, profiles.VALUES[source], "粗侧取值")
            option(new, profiles.VALUES[target], "细侧取值")
            pairs[old] = new
        entries.append({"from": source, "to": target, "values": pairs})
    return entries


def verifies(coarse_rule, fine_rule, entries):
    """粗侧结果在约定对应下是否足以独立支撑细侧的每项观察。"""
    coarse, fine = requirement_map(coarse_rule), requirement_map(fine_rule)
    by_target = {entry["to"]: entry for entry in entries}
    missing = []
    for field, wanted in sorted(fine.items()):
        if field in coarse and coarse[field] <= wanted:
            continue
        entry = by_target.get(field)
        if entry is None:
            missing.append(field)
            continue
        values = entry["values"]
        source = entry["from"]
        needed = coarse.get(source)
        if needed is None or not needed <= set(values.keys()) or any(values[v] not in wanted for v in needed):
            missing.append(field)
    return missing


def sound(own_rule, partner_rule, mapping_entries):
    """核对单向转换是否成立，返回还缺的观察字段（无则空）。"""
    side = relation(own_rule, partner_rule)[0]
    if side is None:
        stop("alignment_granularity", "两侧观察粒度相同，无需转换；请直接核对口径")
    if side == "incomparable":
        stop("alignment_granularity", "两侧观察互有缺失，不能单向转换")
    coarse, fine = (own_rule, partner_rule) if side == "right" else (partner_rule, own_rule)
    missing = verifies(coarse, fine, mapping_entries)
    if missing:
        stop("missing_observation", "还缺观察：" + "、".join(sorted(missing)))
    return []


def propose(db, person, at, raw, audit):
    need(person, "auditor")
    code, own, partner = pinned(db, raw, person)
    if lookup(db, code):
        stop("exists", "对齐办理编号已使用")
    case = ident(raw["case"], "场景")
    own_control, partner_control = ident(raw["own_control"], "本侧控制项"), ident(raw["partner_control"], "对侧控制项")
    expires = number(raw["expires"], "受理截止", at + 1, at + MAX_DECISION_WINDOW)
    basis = text(raw["basis"], "批准依据")
    own_rule, partner_rule, _, _ = rule_pair(own, partner, case, own_control, partner_control)
    if hash_of(own_rule) == hash_of(partner_rule):
        stop("alignment_granularity", "两侧控制定义已经相同，不需要另外批准")
    side = relation(own_rule, partner_rule)[0]
    if side not in {"left", "right"}:
        stop("alignment_granularity", "两侧观察须为单向上细于另一侧")
    coarse, fine = (own_rule, partner_rule) if side == "right" else (partner_rule, own_rule)
    entries = mapping(raw["mapping"], coarse, fine)
    sound(own_rule, partner_rule, entries)
    record = {"format": 1, "alignment": code, "from_lab": person.lab, "to_lab": partner["owner"],
              "own_profile": own["code"], "own_digest": own["digest"],
              "partner_profile": partner["code"], "partner_digest": partner["digest"],
              "family": own["family"], "case": case,
              "own_control": own_control, "partner_control": partner_control,
              "own_rule": hash_of(own_rule), "partner_rule": hash_of(partner_rule),
              "fine_side": side, "mapping": entries, "basis": basis, "expires": expires}
    fingerprint = hash_of(record)
    db.execute(
        """INSERT INTO alignments(code,proposer,from_lab,to_lab,own_profile,own_digest,partner_profile,
                                  partner_digest,family,case_name,own_control,partner_control,own_rule,
                                  partner_rule,fine_side,mapping,needed_by,basis,created,expires,status)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'offered')""",
        (code, person.code, person.lab, partner["owner"], own["code"], own["digest"], partner["code"],
         partner["digest"], own["family"], case, own_control, partner_control,
         record["own_rule"], record["partner_rule"],
         side, canonical(entries), canonical([own["code"], partner["code"]]), basis, at, expires),
    )
    for lab in (person.lab, partner["owner"]):
        audit.record(db, at, lab, person.code, "alignment_proposed", code, {"digest": fingerprint})
    return describe(db, lookup(db, code), at)


def decide(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("alignment", "digest", "decision"), ("reason",))
    row = lookup(db, raw["alignment"])
    if not row or person.lab != row["to_lab"]:
        unavailable()
    if state(row, at) != "offered":
        stop("alignment_state", "该证据范围已结束")
    record = proposal(row)
    if digest(raw["digest"]) != hash_of(record):
        stop("alignment_changed", "请核对当时显示的证据范围摘要")
    action = option(raw["decision"], {"approve", "decline"}, "证据范围决定")
    if action == "decline":
        if "reason" not in raw:
            stop("fields", "退回需注明原因")
        message = text(raw["reason"], "退回原因")
    else:
        if "reason" in raw:
            stop("fields", "批准不需要退回原因")
        message = None
        revalidate(db, row)
    receipt = approval(row, at, person.code, action, message)
    proof = mac(audit.key, receipt, "alignment")
    db.execute("UPDATE alignments SET status=?,reviewer=?,decided=?,reason=?,receipt=?,proof=? WHERE code=?",
               (action, person.code, at, message, canonical(receipt), proof, row["code"]))
    for lab in (row["from_lab"], row["to_lab"]):
        audit.record(db, at, lab, person.code, "alignment_decided", row["code"],
                     {"decision": action, "case": row["case_name"]})
    return describe(db, lookup(db, row["code"]), at)


def revalidate(db, row):
    own, partner = profiles.by_code(db, row["own_profile"]), profiles.by_code(db, row["partner_profile"])
    if not own or not partner or own["digest"] != row["own_digest"] or partner["digest"] != row["partner_digest"]:
        stop("alignment_integrity", "口径版本与批准时的范围不一致")
    own_rule, partner_rule, _, _ = rule_pair(own, partner, row["case_name"],
                                            row["own_control"], row["partner_control"])
    if hash_of(own_rule) != row["own_rule"] or hash_of(partner_rule) != row["partner_rule"]:
        stop("alignment_integrity", "控制定义与批准时的范围不一致")
    sound(own_rule, partner_rule, parse(row["mapping"]))


def proposal(row):
    return {"format": 1, "alignment": row["code"], "from_lab": row["from_lab"], "to_lab": row["to_lab"],
            "own_profile": row["own_profile"], "own_digest": row["own_digest"],
            "partner_profile": row["partner_profile"], "partner_digest": row["partner_digest"],
            "family": row["family"], "case": row["case_name"],
            "own_control": row["own_control"], "partner_control": row["partner_control"],
            "own_rule": row["own_rule"], "partner_rule": row["partner_rule"],
            "fine_side": row["fine_side"], "mapping": parse(row["mapping"]), "basis": row["basis"],
            "expires": row["expires"]}


def approval(row, at, reviewer, action, message):
    return {"format": 1, "alignment": row["code"], "decision": action, "from_lab": row["from_lab"],
            "to_lab": row["to_lab"], "own_profile": row["own_profile"], "own_digest": row["own_digest"],
            "partner_profile": row["partner_profile"], "partner_digest": row["partner_digest"],
            "family": row["family"], "case": row["case_name"],
            "own_control": row["own_control"], "partner_control": row["partner_control"],
            "own_rule": row["own_rule"], "partner_rule": row["partner_rule"], "fine_side": row["fine_side"],
            "mapping": parse(row["mapping"]), "basis": row["basis"], "proposer": row["proposer"],
            "reviewer": reviewer, "created": row["created"], "expires": row["expires"],
            "at": at, "reason": message}


def withdraw(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("alignment", "reason"))
    row = lookup(db, raw["alignment"])
    if not row or person.lab not in {row["from_lab"], row["to_lab"]}:
        unavailable()
    if state(row, at) not in {"approved", "declined", "expired"}:
        stop("alignment_state", "当前证据范围不能撤回")
    cause = text(raw["reason"], "撤回原因")
    if row["withdrawn"] is not None:
        return {"alignment": row["code"], "changed": False, "state": "withdrawn",
                "reason": row["withdrawal_reason"]}
    db.execute("UPDATE alignments SET withdrawn=?,withdrawn_by=?,withdrawal_reason=? WHERE code=?",
               (at, person.code, cause, row["code"]))
    for lab in (row["from_lab"], row["to_lab"]):
        audit.record(db, at, lab, person.code, "alignment_withdrawn", row["code"], {"reason": cause})
    return {"alignment": row["code"], "changed": True, "state": "withdrawn", "reason": cause}


def matches(own_side, partner_side, row):
    """对照左右（本侧、对侧）与批准记录的口径版本及控制编号逐一对应。"""
    direct = (own_side["profile_digest"] == row["own_digest"] and own_side["rule"] == row["own_rule"]
              and own_side["control"] == row["own_control"]
              and partner_side["profile_digest"] == row["partner_digest"]
              and partner_side["rule"] == row["partner_rule"] and partner_side["control"] == row["partner_control"])
    swapped = (own_side["profile_digest"] == row["partner_digest"] and own_side["rule"] == row["partner_rule"]
               and own_side["control"] == row["partner_control"]
               and partner_side["profile_digest"] == row["own_digest"]
               and partner_side["rule"] == row["own_rule"] and partner_side["control"] == row["own_control"])
    return direct or swapped


def cover(db, own_side, partner_side):
    """找到一对结论所引用、且与两侧口径版本精确对应的有效批准。"""
    if own_side["case"] != partner_side["case"]:
        return None
    for row in db.execute(
        """SELECT * FROM alignments WHERE case_name=? AND status='approve' AND withdrawn IS NULL
           ORDER BY code""", (own_side["case"],),
    ):
        if matches(own_side, partner_side, row):
            return row
    return None


def describe(db, row, at):
    selected = {name: row[name] for name in ("code", "proposer", "from_lab", "to_lab", "own_profile",
                                             "partner_profile", "family", "own_control",
                                             "partner_control", "own_rule", "partner_rule", "fine_side",
                                             "created", "expires")}
    result = selected | {"case": row["case_name"], "state": state(row, at),
                         "withdrawn_at": row["withdrawn"], "withdrawer": row["withdrawn_by"],
                         "withdrawal_reason": row["withdrawal_reason"], "proposal": proposal(row),
                         "mapping": parse(row["mapping"])}
    if row["receipt"]:
        result["approval"] = {"receipt": parse(row["receipt"]), "signature": row["proof"]}
    return result


def view(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("alignment",))
    row = lookup(db, raw["alignment"])
    if not row or person.lab not in {row["from_lab"], row["to_lab"]}:
        unavailable()
    return describe(db, row, at)


def list_items(db, person, at, raw, audit):
    need(person, "auditor")
    from ..values import page
    shape(raw, optional=("after", "limit", "direction"))
    after, size = page(raw)
    if raw.get("direction", "all") == "provided":
        condition, args = "from_lab=?", (person.lab,)
    elif raw.get("direction") == "received":
        condition, args = "to_lab=?", (person.lab,)
    else:
        option(raw.get("direction", "all"), {"all", "provided", "received"}, "往来方向")
        condition, args = "(from_lab=? OR to_lab=?)", (person.lab, person.lab)
    rows = db.execute(f"SELECT * FROM alignments WHERE {condition} AND code>? ORDER BY code LIMIT ?",
                      (*args, after, size + 1)).fetchall()
    return {"items": [{"code": row["code"], "case": row["case_name"], "own_control": row["own_control"],
                       "state": state(row, at), "own_profile": row["own_profile"],
                       "partner_profile": row["partner_profile"]} for row in rows[:size]],
            "next": rows[size - 1]["code"] if len(rows) > size else None}


def verify(db, key, raw):
    shape(raw, ("receipt", "signature"))
    data = raw["receipt"]
    if not isinstance(data, dict) or not same(mac(key, data, "alignment"), raw["signature"]):
        return {"valid": False, "reason": "signature"}
    row = lookup(db, data["alignment"])
    if not row or not row["receipt"] or row["receipt"] != canonical(data) or row["proof"] != raw["signature"]:
        return {"valid": False, "reason": "not_recorded"}
    # 回执本身只证明批准当时成立；当前适用性单列，撤回后不再计为有效。
    return {"valid": True, "alignment": row["code"], "decision": row["status"],
            "state": state(row, data["at"]), "withdrawn": row["withdrawn"] is not None,
            "active": row["status"] == "approve" and row["withdrawn"] is None,
            "case": row["case_name"], "own_control": row["own_control"],
            "partner_control": row["partner_control"],
            "own_profile": row["own_profile"], "partner_profile": row["partner_profile"]}
