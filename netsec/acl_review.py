"""Limited static review of inbound VTY IPv4 source ACLs.

Only basic Huawei ACLs and Cisco standard IPv4 ACL syntax are understood.
A broad permit declaration is flagged even if it could be shadowed: this is
a policy check on text, not an effective packet-flow or reachability analysis.
"""
from __future__ import annotations
import ipaddress
import re
from collections import defaultdict
from .audit import Line, PASS, FAIL, UNKNOWN, NA, _evidence, _matching, _disabled


def _standard_cisco_number(name):
    return name.isdigit() and (1 <= int(name) <= 99 or 1300 <= int(name) <= 1999)


def _basic_huawei_number(name):
    return name.isdigit() and 2000 <= int(name) <= 2999


def definitions(text, vendor):
    """Collect top-level definitions, retaining contexts, raw lines and line numbers."""
    items = defaultdict(list)
    current = None
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip().lower()
        line = Line(n, raw)
        if not s or s.startswith(("#","!",";")):
            if s in ("#","!"):
                current = None
            continue
        if raw[0].isspace():
            if current is not None:
                items[current][-1]["body"].append(line)
            continue
        current = None
        if vendor == "huawei":
            match = re.fullmatch(r"acl\s+(?:number\s+)?(\d+)(?:\s+.*)?", s)
            if match and _basic_huawei_number(match[1]):
                current = match[1]
                items[current].append({"header":line,"body":[],"kind":"huawei"})
        else:
            match = re.fullmatch(r"ip access-list standard\s+(\S+)", s)
            if match and (not match[1].isdigit() or _standard_cisco_number(match[1])):
                current = match[1]
                items[current].append({"header":line,"body":[],"kind":"cisco"})
                continue
            match = re.fullmatch(r"access-list\s+(\d+)\s+(.+)", s)
            if match and _standard_cisco_number(match[1]):
                key=match[1]
                existing=next((x for x in items[key] if x["kind"]=="cisco_numbered"),None)
                if existing is None:
                    existing={"header":line,"body":[],"kind":"cisco_numbered"}
                    items[key].append(existing)
                existing["body"].append(line)
    return items


def _source(words, vendor):
    """Return broad, scoped or unknown for supported IPv4 source expressions."""
    if not words:
        return "broad" if vendor == "huawei" else "unknown"
    if words == ["any"]:
        return "broad"
    if vendor=="cisco" and words[0]=="host":
        if len(words)!=2: return "unknown"
        words=words[1:]+["0.0.0.0"]
    if len(words) not in (1,2):
        return "unknown"
    try:
        ipaddress.IPv4Address(words[0])
        wildcard=words[1] if len(words)==2 else "0"
        mask=ipaddress.IPv4Address("0.0.0.0" if wildcard=="0" else wildcard)
    except ipaddress.AddressValueError:
        return "unknown"
    return "broad" if int(mask)==2**32-1 else "scoped"


def _classify(line, kind):
    """Classify only full, simple source ACL statements; never assume unsupported syntax."""
    cmd=line.command
    if kind=="huawei":
        if cmd.startswith(("description ","step ")):
            return "ignored"
        match=re.fullmatch(r"rule(?:\s+\d+)?\s+(permit|deny)(?:\s+(.*))?",cmd)
        if not match: return "unknown"
        action,rest=match[1],(match[2] or "").split()
        if rest and rest[0]!="source": return "unknown"
        src=_source(rest[1:] if rest else [],"huawei")
    else:
        if kind=="cisco_numbered":
            cmd=re.sub(r"^access-list\s+\d+\s+","",cmd)
        cmd=re.sub(r"^\d+\s+","",cmd)
        if cmd.startswith("remark "): return "ignored"
        match=re.fullmatch(r"(permit|deny)\s+(.+)",cmd)
        if not match: return "unknown"
        action,rest=match[1],match[2].split()
        if rest[-1:] == ["log"]: rest.pop()
        src=_source(rest,"cisco")
    if src=="unknown": return "unknown"
    return ("permit_"+src) if action=="permit" else "deny"


def _review_definition(entries):
    evidence=[]
    found_broad=False
    found_scoped=False
    unsupported=len(entries)!=1
    for entry in entries:
        evidence.append(entry["header"])
        for line in entry["body"]:
            result=_classify(line,entry["kind"])
            if result=="ignored": continue
            evidence.append(line)
            found_broad |= result=="permit_broad"
            found_scoped |= result=="permit_scoped"
            unsupported |= result=="unknown"
    # Explicit broad permissions are flagged even if another rule is unsupported.
    if found_broad: return FAIL,evidence
    if unsupported or not found_scoped: return UNKNOWN,evidence
    return PASS,evidence


def review_vty_acl(text, blocks, vendor):
    if not blocks:
        return UNKNOWN,"No recognized VTY sections; inbound ACL contents not assessed.",[]
    active=[b for b in blocks if not _disabled(b,vendor)]
    if not active:
        return NA,"All recognized Cisco VTY sections explicitly disable inbound transport.",_evidence([b.header for b in blocks])
    defs=definitions(text,vendor)
    refs=r"acl\s+(\S+)\s+inbound" if vendor=="huawei" else r"access-class\s+(\S+)\s+in(?:\s+vrf-also)?"
    issues=[]; unknowns=[]; passed=[]; evidence=[]
    for b in active:
        bindings=_matching(b.lines,refs)
        evidence.append(b.header)
        evidence.extend(bindings)
        name=b.header.text.strip()
        if len(bindings)!=1:
            unknowns.append(name+" (missing or ambiguous inbound ACL reference)")
            continue
        # Reuse binding negation check from baseline; avoid certifying conflicting declarations.
        negations=_matching(b.lines,r"undo acl(?:\s+\S+)?\s+inbound" if vendor=="huawei" else r"no access-class(?:\s+\S+)?\s+in(?:\s+vrf-also)?")
        if negations:
            evidence.extend(negations)
            unknowns.append(name+" (conflicting binding)")
            continue
        acl_id=re.fullmatch(refs,bindings[0].command)[1]
        entries=defs.get(acl_id)
        if not entries:
            unknowns.append(f"{name} -> ACL {acl_id} (supported definition not observed)")
            continue
        status,lines=_review_definition(entries)
        evidence.extend(lines)
        if status==FAIL: issues.append(f"{name} -> ACL {acl_id}")
        elif status==UNKNOWN: unknowns.append(f"{name} -> ACL {acl_id} (unsupported, empty, ambiguous or no scoped permit)")
        else: passed.append(f"{name} -> ACL {acl_id}")
    if issues:
        explanation="Unrestricted source permit declared in: "+"; ".join(issues)+". A shadowed rule may still be a policy deviation; effective reachability is not tested."
        if unknowns: explanation+=" Insufficient evidence in other VTY sections."
        return FAIL,explanation,_evidence(evidence)
    if unknowns:
        return UNKNOWN,"Cannot establish restricted ACL declarations for: "+"; ".join(unknowns)+".",_evidence(evidence)
    return PASS,"Scoped permit declarations and no recognized unrestricted source permit in all evaluated inbound ACL definitions. Verify rule order, approved sources and runtime access.",_evidence(evidence)
