"""Explain changes in status and prioritize findings; no device actions."""
from .audit import audit, detect_vendor, PASS, FAIL, UNKNOWN, NA

def plan(result):
    rows=[]
    for f in result["findings"]:
        status=f["status"]
        if status not in (FAIL,UNKNOWN): continue
        high=f["severity"]=="HIGH"
        if status==FAIL:
            priority="P1" if high else "P2"
            action=f["remediation"]
            kind="Remediate after validation"
        else:
            priority="P2" if high else "P3"
            action="Collect missing or ambiguous evidence; confirm model/version and effective settings. "+f["remediation"]
            kind="Validate evidence"
        rows.append({"priority":priority,"id":f["id"],"title":f["title"],"severity":f["severity"],"status":status,"kind":kind,"action":action,"evidence":f["evidence"],"verification":"Reassess the corrected or completed snapshot; validate live behavior with authorized procedures.","owner":"To assign","state":"OPEN"})
    return sorted(rows,key=lambda r:(r["priority"],0 if r["status"]==FAIL else 1,r["id"]))

def compare(before_text, after_text, vendor="auto"):
    if vendor != "auto":
        for snapshot in (before_text, after_text):
            if isinstance(snapshot, str):
                try:
                    identified=detect_vendor(snapshot)
                except ValueError:
                    identified=None
                if identified and identified!=vendor:
                    raise ValueError("Snapshot contains a recognized platform different from the selected vendor.")
    before=audit(before_text,vendor)
    after=audit(after_text,vendor)
    if before["vendor"]!=after["vendor"]:
        raise ValueError("Compare snapshots of the same vendor and device scope.")
    old={f["id"]:f for f in before["findings"]}
    changes=[]
    for f in after["findings"]:
        b=old[f["id"]]
        previous,current=b["status"],f["status"]
        if previous==current: continue
        if previous==FAIL and current==PASS: classification="RESOLVED"
        elif previous==PASS and current==FAIL: classification="REGRESSED"
        elif previous==UNKNOWN and current in (PASS,FAIL): classification="EVIDENCE_GAINED"
        elif current==UNKNOWN: classification="EVIDENCE_LOST"
        else: classification="SCOPE_CHANGED"
        changes.append({"id":f["id"],"title":f["title"],"severity":f["severity"],"before":previous,"after":current,"classification":classification,"before_evidence":b["evidence"],"after_evidence":f["evidence"]})
    def summary(r):
        return {k:r[k] for k in ("score","coverage","counts","recognized_vty_sections")}
    return {"vendor":after["vendor"],"baseline":after["baseline"],"before":summary(before),"after":summary(after),"changes":changes,
            "resolved":sum(x["classification"]=="RESOLVED" for x in changes),
            "regressed":sum(x["classification"]=="REGRESSED" for x in changes),
            "scope":"Status comparison for snapshots supplied by the user; confirm they represent the same device/scope. Changes in UNKNOWN or N/A do not prove remediation/regression.",
            "plan":plan(after)}
