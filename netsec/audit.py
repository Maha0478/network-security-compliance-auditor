"""Conservative static checks on configuration snapshots (no device access)."""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
import json
import re

MAX_BYTES = 1_000_000
RULES_PATH = Path(__file__).with_name("rules.json")
PASS, FAIL, UNKNOWN, NA = "PASS", "FAIL", "UNKNOWN", "N/A"

@dataclass(frozen=True)
class Line:
    number: int
    text: str

    @property
    def command(self) -> str:
        return self.text.strip().lower()

@dataclass
class Block:
    header: Line
    lines: list[Line]

@dataclass
class Finding:
    id: str
    title: str
    category: str
    severity: str
    status: str
    explanation: str
    evidence: list[str]
    remediation: str
    reference: str


def _clean_evidence(line: Line) -> str:
    """Do not include secret values, communities or credential declarations in reports."""
    cmd = line.text.strip()
    if re.search(r"(?i)\b(community|password|secret|authentication-key|auth-key|priv-key|cipher|key-string|local-user|username)\b", cmd):
        # Password-based VTY mode is a policy setting, not a password value.
        if re.fullmatch(r"(?i)authentication-mode (?:password|aaa|none)", cmd):
            return f"L{line.number}: {cmd}"
        return f"L{line.number}: [credential-related declaration redacted]"
    # Only allow evidence from recognized non-secret commands; never return full raw files.
    return f"L{line.number}: {cmd[:180]}"


def _evidence(lines: list[Line]) -> list[str]:
    return list(dict.fromkeys(_clean_evidence(l) for l in lines))[:20]


def detect_vendor(text: str) -> str:
    h = re.search(r"(?mi)^\s*(?:sysname\s+\S+|user-interface\s+vty\s+\d+|stelnet\s+server\s+enable)\b", text)
    c = re.search(r"(?mi)^\s*(?:hostname\s+\S+|line\s+vty\s+\d+|ip\s+ssh\s+version\s+\d+)\b", text)
    if h and not c:
        return "huawei"
    if c and not h:
        return "cisco"
    raise ValueError("Vendor is ambiguous or unrecognized. Select Huawei VRP or Cisco IOS manually.")


def parse(text: str, vendor: str) -> tuple[list[Line], list[Block]]:
    """Parse common indented show/running-config VTY sections. Ignore comments and prompts."""
    glob: list[Line] = []
    blocks: list[Block] = []
    current: Block | None = None
    pat = r"^user-interface\s+vty\s+\d+(?:\s+\d+)?$" if vendor == "huawei" else r"^line\s+vty\s+\d+(?:\s+\d+)?$"
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.strip().startswith(("#", "!", ";")):
            if raw.strip() in ("#", "!"):
                current = None
            continue
        if raw.lstrip().startswith(("<", "[", ">")):
            continue
        line = Line(n, raw)
        if re.fullmatch(pat, line.command):
            current = Block(line, [])
            blocks.append(current)
        elif current is not None and raw[:1].isspace():
            current.lines.append(line)
        elif not raw[:1].isspace():
            current = None
            glob.append(line)
        # Indented lines outside VTY are intentionally not top-level.
    return glob, blocks


def _matching(lines, pattern):
    return [line for line in lines if re.fullmatch(pattern, line.command)]


def _disabled(block, vendor):
    return vendor == "cisco" and len(_matching(block.lines, r"transport input\s+.+")) == 1 and bool(_matching(block.lines, r"transport input none"))


def _vty(blocks, vendor, per_block, skip_disabled=False):
    if not blocks:
        return UNKNOWN, "No recognized VTY section in the supplied snapshot.", []
    outcomes = []
    evidence = []
    for b in blocks:
        if skip_disabled and _disabled(b, vendor):
            continue
        status, matched = per_block(b.lines, vendor)
        outcomes.append((status, b.header.text.strip()))
        evidence.extend([b.header, *matched])
    if not outcomes:
        return NA, "Every recognized VTY section explicitly disables inbound transport.", _evidence([b.header for b in blocks])
    bad = [name for status, name in outcomes if status == FAIL]
    missing = [name for status, name in outcomes if status == UNKNOWN]
    if bad:
        reason = "Explicit deviation in: " + ", ".join(bad) + "."
        if missing:
            reason += " Evidence also incomplete in other VTY sections."
        return FAIL, reason, _evidence(evidence)
    if missing:
        return UNKNOWN, "Required declaration not observed in: " + ", ".join(missing) + ".", _evidence(evidence)
    return PASS, "Required declaration observed in all recognized, applicable VTY sections.", _evidence(evidence)


def transport(lines, vendor):
    pat = r"protocol inbound\s+(.+)" if vendor == "huawei" else r"transport input\s+(.+)"
    matches = _matching(lines, pat)
    if not matches:
        return UNKNOWN, []
    if len(matches) != 1:
        tokens = [m.command.split()[2:] for m in matches]
        if any("telnet" in t or "all" in t for t in tokens):
            return FAIL, matches
        return UNKNOWN, matches
    mode = matches[0].command.split()[2:]
    if mode == ["ssh"] or (vendor == "cisco" and mode == ["none"]):
        return PASS, matches
    if "telnet" in mode or "all" in mode:
        return FAIL, matches
    return UNKNOWN, matches


def authentication(lines, vendor):
    if vendor == "huawei":
        bad = _matching(lines, r"authentication-mode (?:none|password)")
        good = _matching(lines, r"authentication-mode aaa")
    else:
        bad = _matching(lines, r"(?:no login|login)")
        good = _matching(lines, r"login (?:local|authentication\s+\S+)")
    if bad:
        return FAIL, bad + good
    if good:
        return PASS, good
    return UNKNOWN, []


def acl(lines, vendor):
    if vendor == "huawei":
        good = _matching(lines, r"acl\s+\S+\s+inbound")
        bad = _matching(lines, r"undo acl(?:\s+\S+)?\s+inbound")
    else:
        good = _matching(lines, r"access-class\s+\S+\s+in(?:\s+vrf-also)?")
        bad = _matching(lines, r"no access-class(?:\s+\S+)?\s+in(?:\s+vrf-also)?")
    if bad:
        return FAIL, bad + good
    return (PASS, good) if good else (UNKNOWN, [])


def timeout(lines, vendor):
    pattern = r"idle-timeout\s+(\d+)(?:\s+(\d+))?" if vendor == "huawei" else r"exec-timeout\s+(\d+)(?:\s+(\d+))?"
    found = _matching(lines, pattern)
    if not found:
        return UNKNOWN, []
    seconds = []
    for l in found:
        m = re.fullmatch(pattern, l.command)
        minute, sec = int(m[1]), int(m[2] or 0)
        if sec >= 60:
            return UNKNOWN, found
        seconds.append(60 * minute + sec)
    if any(s == 0 or s > 600 for s in seconds):
        return FAIL, found
    if len(set(seconds)) != 1:
        return UNKNOWN, found
    return PASS, found


def _explicit(glob, good_pattern, bad_pattern, yes, no, missing):
    good = _matching(glob, good_pattern)
    bad = _matching(glob, bad_pattern)
    if good and bad:
        return UNKNOWN, "Conflicting declarations; confirm effective running configuration.", _evidence(good + bad)
    if bad:
        return FAIL, no, _evidence(bad)
    if good:
        return PASS, yes, _evidence(good)
    return UNKNOWN, missing, []


def http(glob, vendor):
    good, bad = (r"undo http server enable", r"http server enable") if vendor == "huawei" else (r"no ip http server", r"ip http server")
    return _explicit(glob, good, bad, "Plain HTTP disabled explicitly.", "Plain HTTP management enabled explicitly.", "No recognized explicit HTTP server setting.")


def logging(glob, vendor):
    good, bad = (r"info-center loghost\s+\S+.*", r"undo info-center enable") if vendor == "huawei" else (r"logging host\s+\S+.*", r"no logging on")
    # A destination plus global logging disabled is still a deviation.
    off = _matching(glob, bad)
    if off:
        return FAIL, "Global logging explicitly disabled.", _evidence(off)
    return _explicit(glob, good, r"(?!)", "Remote log destination declared; delivery not verified.", "", "Remote log destination not observed.")


def ntp(glob, vendor):
    good = r"ntp(?:-service)? unicast-server\s+\S+.*" if vendor == "huawei" else r"ntp server\s+\S+.*"
    off = _matching(glob, r"ntp-service disable" if vendor == "huawei" else r"no ntp")
    if off:
        return FAIL, "NTP explicitly disabled.", _evidence(off)
    return _explicit(glob, good, r"(?!)", "NTP server explicitly declared; synchronization not verified.", "", "NTP server not observed.")


def snmp(glob, vendor):
    if vendor == "huawei":
        versions = _matching(glob, r"snmp-agent sys-info version\s+.+")
        legacy = [l for l in versions if set(l.command.split()[3:]) & {"all", "v1", "v2c", "v2"}]
        legacy += _matching(glob, r"snmp-agent community\s+.+")
        if legacy:
            return FAIL, "Legacy SNMP version or community declaration observed.", _evidence(legacy)
        v3 = [l for l in versions if l.command.split()[3:] == ["v3"]]
    else:
        legacy = _matching(glob, r"snmp-server community\s+.+")
        legacy += _matching(glob, r"snmp-server group\s+\S+\s+v[12](?:c)?(?:\s+.*)?")
        if legacy:
            return FAIL, "Legacy SNMP group or community declaration observed.", _evidence(legacy)
        v3 = _matching(glob, r"snmp-server group\s+\S+\s+v3(?:\s+.*)?")
    if v3:
        return PASS, "Explicit SNMPv3 declaration and no recognized legacy SNMP declaration; review auth/privacy separately.", _evidence(v3)
    return UNKNOWN, "No supported explicit SNMP version declaration; cannot establish effective status.", []


def ssh_server(glob, vendor):
    return _explicit(glob, r"stelnet server enable", r"undo stelnet server enable", "STelnet service explicitly enabled.", "STelnet explicitly disabled; verify whether remote CLI is required.", "STelnet service declaration not observed.")


def ssh_version(glob, vendor):
    return _explicit(glob, r"ip ssh version 2", r"ip ssh version 1", "SSHv2 explicitly selected.", "SSHv1 explicitly selected.", "SSH version not explicit; defaults vary by model and release.")


EVALUATORS = {"http": http, "logging": logging, "ntp": ntp, "snmp": snmp, "ssh_server": ssh_server, "ssh_version": ssh_version}
VTY = {"transport": transport, "authentication": authentication, "acl": acl, "timeout": timeout}


def audit(text: str, vendor: str = "auto") -> dict:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("A non-empty text configuration is required.")
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Configuration exceeds the 1 MB limit.")
    if "\x00" in text:
        raise ValueError("Binary files are not supported.")
    if vendor == "auto":
        vendor = detect_vendor(text)
    if vendor not in ("huawei", "cisco"):
        raise ValueError("Unsupported vendor.")
    glob, blocks = parse(text, vendor)
    findings = []
    rules = json.loads(RULES_PATH.read_text(encoding="utf-8"))
    for r in rules:
        key = r["evaluator"]
        if vendor not in r["vendors"]:
            status, explanation, evidence = NA, "This rule applies to a different vendor.", []
        elif key == "acl_content":
            from .acl_review import review_vty_acl
            status, explanation, evidence = review_vty_acl(text, blocks, vendor)
        elif key in VTY:
            status, explanation, evidence = _vty(blocks, vendor, VTY[key], skip_disabled=key != "transport")
        else:
            status, explanation, evidence = EVALUATORS[key](glob, vendor)
        findings.append(Finding(r["id"], r["title"], r["category"], r["severity"], status, explanation, evidence, r["remediation"], r["reference"]))
    stats = {status: 0 for status in (PASS, FAIL, UNKNOWN, NA)}
    stats.update(Counter(f.status for f in findings))
    evaluated = stats[PASS] + stats[FAIL]
    applicable = evaluated + stats[UNKNOWN]
    # Unknown is never treated as passed, and N/A never inflates the denominator.
    score = round(100 * stats[PASS] / evaluated, 1) if evaluated else None
    coverage = round(100 * evaluated / applicable, 1) if applicable else None
    return {
        "vendor": vendor,
        "baseline": "NETSEC-DEMO-0.2",
        "score": score,
        "coverage": coverage,
        "counts": stats,
        "recognized_vty_sections": len(blocks),
        "findings": [asdict(f) for f in findings],
        "scope": "Static evidence from supplied text only; no live verification or certification. Unknown means insufficient evidence, not pass.",
    }
