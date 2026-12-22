# NetSec Auditor — Network Security & Compliance Auditor

**Version 0.2.0 | Educational portfolio project | Huawei VRP / Cisco IOS-style configuration snapshots**

A local, read-only static configuration auditing prototype. It parses common management and monitoring commands, evaluates a custom demonstrative baseline, attaches line-numbered evidence, and exports reports. It never logs into, scans, or modifies any network device.

## Why this project?

Enterprise routers and switches are often managed at scale. Manual configuration reviews may be inconsistent and time-consuming. This prototype makes a small set of checks repeatable and reviewable, while keeping human validation central.

This is complementary to a micro-segmentation project: micro-segmentation controls communication between resources; this prototype reviews selected management-plane settings on network devices.

## Quick start (Windows / PowerShell)

Install Python 3.10+ if needed. Open a terminal **inside this project folder**.

```powershell
python --version
python -m unittest discover -s tests -v
python server.py
```

Open **http://127.0.0.1:8765** in your browser. The core and dashboard use Python's standard library, so no package installation is necessary. If `python` is unavailable on Windows, try `py`.

Optional PDF export:

```powershell
python -m pip install -r requirements-pdf.txt
```

For Linux/macOS use `python3` if necessary. Stop the local server with Ctrl+C. Use `python server.py --port 8766` if the default port is occupied.

## Demonstration (3 minutes)

1. Select **Huawei VRP · weak**. Click **Analyze configuration**.
2. Expected results: 2 pass, 6 fail, 2 unknown, 1 N/A.
3. Inspect MGMT-01 to see Telnet allowed in the first VTY range, despite SSH in the second.
4. Open the evidence: line numbers, relevant declaration and recommendation.
5. Select **Huawei VRP · hardened**, then analyze. Expect 10 pass and 1 N/A for this synthetic fixture.
6. Export CSV/JSON or PDF (optional ReportLab). Repeat with Cisco examples to show multi-vendor logic.

Do not claim that the comparison fixture is production-ready. It intentionally meets the small rule set, but AAA backend, ACL effectiveness, NTP sync, log delivery and other settings are not verified.

| Synthetic fixture | Pass | Fail | Unknown | N/A | Pass rate | Coverage |
|---|---:|---:|---:|---:|---:|---:|
| Huawei weak | 2 | 6 | 2 | 1 | 25% | 80% |
| Huawei comparison | 10 | 0 | 0 | 1 | 100% | 100% |
| Cisco weak | 0 | 8 | 2 | 1 | 0% | 80% |
| Cisco comparison | 10 | 0 | 0 | 1 | 100% | 100% |

## Architecture

```mermaid
flowchart LR
    A[Authorized sanitized text file] --> B[Vendor selection and VTY parser]
    B --> C[Rule evaluators]
    D[Declarative rules.json catalog] --> C
    C --> E[Findings: PASS FAIL UNKNOWN N/A]
    E --> F[Local dashboard]
    E --> G[CSV JSON PDF exports]
    E --> H[CLI]
```

- `netsec/audit.py` — vendor detection, parser, check functions and scoring.
- `netsec/rules.json` — declarative policy metadata (11 controls total, 10 applicable per vendor).
- `netsec/acl_review.py` — supported inbound IPv4 ACL parsing and content review.
- `netsec/comparison.py` — status transitions and remediation priorities.
- `netsec/report.py` — CSV, optional PDF, safe evidence formatting.
- `netsec/cli.py` — offline command-line interface.
- `server.py`, `web/` — localhost-only dashboard; no internet calls and no database.
- `examples/` — four fictitious text snippets with documentation-range IP addresses.
- `tests/` — unit and HTTP/API integration tests.

## What's new in v0.2

- **MGMT-07:** examines the supported IPv4 ACL referenced by each active VTY range. It recognizes Huawei basic ACLs (2000–2999) and common Cisco IOS standard ACL forms. A declared unrestricted source permit (permit any, Huawei rule … permit, or all-ones wildcard) is a policy deviation even if shadowed; no effective packet-flow analysis. Unsupported expressions, missing definitions and deny-only configurations remain UNKNOWN.
- **Remediation plan:** identifies FAIL and UNKNOWN separately. P1 = high severity FAIL; P2 = other FAIL or high UNKNOWN; P3 = other UNKNOWN. Export to CSV with proposed verification, owner and state.
- **Before/after comparison:** audit the hardened sample as current, scroll to Before / after comparison, load the weak sample as previous and click Compare. Huawei weak → hardened shows **6 resolved**, **0 regressions**, and 2 evidence-gained changes (UNKNOWN → PASS is not counted as resolved). The pass rate increases from 25% to 100%; coverage from 80% to 100%. Compare snapshots of the same device/scope. Different recognized platforms are rejected; same-device identity is not independently verified.

## Controls

| ID | Control | Severity | Meaning of pass |
|---|---|---|---|
| MGMT-01 | SSH-only VTY transport | High | Each recognized VTY block explicitly uses SSH or is explicitly disabled (Cisco). |
| MGMT-02 | Named VTY authentication | High | Explicit AAA/named or local login declaration in applicable blocks. |
| MGMT-03 | Inbound VTY ACL | High | ACL reference observed; its contents are **not** assessed. |
| MGMT-07 | Inbound ACL content | High | Supported basic/standard IPv4 ACL has a scoped permit and no recognized unrestricted permit. No live reachability verdict. |
| MGMT-04 | Idle timeout | Medium | Explicit duration between 1 second and 10 minutes, illustrative local threshold. |
| MGMT-05 | Plain HTTP disabled | Medium | Explicit disable declaration. |
| MGMT-06 | Legacy SNMP versions | High | Recognized v3 declaration and no recognized explicit legacy setting. Auth/privacy not evaluated. |
| OBS-01 | Remote log destination | Medium | Recognized destination, no explicit global log disable. |
| OBS-02 | NTP server | Medium | Recognized time server, no explicit disable. |
| VRP-01 | STelnet declared | Medium | Explicit STelnet enable declaration (Huawei demo baseline only). |
| IOS-01 | SSHv2 declared | Medium | Explicit IOS SSHv2 version selection (Cisco demo baseline only). |

## Scoring

- **PASS**: explicit positive evidence matching this demo rule.
- **FAIL**: recognized explicit deviation.
- **UNKNOWN**: missing/ambiguous evidence or unrecognized syntax. Never converted to a pass.
- **N/A**: vendor or explicitly disabled VTY scope not applicable.

Pass rate = PASS / (PASS + FAIL) × 100.
Evidence coverage = (PASS + FAIL) / (PASS + FAIL + UNKNOWN) × 100.
N/A is excluded. No denominator means not assessed. The two metrics must be read together. Severity is a demo prioritization, not a CVSS or formal ISO/DNSSI compliance score.

## CLI

```powershell
python -m netsec.cli examples/huawei_weak.cfg
python -m netsec.cli examples/cisco_weak.cfg --vendor cisco --format json
python -m netsec.cli examples/huawei_weak.cfg --format csv --output findings.csv
python -m netsec.cli examples/huawei_weak.cfg --format pdf --output audit.pdf
```

## Test

```powershell
python -m unittest discover -s tests -v
```

The tests cover sample weak/hardened cases, multiple VTY ranges, unknowns, negation, credential redaction, conflicting settings, disabled VTY, invalid input, CSV/PDF exports ACL definitions, comparison/change classification, remediation export and localhost HTTP requests. 42 automated tests passed in the development environment. The local browser was unavailable there; visual interaction of v0.2 needs to be checked locally. PDF tests are skipped if ReportLab is not installed.

## Boundaries and future improvements

- Static regex-based checks of **common indented snapshot syntax**, not a device-specific parser or a configuration compiler. Unknown syntax and defaults require manual verification. Output from a simulator or vendor device must be reviewed against its exact OS/platform version.
- Absence in an excerpt does not prove a service is disabled or a control is missing. Unknown status reflects this.
- The program does not verify physical access, interfaces, firewall rule semantics, effective ACL ordering, advanced ACL expressions, approved management sources, actual SSH algorithms, AAA reachability, SNMPv3 auth/privacy, time sync, logging delivery or compliance scope. "100%" refers only to explicit findings assessed by this narrow baseline.
- Redaction is best-effort for selected credential-related declarations. Always remove secrets, keys and sensitive content before importing. Raw text stays in the local browser and in the local request process; it is not retained by the application. Keep PDF/CSV reports private if they contain infrastructure metadata.
- The local server is for demonstration, not production. Do not expose it on a network. No data sent to third parties. No automatic remediation.
- Next iterations: version-aware parsers, full ordered ACL semantics and IPv6/extended ACL support, policy profiles, authenticated read-only collection inside a lab, additional controls, signed report integrity, and change-diff validation. Add ISO/DNSSI mappings only after reviewing the actual applicable text and scope.

## Sources

Vendor documentation was used to understand representative command patterns, not to assert a full hardening standard.

- Cisco IOS XE Software Hardening Guide: https://sec.cloudapps.cisco.com/security/center/resources/IOS_XE_hardening
- Cisco SAFE design example (SSH, ACL, logging, NTP): https://www.cisco.com/c/dam/en/us/solutions/collateral/enterprise/design-zone-security/safe-design-guide-edge-remote-access-vpn-ddos.pdf
- Huawei VTY inbound protocol examples: https://info.support.huawei.com/network/ptmngsys/Web/tsrev_s/en/content/s/09_edesk_Telnet_Login_Failure/edesk_Telnet_Login_Failure_edesk005.html
- Huawei STelnet and Telnet configuration examples: https://info.support.huawei.com/network/ptmngsys/Web/tsrev_ce/en/content/ce/03_edesk_dc_telnet_login_failure/edesk_dc_telnet_login_failure_edesk002.html
- Huawei bound VTY ACL inspection: https://info.support.huawei.com/network/ptmngsys/Web/tsrev_ce/en/content/ce/03_edesk_dc_telnet_login_failure/edesk_dc_telnet_login_failure_edesk004.html
- Cisco IOS standard/extended ACL overview: https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-access-list-ov-0.pdf
- Huawei SNMP management overview: https://info.support.huawei.com/DpinfoAppDoc/pro_erp_slice001/doc/qrcode/01076363/en/en-us_topic_0000001443636130.html

## Portfolio caption (only after you run, understand and validate the project)

**Network Security & Compliance Auditor | Python, HTML/CSS/JavaScript**

Built a read-only prototype assessing 11 configuration controls across synthetic Huawei VRP and Cisco IOS-style samples, with evidence-based findings, explicit unknown handling, pass rate/coverage, before/after comparison and prioritized remediation reports. Implemented automated unit and API tests.

No real network equipment was used or accessed. Disclose AI/Codex assistance accurately if asked. This project is a practice and portfolio prototype, not a production deployment or official security certification.
