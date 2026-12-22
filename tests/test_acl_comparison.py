import unittest
from pathlib import Path
from netsec.audit import audit
from netsec.comparison import compare,plan
from netsec.report import remediation_csv_bytes

ROOT=Path(__file__).resolve().parents[1]
def sample(s): return (ROOT/"examples"/(s+".cfg")).read_text()
def acl_result(config,vendor="auto"):
    return next(f for f in audit(config,vendor)["findings"] if f["id"]=="MGMT-07")

class TestACL(unittest.TestCase):
    def test_huawei_acl_reference_only_unknown(self):
        r=acl_result("sysname LAB\nuser-interface vty 0 4\n acl 2000 inbound\n")
        self.assertEqual(r["status"],"UNKNOWN")
    def test_huawei_implicit_any(self):
        r=acl_result("sysname LAB\nacl number 2000\n rule 5 permit\n#\nuser-interface vty 0 4\n acl 2000 inbound\n")
        self.assertEqual(r["status"],"FAIL")
    def test_huawei_wildcard_all(self):
        r=acl_result("sysname LAB\nacl 2000\n rule 5 permit source 192.0.2.10 255.255.255.255\n#\nuser-interface vty 0 4\n acl 2000 inbound\n")
        self.assertEqual(r["status"],"FAIL")
    def test_huawei_scoped_and_deny(self):
        r=acl_result(sample("huawei_hardened"))
        self.assertEqual(r["status"],"PASS")
        self.assertTrue(any("rule 5 permit source" in s for s in r["evidence"]))
    def test_unknown_unsupported_huawei(self):
        r=acl_result("sysname LAB\nacl 2000\n rule 5 permit source 192.0.2.1 0 time-range lab\n#\nuser-interface vty 0 4\n acl 2000 inbound\n")
        self.assertEqual(r["status"],"UNKNOWN")
    def test_acl_unused_not_flagged(self):
        r=acl_result(sample("huawei_hardened")+"\nacl number 2001\n rule 5 permit source any\n#\n")
        self.assertEqual(r["status"],"PASS")
    def test_cisco_named_standard(self):
        r=acl_result("hostname LAB\nip access-list standard MGMT\n 10 permit host 192.0.2.1\n 20 deny any\n!\nline vty 0 4\n access-class MGMT in\n")
        self.assertEqual(r["status"],"PASS")
    def test_cisco_numbered_any(self):
        r=acl_result("hostname LAB\naccess-list 10 permit any\n!\nline vty 0 4\n access-class 10 in\n")
        self.assertEqual(r["status"],"FAIL")
    def test_cisco_numbered_scope(self):
        r=acl_result("hostname LAB\naccess-list 10 permit 192.0.2.0 0.0.0.255\naccess-list 10 deny any\n!\nline vty 0 4\n access-class 10 in\n")
        self.assertEqual(r["status"],"PASS")
    def test_cisco_extended_is_unknown(self):
        r=acl_result("hostname LAB\nip access-list extended EX\n permit ip any any\n!\nline vty 0 4\n access-class EX in\n")
        self.assertEqual(r["status"],"UNKNOWN")
    def test_deny_only_unknown(self):
        r=acl_result("hostname LAB\naccess-list 10 deny any\n!\nline vty 0 4\n access-class 10 in\n")
        self.assertEqual(r["status"],"UNKNOWN")
    def test_conflicting_binding_unknown(self):
        r=acl_result("hostname LAB\naccess-list 10 permit 192.0.2.1\n!\nline vty 0 4\n access-class 10 in\n no access-class 10 in\n")
        self.assertEqual(r["status"],"UNKNOWN")
    def test_all_vty_disabled(self):
        r=acl_result("hostname LAB\nline vty 0 15\n transport input none\n")
        self.assertEqual(r["status"],"N/A")
    def test_acl_body_outside_section_not_used(self):
        r=acl_result("hostname LAB\nip access-list standard 10\n 10 permit host 192.0.2.1\n!\ninterface eth0\n permit any\n!\nline vty 0 4\n access-class 10 in\n")
        self.assertEqual(r["status"],"PASS")

class TestComparison(unittest.TestCase):
    def test_resolved_versus_evidence_gained(self):
        result=compare(sample("huawei_weak"),sample("huawei_hardened"))
        self.assertEqual(result["resolved"],6)
        self.assertEqual(result["regressed"],0)
        self.assertEqual(sum(c["classification"]=="EVIDENCE_GAINED" for c in result["changes"]),2)
        self.assertEqual(result["plan"],[])
    def test_regression(self):
        before=sample("huawei_hardened")
        after=before.replace("protocol inbound ssh","protocol inbound all",1)
        result=compare(before,after)
        self.assertEqual(result["regressed"],1)
        self.assertEqual(result["after"]["score"],90)
    def test_different_vendor(self):
        for selected in ("auto","huawei"):
            with self.assertRaises(ValueError):
                compare(sample("huawei_weak"),sample("cisco_hardened"),selected)
    def test_plan_priority_and_csv(self):
        r=audit(sample("huawei_weak"));rows=plan(r)
        self.assertEqual(len(rows),8)
        self.assertEqual([x["priority"] for x in rows],sorted(x["priority"] for x in rows))
        self.assertEqual([x for x in rows if x["id"]=="MGMT-03"][0]["kind"],"Validate evidence")
        self.assertIn(b"MGMT-07",remediation_csv_bytes(r))

if __name__=="__main__": unittest.main()
