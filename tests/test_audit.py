import json
import unittest
from pathlib import Path
from netsec.audit import audit, detect_vendor, MAX_BYTES
from netsec.report import csv_bytes, pdf_bytes

ROOT=Path(__file__).resolve().parents[1]
def sample(name):
    return (ROOT/"examples"/f"{name}.cfg").read_text()
def findings(r):
    return {x["id"]:x for x in r["findings"]}

class TestAudit(unittest.TestCase):
    def test_huawei_weak(self):
        r=audit(sample("huawei_weak"))
        self.assertEqual(r["counts"],{"PASS":2,"FAIL":6,"UNKNOWN":2,"N/A":1})
        self.assertEqual(r["score"],25.0)
        self.assertEqual(r["coverage"],80.0)
    def test_huawei_hardened(self):
        r=audit(sample("huawei_hardened"))
        self.assertEqual(r["counts"],{"PASS":10,"FAIL":0,"UNKNOWN":0,"N/A":1})
    def test_cisco_weak(self):
        r=audit(sample("cisco_weak"))
        self.assertEqual(r["counts"],{"PASS":0,"FAIL":8,"UNKNOWN":2,"N/A":1})
        self.assertNotIn("DEMO_PLACEHOLDER",json.dumps(r))
    def test_cisco_hardened(self):
        self.assertEqual(audit(sample("cisco_hardened"))["counts"],{"PASS":10,"FAIL":0,"UNKNOWN":0,"N/A":1})
    def test_unknown_not_pass(self):
        r=audit("hostname ONLY\n")
        self.assertIsNone(r["score"])
        self.assertEqual(r["coverage"],0)
        self.assertEqual(r["counts"]["UNKNOWN"],10)
    def test_scope_all_vty_ranges(self):
        r=audit("hostname LAB\nline vty 0 4\n transport input ssh\n!\nline vty 5 15\n transport input all\n!")
        self.assertEqual(findings(r)["MGMT-01"]["status"],"FAIL")
    def test_missing_second_vty(self):
        r=audit("hostname LAB\nline vty 0 4\n transport input ssh\n!\nline vty 5 15\n login local\n!")
        self.assertEqual(findings(r)["MGMT-01"]["status"],"UNKNOWN")
    def test_negation_global(self):
        r=audit("sysname LAB\nundo http server enable\n")
        self.assertEqual(findings(r)["MGMT-05"]["status"],"PASS")
    def test_conflicting_global(self):
        r=audit("hostname LAB\nip http server\nno ip http server\n")
        self.assertEqual(findings(r)["MGMT-05"]["status"],"UNKNOWN")
    def test_disabled_vty(self):
        r=audit("hostname LAB\nline vty 0 15\n transport input none\n!")
        f=findings(r)
        self.assertEqual(f["MGMT-01"]["status"],"PASS")
        self.assertEqual(f["MGMT-02"]["status"],"N/A")
        self.assertEqual(f["MGMT-03"]["status"],"N/A")
    def test_invalid_timeout(self):
        r=audit("sysname LAB\nuser-interface vty 0 4\n idle-timeout 1 99\n#")
        self.assertEqual(findings(r)["MGMT-04"]["status"],"UNKNOWN")
    def test_non_vty_lines_ignored(self):
        r=audit("hostname LAB\ninterface Ethernet0\n transport input ssh\n!\nline vty 0 4\n login local\n!")
        self.assertEqual(findings(r)["MGMT-01"]["status"],"UNKNOWN")
    def test_source_comments_not_evidence(self):
        r=audit("hostname LAB\n! ip http server\n! logging host 192.0.2.2\n")
        self.assertEqual(findings(r)["MGMT-05"]["status"],"UNKNOWN")
    def test_legacy_even_v3_present(self):
        r=audit("sysname LAB\nsnmp-agent sys-info version v3\nsnmp-agent community read VERY_SECRET\n")
        self.assertEqual(findings(r)["MGMT-06"]["status"],"FAIL")
        self.assertNotIn("VERY_SECRET",json.dumps(r))
    def test_vendor_ambiguity(self):
        with self.assertRaises(ValueError): detect_vendor("sysname X\nhostname Y")
    def test_input_validation(self):
        for value in ("", " ", "\x00", "x"*(MAX_BYTES+1)):
            with self.subTest(size=len(value)),self.assertRaises(ValueError):audit(value,"huawei")
    def test_csv_no_raw_secret(self):
        data=csv_bytes(audit(sample("cisco_weak")))
        self.assertNotIn(b"DEMO_PLACEHOLDER",data)
        self.assertIn(b"UNKNOWN",data)
    def test_pdf_optional(self):
        try: import reportlab
        except ImportError: self.skipTest("Optional ReportLab not installed")
        data=pdf_bytes(audit(sample("huawei_weak")))
        self.assertTrue(data.startswith(b"%PDF"))
        self.assertGreater(len(data),3000)

if __name__=="__main__":
    unittest.main()
