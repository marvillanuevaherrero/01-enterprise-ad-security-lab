import json, tempfile, unittest
from pathlib import Path
from datetime import date
from src.ad_audit import assess, report
class ADTests(unittest.TestCase):
    def setUp(self):
        self.data=json.loads(Path("fixtures/domain_snapshot.json").read_text())
    def test_findings(self):
        f=assess(self.data,date(2026,12,17))
        ids={x["id"] for x in f}
        self.assertIn("AD-02:corp.example.test",ids)
        self.assertIn("AD-06:bob",ids)
        self.assertIn("AD-04:alice",ids)
        self.assertNotIn("AD-04:retired",ids)
        self.assertIn("AD-07:new-hire",ids)
    def test_policy_remediation(self):
        self.data["policy"]["lockout_threshold"]=5
        self.assertFalse(any(f["rule"]=="AD-02" for f in assess(self.data,date(2026,12,17))))
    def test_report(self):
        with tempfile.TemporaryDirectory() as d:
            f=report(self.data,date(2026,12,17),Path(d))
            result=json.loads((Path(d)/"findings.json").read_text())
            self.assertEqual(len(f),sum(result["summary"].values()))
    def test_duplicate_user(self):
        self.data["users"].append(self.data["users"][0])
        with self.assertRaises(ValueError): assess(self.data,date(2026,12,17))
