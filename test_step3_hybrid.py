import unittest
from static_analyzer import HybridStaticAnalyzer


class TestHybridStaticAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = HybridStaticAnalyzer()

    def test_1_valid_code(self):
        code = """
import sqlite3

def get_user(uid: int):
    with sqlite3.connect("app.db") as conn:
        return conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
"""
        res = self.analyzer.analyze(code, "valid.py")
        self.assertTrue(res.is_valid_syntax)
        self.assertEqual(res.ast_metrics["functions_count"], 1)
        self.assertEqual(len(res.findings), 0)

    def test_2_syntax_error(self):
        code = "def broken(x)\n    return x"
        res = self.analyzer.analyze(code, "broken.py")
        self.assertFalse(res.is_valid_syntax)
        self.assertEqual(res.findings[0].rule_id, "SYNTAX-ERR")

    def test_3_bandit_vulnerabilities(self):
        code = """
import subprocess, hashlib
SECRET = "sk_live_1234567890"
def run(cmd):
    hashlib.md5(cmd.encode())
    subprocess.Popen(cmd, shell=True)
"""
        res = self.analyzer.analyze(code, "vuln.py")
        rule_ids = {f.rule_id for f in res.findings}
        self.assertTrue({"B105", "B324", "B602"}.intersection(rule_ids))

    def test_4_multiple_issues_no_duplicates(self):
        code = """
import os
def danger(x):
    try:
        eval(x)
    except:
        pass
"""
        res = self.analyzer.analyze(code, "multi.py")
        rule_ids = [f.rule_id for f in res.findings]
        self.assertIn("AST-BARE-EXCEPT", rule_ids)
        line_5 = [f for f in res.findings if f.line_number == 5]
        self.assertEqual(len(line_5), 1)  # Deduplicated across Bandit & AST

    def test_5_empty_and_unsupported(self):
        empty_res = self.analyzer.analyze("   ", "empty.py")
        self.assertFalse(empty_res.is_valid_syntax)

        js_res = self.analyzer.analyze("console.log('hi');", "index.js")
        self.assertEqual(js_res.language, "js")
        self.assertEqual(len(js_res.findings), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)