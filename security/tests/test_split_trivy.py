"""Tests de security/split_trivy.py : sépare un rapport Trivy en CVE avec et sans correctif."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from split_trivy import split  # noqa: E402


def report(*results):
    return {"SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem", "Results": list(results)}


def vuln(vid, fixed=None):
    v = {"VulnerabilityID": vid, "PkgName": "lodash", "InstalledVersion": "4.17.15", "Severity": "HIGH"}
    if fixed is not None:
        v["FixedVersion"] = fixed
    return v


class SplitTrivyTest(unittest.TestCase):
    def test_vuln_with_fix_goes_to_fixable(self):
        r = report({"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm",
                    "Vulnerabilities": [vuln("CVE-1", "4.17.21")]})
        fixable, unfixable = split(r)
        self.assertEqual([v["VulnerabilityID"] for v in fixable["Results"][0]["Vulnerabilities"]], ["CVE-1"])
        self.assertEqual(unfixable["Results"], [])

    def test_vuln_without_fix_goes_to_unfixable(self):
        r = report({"Target": "debian", "Class": "os-pkgs", "Type": "debian",
                    "Vulnerabilities": [vuln("CVE-2"), vuln("CVE-3", "")]})
        fixable, unfixable = split(r)
        self.assertEqual(fixable["Results"], [])
        self.assertEqual([v["VulnerabilityID"] for v in unfixable["Results"][0]["Vulnerabilities"]], ["CVE-2", "CVE-3"])
        self.assertEqual(unfixable["Results"][0]["Target"], "debian")

    def test_misconfigs_and_secrets_stay_fixable(self):
        r = report({"Target": "Dockerfile", "Class": "config", "Type": "dockerfile",
                    "Misconfigurations": [{"ID": "DS002", "Severity": "HIGH"}]},
                   {"Target": "app.env", "Class": "secret", "Secrets": [{"RuleID": "aws-access-key-id"}]})
        fixable, unfixable = split(r)
        self.assertEqual(len(fixable["Results"]), 2)
        self.assertEqual(unfixable["Results"], [])

    def test_empty_report_gives_two_valid_empty_reports(self):
        for r in ({"SchemaVersion": 2, "ArtifactName": "."}, report()):
            fixable, unfixable = split(r)
            self.assertEqual(fixable["Results"], [])
            self.assertEqual(unfixable["Results"], [])
            self.assertEqual(fixable["SchemaVersion"], 2)

    def test_cli_writes_both_files(self):
        r = report({"Target": "t", "Class": "lang-pkgs", "Vulnerabilities": [vuln("CVE-1", "1"), vuln("CVE-2")]})
        with tempfile.TemporaryDirectory() as d:
            src, fx, ufx = (os.path.join(d, n) for n in ("in.json", "fix.json", "unfix.json"))
            with open(src, "w") as f:
                json.dump(r, f)
            script = os.path.join(os.path.dirname(__file__), "..", "split_trivy.py")
            subprocess.run([sys.executable, script, src, fx, ufx], check=True)
            with open(fx) as f:
                self.assertEqual(json.load(f)["Results"][0]["Vulnerabilities"][0]["VulnerabilityID"], "CVE-1")
            with open(ufx) as f:
                self.assertEqual(json.load(f)["Results"][0]["Vulnerabilities"][0]["VulnerabilityID"], "CVE-2")


if __name__ == "__main__":
    unittest.main()
