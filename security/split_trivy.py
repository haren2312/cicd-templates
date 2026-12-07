"""Sépare un rapport Trivy JSON en deux rapports : failles corrigeables et CVE sans correctif.

DefectDojo n'ouvre un ticket Jira que pour les failles importées comme vérifiées : le rapport
« corrigeable » est importé vérifié, l'autre non (visible dans DefectDojo, sans ticket).
Les mauvaises configurations et les secrets sont toujours actionnables : ils restent corrigeables.

Usage : python3 split_trivy.py <rapport.json> <corrigeable.json> <sans-correctif.json>
"""
import json
import sys


def split(report):
    envelope = {k: v for k, v in report.items() if k != "Results"}
    fixable, unfixable = [], []
    for result in report.get("Results") or []:
        vulns = result.get("Vulnerabilities") or []
        with_fix = [v for v in vulns if v.get("FixedVersion")]
        without_fix = [v for v in vulns if not v.get("FixedVersion")]
        rest = {k: v for k, v in result.items() if k != "Vulnerabilities"}
        if with_fix or result.get("Misconfigurations") or result.get("Secrets"):
            fixable.append({**rest, "Vulnerabilities": with_fix} if with_fix else rest)
        if without_fix:
            unfixable.append({k: v for k, v in result.items()
                              if k not in ("Vulnerabilities", "Misconfigurations", "Secrets")}
                             | {"Vulnerabilities": without_fix})
    return {**envelope, "Results": fixable}, {**envelope, "Results": unfixable}


def main(src, fixable_path, unfixable_path):
    with open(src) as f:
        fixable, unfixable = split(json.load(f))
    for path, data in ((fixable_path, fixable), (unfixable_path, unfixable)):
        with open(path, "w") as f:
            json.dump(data, f)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
