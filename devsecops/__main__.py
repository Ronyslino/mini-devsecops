"""CLI: python -m devsecops <folder> [--sarif out.sarif]   exit code 1 if the policy gate fails (use it in CI)."""
import argparse, json, sys
from .pipeline import run, to_sarif

ap = argparse.ArgumentParser()
ap.add_argument("target")
ap.add_argument("--sarif")
a = ap.parse_args()
r = run(a.target)
for s in r["stages"]:
    print(f"[{s['status'].upper():6}] {s['name']:13} {len(s['findings'])} findings")
    for f in s["findings"]:
        print(f"         {f['severity']:8} {f['rule']:15} {f['file']}:{f['line']}  {f['message']}")
print(f"\n{r['files']} files · {r['counts']} · gate: {'PASSED' if r['passed'] else 'FAILED ' + '; '.join(r['gate'])}")
if a.sarif:
    json.dump(to_sarif(r), open(a.sarif, "w"), indent=2)
sys.exit(0 if r["passed"] else 1)
