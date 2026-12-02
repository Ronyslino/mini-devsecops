"""Run the stages on a project folder, apply the policy gate, write JSON + SARIF."""
from __future__ import annotations
import json
import time
from collections import Counter
from pathlib import Path
import yaml
from .stages import STAGES, ROOT

ORDER = ["critical", "high", "medium", "low"]


def collect(target: Path, ignore):
    return [p for p in target.rglob("*") if p.is_file() and not any(part in ignore for part in p.parts)]


def run(target, policy_path=ROOT / "policy.yaml", save=True) -> dict:
    target = Path(target).resolve()
    pol = yaml.safe_load(Path(policy_path).read_text())
    files = collect(target, set(pol.get("ignore_paths", [])))
    t0, stages = time.time(), []
    for name in pol["stages"]:
        s0 = time.time()
        fs = STAGES[name](files)
        for f in fs:
            f["file"] = str(Path(f["file"]).relative_to(target))
        stages.append(dict(name=name, findings=fs, seconds=round(time.time() - s0, 3)))
    allf = [f for s in stages for f in s["findings"]]
    counts = Counter(f["severity"] for f in allf)
    gate_fail = [f"{sev}: {counts[sev]} > {limit}" for sev, limit in pol["fail_on"].items() if counts[sev] > limit]
    for s in stages:
        c = Counter(f["severity"] for f in s["findings"])
        s["status"] = "failed" if any(c[sev] > lim for sev, lim in pol["fail_on"].items()) else "passed"
    res = dict(id=time.strftime("%Y%m%d-%H%M%S"), target=target.name, files=len(files), stages=stages,
               counts={k: counts[k] for k in ORDER}, passed=not gate_fail, gate=gate_fail, seconds=round(time.time() - t0, 2))
    if save:
        (ROOT / "runs").mkdir(exist_ok=True)
        (ROOT / "runs" / f"{res['id']}-{target.name}.json").write_text(json.dumps(res, indent=2))
    return res


def to_sarif(res: dict) -> dict:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    results = [{"ruleId": f["rule"], "level": level[f["severity"]], "message": {"text": f["message"]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}, "region": {"startLine": max(1, f["line"])}}}]}
               for s in res["stages"] for f in s["findings"]]
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "mini-devsecops", "version": "1.0.0"}}, "results": results}]}
