"""Pipeline dashboard.  Run: python app.py  ->  http://127.0.0.1:5000"""
import json
import os
from pathlib import Path
from flask import Flask, render_template, redirect, abort, Response
from devsecops.pipeline import run, to_sarif, ROOT

app = Flask(__name__)
TARGETS = {"vulnerable-app": ROOT / "examples" / "vulnerable-app", "fixed-app": ROOT / "examples" / "fixed-app"}


def runs():
    out = [json.loads(p.read_text()) for p in sorted((ROOT / "runs").glob("*.json"), reverse=True)]
    return out


@app.route("/")
def index():
    rs = runs()
    if not rs:
        for t in TARGETS.values():
            run(t)
        rs = runs()
    return render_template("index.html", runs=rs, targets=TARGETS)


@app.route("/run/<target>", methods=["POST", "GET"])
def trigger(target):
    if target not in TARGETS:
        abort(404)
    r = run(TARGETS[target])
    return redirect(f"/runs/{r['id']}-{r['target']}")


@app.route("/runs/<rid>")
def detail(rid):
    p = ROOT / "runs" / f"{rid}.json"
    if not p.exists():
        abort(404)
    return render_template("run.html", r=json.loads(p.read_text()), rid=rid)


@app.route("/runs/<rid>.sarif")
def sarif(rid):
    r = json.loads((ROOT / "runs" / f"{rid}.json").read_text())
    return Response(json.dumps(to_sarif(r), indent=2), mimetype="application/json")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
