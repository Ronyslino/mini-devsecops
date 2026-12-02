from devsecops.pipeline import run, to_sarif, ROOT


def test_vulnerable_app_is_blocked():
    r = run(ROOT / "examples" / "vulnerable-app", save=False)
    assert not r["passed"]
    assert r["counts"] == {"critical": 5, "high": 8, "medium": 7, "low": 1}
    rules = {f["rule"] for s in r["stages"] for f in s["findings"]}
    assert {"PY007", "PY004", "SEC001", "CVE-2020-14343", "CMP002", "DKR004"} <= rules


def test_fixed_app_passes():
    r = run(ROOT / "examples" / "fixed-app", save=False)
    assert r["passed"] and sum(r["counts"].values()) == 0


def test_sarif_is_valid_shape():
    s = to_sarif(run(ROOT / "examples" / "vulnerable-app", save=False))
    assert s["version"] == "2.1.0" and len(s["runs"][0]["results"]) == 21
