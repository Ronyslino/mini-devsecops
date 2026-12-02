"""The four security stages. Each returns a list of findings: dict(stage, rule, severity, file, line, message)."""
from __future__ import annotations
import ast
import json
import math
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _f(stage, rule, sev, file, line, msg):
    return dict(stage=stage, rule=rule, severity=sev, file=str(file), line=line, message=msg)


# ---------- SAST (Python AST + JS patterns)
class _PyVisitor(ast.NodeVisitor):
    def __init__(self, path):
        self.p, self.out = path, []

    def visit_Call(self, n):
        name = ast.unparse(n.func)
        if name in ("eval", "exec"):
            self.out.append(_f("sast", "PY001", "high", self.p, n.lineno, f"Use of {name}() can execute untrusted input"))
        if name in ("pickle.loads", "pickle.load"):
            self.out.append(_f("sast", "PY002", "high", self.p, n.lineno, "Deserialising with pickle is unsafe on untrusted data"))
        if name in ("yaml.load",) and not any(k.arg == "Loader" and "Safe" in ast.unparse(k.value) for k in n.keywords):
            self.out.append(_f("sast", "PY003", "high", self.p, n.lineno, "yaml.load without SafeLoader"))
        if name.startswith("subprocess.") and any(k.arg == "shell" and getattr(k.value, "value", False) is True for k in n.keywords):
            self.out.append(_f("sast", "PY004", "high", self.p, n.lineno, "subprocess with shell=True (command injection)"))
        if name in ("os.system", "os.popen"):
            self.out.append(_f("sast", "PY005", "medium", self.p, n.lineno, f"{name} runs a shell command"))
        if name in ("hashlib.md5", "hashlib.sha1"):
            self.out.append(_f("sast", "PY006", "medium", self.p, n.lineno, f"Weak hash {name.split('.')[1].upper()}"))
        if name.endswith(".execute") and n.args and isinstance(n.args[0], (ast.JoinedStr, ast.BinOp)):
            self.out.append(_f("sast", "PY007", "critical", self.p, n.lineno, "SQL built with string formatting (SQL injection)"))
        if name.endswith(".run") and any(k.arg == "debug" and getattr(k.value, "value", False) is True for k in n.keywords):
            self.out.append(_f("sast", "PY008", "medium", self.p, n.lineno, "Flask debug mode enabled"))
        if name.startswith("requests.") and any(k.arg == "verify" and getattr(k.value, "value", True) is False for k in n.keywords):
            self.out.append(_f("sast", "PY009", "medium", self.p, n.lineno, "TLS verification disabled"))
        self.generic_visit(n)


JS_RULES = [("JS001", "high", r"\beval\s*\(", "Use of eval()"),
            ("JS002", "medium", r"\.innerHTML\s*=", "Assignment to innerHTML (XSS risk)"),
            ("JS003", "medium", r"document\.write\s*\(", "document.write (XSS risk)")]


def sast(files):
    out = []
    for p in files:
        if p.suffix == ".py":
            try:
                v = _PyVisitor(p); v.visit(ast.parse(p.read_text(errors="ignore"))); out += v.out
            except SyntaxError:
                pass
        elif p.suffix in (".js", ".ts", ".html"):
            for i, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
                for rid, sev, rx, msg in JS_RULES:
                    if re.search(rx, line):
                        out.append(_f("sast", rid, sev, p, i, msg))
    return out


# ---------- secrets
SECRET_RULES = [("SEC001", "critical", r"AKIA[0-9A-Z]{16}", "AWS access key id"),
                ("SEC002", "critical", r"gh[pousr]_[A-Za-z0-9]{36,}", "GitHub token"),
                ("SEC003", "critical", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key"),
                ("SEC004", "high", r"xox[baprs]-[A-Za-z0-9-]{10,}", "Slack token"),
                ("SEC005", "high", r"sk_live_[A-Za-z0-9]{20,}", "Stripe live secret key")]
GENERIC = re.compile(r"(?i)(password|passwd|secret|api_?key|token)\s*[:=]\s*['\"]([^'\"]{8,})['\"]")


def _entropy(s):
    return -sum(s.count(c) / len(s) * math.log2(s.count(c) / len(s)) for c in set(s))


def secrets(files):
    out = []
    for p in files:
        if p.suffix in (".png", ".jpg", ".gif", ".zip", ".pdf"):
            continue
        for i, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
            for rid, sev, rx, msg in SECRET_RULES:
                if re.search(rx, line):
                    out.append(_f("secrets", rid, sev, p, i, msg + " committed to the repository"))
            m = GENERIC.search(line)
            if m and _entropy(m.group(2)) > 3.0 and "os.environ" not in line and "getenv" not in line:
                out.append(_f("secrets", "SEC010", "high", p, i, f"Hard-coded {m.group(1).lower()} (entropy {_entropy(m.group(2)):.1f})"))
    return out


# ---------- dependencies
def _ver(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def dependencies(files, db_path=ROOT / "data" / "advisories.json"):
    db = json.loads(Path(db_path).read_text())
    out = []
    for p in files:
        deps = []
        if p.name == "requirements.txt":
            for i, line in enumerate(p.read_text().splitlines(), 1):
                m = re.match(r"\s*([A-Za-z0-9_.-]+)\s*==\s*([0-9][^\s;#]*)", line)
                if m:
                    deps.append(("pypi", m.group(1).lower(), m.group(2), i))
        elif p.name == "package.json":
            pj = json.loads(p.read_text())
            for name, v in {**pj.get("dependencies", {}), **pj.get("devDependencies", {})}.items():
                deps.append(("npm", name.lower(), v.lstrip("^~="), 1))
        for eco, name, ver, line in deps:
            for adv in db[eco]:
                if adv["package"] == name and _ver(ver) < _ver(adv["fixed"]):
                    out.append(_f("dependencies", adv["id"], adv["severity"], p, line,
                                  f"{name} {ver}: {adv['summary']} (fixed in {adv['fixed']})"))
    return out


# ---------- infrastructure as code
def iac(files):
    out = []
    for p in files:
        if p.name.startswith("Dockerfile"):
            text = p.read_text()
            lines = text.splitlines()
            for i, l in enumerate(lines, 1):
                if re.match(r"(?i)FROM\s+\S+:latest|FROM\s+[^:@\s]+\s*$", l):
                    out.append(_f("iac", "DKR001", "medium", p, i, "Base image not pinned to a version"))
                if re.match(r"(?i)ADD\s+https?://", l):
                    out.append(_f("iac", "DKR002", "medium", p, i, "ADD from a URL: use curl + checksum instead"))
                if re.match(r"(?i)ENV\s+.*(PASSWORD|SECRET|TOKEN|KEY)\s*=", l):
                    out.append(_f("iac", "DKR003", "high", p, i, "Secret stored in an image ENV"))
            if not re.search(r"(?im)^USER\s+(?!root\b)\S+", text):
                out.append(_f("iac", "DKR004", "high", p, 1, "Container runs as root (no non-root USER)"))
            if not re.search(r"(?im)^HEALTHCHECK", text):
                out.append(_f("iac", "DKR005", "low", p, 1, "No HEALTHCHECK"))
        if p.name in ("docker-compose.yml", "compose.yaml", "docker-compose.yaml"):
            for i, l in enumerate(p.read_text().splitlines(), 1):
                if re.search(r"privileged:\s*true", l):
                    out.append(_f("iac", "CMP001", "critical", p, i, "Privileged container"))
                if re.search(r"/var/run/docker\.sock", l):
                    out.append(_f("iac", "CMP002", "critical", p, i, "Docker socket mounted into a container"))
    return out


STAGES = {"sast": sast, "secrets": secrets, "dependencies": dependencies, "iac": iac}
