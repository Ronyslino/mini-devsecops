# mini-devsecops — a security pipeline you can read in one sitting

![tests](https://github.com/Ronyslino/mini-devsecops/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.11%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

A compact **DevSecOps platform**: four security stages run on any project folder, a **policy gate** decides whether the
build can ship, results are kept as pipeline runs in a web dashboard and exported as **SARIF** for GitHub code scanning.
It is a learning project that shows the mechanics behind tools like Semgrep, Gitleaks, pip-audit and Hadolint.

![Vulnerable app run](docs/screenshots/run-vulnerable.png)

## Stages

| Stage | What it checks | Examples |
|---|---|---|
| **SAST** | Python AST analysis + JavaScript patterns | SQL built with f-strings, `shell=True`, `eval`, `pickle.loads`, `yaml.load`, MD5/SHA1, `verify=False`, Flask debug, `innerHTML` |
| **Secrets** | known token formats + high-entropy assignments | AWS keys, GitHub/Slack/Stripe tokens, private keys, hard-coded passwords |
| **Dependencies** | `requirements.txt` and `package.json` against an advisory list | Flask CVE-2023-30861, PyYAML CVE-2020-14343, lodash CVE-2021-23337 … |
| **IaC** | Dockerfile and docker-compose | `:latest` images, running as root, secrets in `ENV`, `privileged: true`, Docker socket mounts |
| **Policy gate** | `policy.yaml` | block the build if there is any critical or high finding |

## Architecture

```mermaid
flowchart LR
  R[Repository] --> S1[SAST] & S2[Secrets] & S3[Dependencies] & S4[IaC]
  S1 & S2 & S3 & S4 --> G{Policy gate}
  G -->|pass| OK[Ship]
  G -->|block| NO[Fail CI · exit 1]
  G --> J[(runs/*.json)] --> D[Dashboard]
  G --> SF[SARIF → GitHub code scanning]
```

## Quick start

```bash
git clone https://github.com/Ronyslino/mini-devsecops.git
cd mini-devsecops
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py                                     # http://127.0.0.1:5000
```

CLI (exit code 1 when the gate fails, so it works in any CI):

```bash
python -m devsecops examples/vulnerable-app
python -m devsecops examples/fixed-app
python -m devsecops /path/to/your/project --sarif results.sarif
pytest -q
```

A ready-made GitHub Actions job is in [`docs/github-action-example.yml`](docs/github-action-example.yml).

## Try it

1. Open the dashboard and press **Run on vulnerable-app**: all four stages fail and the gate **blocks** the build.
2. Read each finding with its file and line, then compare with `examples/fixed-app`, which has the same features written safely.
3. Press **Run on fixed-app**: 0 findings, the gate **passes**.
4. **Download SARIF** and upload it to GitHub code scanning, or point the CLI at one of your own projects.
5. Change `policy.yaml` (for example allow 2 high findings) and run again.

## Expected results

| Project | Critical | High | Medium | Low | Gate |
|---|---|---|---|---|---|
| `examples/vulnerable-app` | 5 | 8 | 7 | 1 | ✗ blocked |
| `examples/fixed-app` | 0 | 0 | 0 | 0 | ✓ passed |

`vulnerable-app` is intentionally insecure (SQL injection, command injection, unsafe deserialisation, a committed key,
outdated dependencies, a privileged container). The key used is AWS's public documentation example, not a real credential.

## Screenshots

| Pipeline runs | Fixed app passes |
|---|---|
| ![Runs](docs/screenshots/runs.png) | ![Fixed](docs/screenshots/run-fixed.png) |

## Project structure

```
devsecops/stages.py     the four scanners
devsecops/pipeline.py   orchestration, policy gate, SARIF export
policy.yaml             gate thresholds and stages
data/advisories.json    small offline advisory list (real CVEs)
examples/               vulnerable and fixed sample apps
app.py                  Flask dashboard
```

## Limitations

- The advisory list is a small offline sample; real pipelines should query OSV / pip-audit / npm audit.
- SAST rules are deliberately few and readable; they produce false negatives on complex code paths.

## Author

**Ronys Lino Madeira** — AI & cybersecurity engineer, founder of [TOVSEC](https://tovsec.com). MIT licence.
