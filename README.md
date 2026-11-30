# MediSecure – secure medical web application (cybersecurity mini-project)

Patients book appointments, doctors manage consultations and write **encrypted** records,
an administrator manages accounts. Every security mechanism is isolated in `app/security.py`
and tested in `tests/test_security.py`.

## Quick start
```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python seed.py --reset               # demo data
python run.py                        # http://127.0.0.1:5000
python -m pytest -v tests/           # 21 tests (12 secure + 9 baseline)
```
Optional: `bash scripts/gen_cert.sh && python run.py --https` (https://127.0.0.1:5443),
insecure baseline for before/after demos: `python insecure_baseline/app_insecure.py` (http://127.0.0.1:5001).

## Demo accounts (local prototype only)
| Role | Username | Password |
|---|---|---|
| Admin | admin | Admin-Secure#2026 |
| Doctor | dr.martin (treats Alice) | Martin-Clinic#2026 |
| Doctor | dr.lindqvist (treats Bob, Carol) | Lindqvist-Clinic#2026 |
| Patient | alice / bob / carol | Alice-Patient#2026 / Bob-Patient#2026 / Carol-Patient#2026 |

## Security controls → file
| Control | Where |
|---|---|
| Argon2id hashing, password policy | `app/security.py` §1–2 |
| Lockout, per-IP throttle, generic errors, session regeneration | `app/routes_auth.py` |
| Session validation, timeouts, revocation, CSRF, security headers | `app/__init__.py` |
| RBAC table + `require_permission` decorator | `app/security.py` §5 |
| Object-level checks (owner / care relationship) | `app/routes_patient.py`, `app/routes_doctor.py` |
| AES-256-GCM + AAD for medical data | `app/security.py` §3 |
| HMAC-chained audit log | `app/security.py` §4, `/admin/audit` |
| Parameterised SQL, schema constraints, file permissions | `app/db.py` |

## Layout
```
app/                 secure application (Flask)
insecure_baseline/   deliberately vulnerable version (demo only, localhost)
tests/               security test cases (secure) + same attacks on baseline
scripts/             gen_cert.sh, log_triage.sh, insider_demo.py
docs/                report (.docx/.pdf), screenshots, tool outputs, diagram
```
`instance/` (DB + keys) and `logs/` are created at first start and must never be committed.
