# Security portfolio: logs, the CIA triad, and API authorization

Two projects, built to cover a security internship description line by line
rather than to look impressive. Each one produces something a reviewer can read
in five minutes: a findings table, the evidence behind it, and the fix.

## What each requirement is answered by

| Requirement | Where it is demonstrated |
|---|---|
| Confidentiality, integrity, availability | `01-log-detector`: three detectors, each mapped to one leg of the triad. `02-wallet-api-security`: every finding labelled with its impact. |
| Authentication vs authorization | `02`: V1, V2 and V4 are all cases where the caller was authenticated and never authorized. |
| Least privilege | `02`: F4 scopes the refund endpoint to admins. F1 scopes account reads to the owner. |
| OWASP Top 10 | `02`: findings mapped to the OWASP API Security Top 10 (API1, API5, API6, API8). |
| Encryption basics | `02`: V6, unsalted SHA-256 replaced with bcrypt, with the hashing-versus-encryption reasoning written out. |
| Threat modeling | `02`: the findings table is a threat model with evidence. `01`: each finding lists the benign explanations that produce the same signal. |
| Python | Both projects, standard library and FastAPI. |
| Git and the command line | This repository. |
| Networking, HTTP, APIs | `02`: a REST API with status codes, bearer tokens, transactions and idempotency. |
| Reading code and logs | `02` is a code review. `01` is log parsing and detection. |

## 01: payments audit log detector

Parses 976 audit events from a fictional payments API and runs three detectors,
each tied to one leg of the CIA triad: a credential-stuffing burst
(confidentiality), a ledger reconciliation mismatch (integrity), and an endpoint
error-rate spike (availability).

The output is an incident report with the supporting records, a confidence
level, the benign explanations that look identical, and the control to put in
place.

The part that matters most is the non-detections. Two confounders sit in the data
on purpose, a monitoring probe with stray 401s and a deploy window where every
request failed, and the self-test asserts that neither fires. A rule that alerts
on any 401 pages someone because a token expired. A rule that alerts on a 100%
error rate over six requests pages someone because a rollout worked as intended.

```bash
cd 01-log-detector
python3 detect.py --self-test
python3 detect.py --out sample_report.md
```

Standard library only. No dependencies.

## 02: PayFlow wallet API security review

A small payments API built twice: one deliberately vulnerable build, one fixed
build that differs only in the marked lines.

Six findings, reproduced with evidence and then fixed:

- broken object level authorization on an account read (confidentiality)
- broken object level authorization on the transfer source (integrity)
- a double spend through a read-then-write race (integrity)
- broken function level authorization on an admin endpoint (integrity)
- a replayed transfer that moves the money twice (integrity)
- unsalted SHA-256 password storage (confidentiality)

```bash
cd 02-wallet-api-security
pip install -r requirements.txt
python3 demo/run_demo.py --app vuln     # six checks, six confirmed
python3 demo/run_demo.py --app fixed    # six checks, all blocked
```

The demo starts its own server on localhost, seeds a fresh database, runs the
checks, and shuts it down. No third party is involved.

## How to review this in five minutes

1. Read the findings table in `02-wallet-api-security/README.md`.
2. Read `02-wallet-api-security/evidence/vulnerable_run.txt`, then
   `evidence/fixed_run.txt`.
3. Run `diff app/vuln_app.py app/fixed_app.py` in `02`.
4. Read `01-log-detector/sample_report.md`, then the "non-detections" section of
   its README.
