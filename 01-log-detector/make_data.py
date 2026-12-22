#!/usr/bin/env python3
"""Generate one day of synthetic audit events for a fictional payments API.

No real system is touched and no attack is run anywhere. The events are
invented so that the detectors in detect.py can be measured against known
ground truth: we know exactly which records are the signal and which are
noise, which is what makes the precision numbers in the report meaningful.
"""
import datetime as dt
import json
import random

random.seed(20261220)
START = dt.datetime(2026, 12, 20, 0, 0, 0)

USERS = [f"u_{n:04d}" for n in range(1000, 1060)]
GOOD_IPS = [f"203.0.113.{n}" for n in range(10, 34)]
MONITOR_IP = "192.0.2.10"
BURST_IP = "198.51.100.23"
DEPLOY_IP = "10.0.4.7"

events = []


def stamp(minute, second=0):
    return (START + dt.timedelta(minutes=minute, seconds=second)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def add(minute, second, event, **fields):
    rec = {"ts": stamp(minute, second), "event": event}
    rec.update(fields)
    events.append(rec)


# --- baseline: ordinary authenticated traffic ------------------------------
for _ in range(520):
    add(
        random.randint(0, 1439),
        random.randint(0, 59),
        "api.request",
        actor=random.choice(USERS),
        ip=random.choice(GOOD_IPS),
        method=random.choice(["GET", "GET", "GET", "POST"]),
        path=random.choice(
            ["/api/v1/accounts", "/api/v1/transfers", "/api/v1/statements"]
        ),
        status=random.choice([200, 200, 200, 200, 201, 204]),
        outcome="ok",
        latency_ms=random.randint(40, 400),
    )

# ordinary mistyped passwords, spread across the day
for _ in range(18):
    add(
        random.randint(0, 1439),
        random.randint(0, 59),
        "auth.login",
        actor=random.choice(USERS),
        ip=random.choice(GOOD_IPS),
        method="POST",
        path="/api/v1/sessions",
        status=401,
        outcome="denied",
        latency_ms=random.randint(30, 120),
        detail="bad_password",
    )

# --- confounder 1: uptime monitor, isolated 401s, never a burst -----------
for minute in range(0, 1440, 5):
    add(
        minute,
        3,
        "api.request",
        actor="svc_monitor",
        ip=MONITOR_IP,
        method="GET",
        path="/api/v1/health",
        status=200,
        outcome="ok",
        latency_ms=12,
    )
for minute in (137, 402, 907):
    add(
        minute,
        4,
        "api.request",
        actor="svc_monitor",
        ip=MONITOR_IP,
        method="GET",
        path="/api/v1/health",
        status=401,
        outcome="denied",
        latency_ms=11,
        detail="token_expired",
    )

# --- scenario A: credential stuffing burst (confidentiality) --------------
# 34 denied logins from one address inside seven minutes, spread over 22
# different accounts. No session is issued: this is a prevention signal.
targets = random.sample(USERS, 22)
for i in range(34):
    add(
        613 + (i * 12) // 60,
        (i * 12) % 60,
        "auth.login",
        actor=targets[i % len(targets)],
        ip=BURST_IP,
        method="POST",
        path="/api/v1/sessions",
        status=401,
        outcome="denied",
        latency_ms=random.randint(40, 160),
        detail="bad_password",
    )

# --- scenario B: ledger reconciliation mismatch (integrity) ---------------
# txn_8842 debits 500.00 and credits 450.00: money left one account and did
# not arrive in another.
add(722, 9, "ledger.entry", txn="txn_8842", account="acct_a91", side="debit", amount=500.00)
add(722, 11, "ledger.entry", txn="txn_8842", account="acct_b27", side="credit", amount=450.00)

# control: a balanced transfer whose credit side is split with a fee
add(735, 21, "ledger.entry", txn="txn_8901", account="acct_a14", side="debit", amount=120.00)
add(735, 22, "ledger.entry", txn="txn_8901", account="acct_c03", side="credit", amount=116.40)
add(735, 22, "ledger.entry", txn="txn_8901", account="acct_fee", side="credit", amount=3.60)

# 30 ordinary balanced transfers
for n in range(30):
    txn = f"txn_{9000 + n}"
    amount = round(random.uniform(5, 800), 2)
    minute = random.randint(0, 1439)
    add(minute, random.randint(0, 59), "ledger.entry", txn=txn,
        account=f"acct_x{n}", side="debit", amount=amount)
    add(minute, random.randint(0, 59), "ledger.entry", txn=txn,
        account=f"acct_y{n}", side="credit", amount=amount)

# --- scenario C: error-rate spike on transfers (availability) -------------
for i in range(28):
    add(1001 + i // 14, (i * 4) % 60, "api.request",
        actor=random.choice(USERS), ip=random.choice(GOOD_IPS),
        method="POST", path="/api/v1/transfers", status=502, outcome="error",
        latency_ms=random.randint(2000, 9000))
for i in range(14):
    add(1001 + i // 7, (i * 4) % 60, "api.request",
        actor=random.choice(USERS), ip=random.choice(GOOD_IPS),
        method="POST", path="/api/v1/transfers", status=201, outcome="ok",
        latency_ms=random.randint(60, 300))

# --- confounder 2: deploy window, every request fails, but only six -------
# 100% error rate on a tiny sample. This is the case a naive rule flags and
# a rate-with-minimum-volume rule correctly leaves alone.
for i in range(6):
    add(120, i * 20, "api.request", actor="svc_deploy", ip=DEPLOY_IP,
        method="POST", path="/api/v1/transfers", status=502, outcome="error",
        latency_ms=random.randint(1500, 4000))

events.sort(key=lambda e: (e["ts"], e["event"]))
for rec in events:
    print(json.dumps(rec, separators=(",", ":")))
