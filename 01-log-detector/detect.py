#!/usr/bin/env python3
"""Detect security-relevant behaviour in payments API audit logs.

Reads JSON Lines audit events, runs three detectors, writes a Markdown
incident report.

Every finding is reported as a *potential* impact. An audit log shows a signal
or a prevention, not a confirmed compromise, so each finding carries a
confidence level and the benign explanations that produce the same shape.
Reporting a false positive as a confirmed breach is how a detection engineer
loses trust in their own alerting.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta

# --- thresholds: tuned against data/events.jsonl, see README --------------
DENIED_BURST_COUNT = 10          # denied logins from one address
DENIED_BURST_ACTORS = 5          # across at least this many accounts
DENIED_BURST_WINDOW = timedelta(minutes=5)

FIVEXX_MIN_REQUESTS = 20         # a rate over a tiny sample means nothing
FIVEXX_RATE = 0.10               # 10% of requests failing
FIVEXX_BUCKET_MIN = 5

LEDGER_TOLERANCE = 0.01          # one paisa of rounding

TS_FMT = "%Y-%m-%dT%H:%M:%SZ"


def load(path):
    events = []
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                rec["_ts"] = datetime.strptime(rec["ts"], TS_FMT)
            except (ValueError, KeyError) as exc:
                raise SystemExit(f"{path}:{lineno}: malformed event ({exc})")
            events.append(rec)
    events.sort(key=lambda e: e["_ts"])
    return events


def _span(rows):
    first, last = rows[0]["ts"], rows[-1]["ts"]
    return first if first == last else f"{first} to {last}"


# --- detector 1: access-denied burst --------------------------------------
def detect_denied_burst(events):
    """Many failed logins from one address, across many accounts, in minutes.

    This is the shape of credential stuffing: one source, many accounts, all
    rejected. Because every attempt failed, the confidentiality impact is
    potential, not realised.
    """
    denied = [
        e for e in events
        if e.get("event") == "auth.login" and e.get("outcome") == "denied"
    ]
    by_ip = defaultdict(list)
    for e in denied:
        by_ip[e.get("ip", "unknown")].append(e)

    findings = []
    for ip, rows in sorted(by_ip.items()):
        best = []
        start = 0
        for end in range(len(rows)):
            while rows[end]["_ts"] - rows[start]["_ts"] > DENIED_BURST_WINDOW:
                start += 1
            window = rows[start:end + 1]
            if (
                len(window) >= DENIED_BURST_COUNT
                and len({r.get("actor") for r in window}) >= DENIED_BURST_ACTORS
                and len(window) > len(best)
            ):
                best = window
        if not best:
            continue
        findings.append({
            "detector": "access-denied-burst",
            "title": (
                f"{len(best)} denied logins from {ip} across "
                f"{len({r.get('actor') for r in best})} accounts"
            ),
            "cia": "Confidentiality (potential)",
            "why": (
                "A successful guess hands over that customer's account data, "
                "which is a confidentiality break. Every attempt here was "
                "rejected, so no access is confirmed."
            ),
            "confidence": "High",
            "severity": "High",
            "rows": best,
            "evidence": _span(best),
            "what": (
                "One source address produced a rapid run of failed "
                "authentication attempts against many different accounts."
            ),
            "benign": [
                "A shared corporate or campus NAT address where several people mistyped passwords",
                "A mobile carrier gateway rotating users behind one egress address",
                "A password manager retrying after a client-side outage",
            ],
            "control": (
                "Rate-limit and progressively delay authentication per source address, "
                "alert the account owners on repeated failures, and block the address at the edge "
                "once the pattern crosses threshold."
            ),
        })
    return findings


# --- detector 2: ledger reconciliation mismatch ---------------------------
def detect_ledger_mismatch(events):
    """A transaction whose debits and credits do not agree.

    This is the integrity case: money left one account and did not arrive in
    another, or arrived in a different amount. The log proves the imbalance,
    not its cause, so the finding is high confidence with an open cause.
    """
    entries = [e for e in events if e.get("event") == "ledger.entry"]
    by_txn = defaultdict(list)
    for e in entries:
        by_txn[e.get("txn")].append(e)

    findings = []
    for txn, rows in sorted(by_txn.items()):
        debit = round(sum(r.get("amount", 0) for r in rows if r.get("side") == "debit"), 2)
        credit = round(sum(r.get("amount", 0) for r in rows if r.get("side") == "credit"), 2)
        delta = round(debit - credit, 2)
        if abs(delta) <= LEDGER_TOLERANCE:
            continue
        findings.append({
            "detector": "ledger-mismatch",
            "title": f"{txn} debits {debit:.2f} but credits {credit:.2f}",
            "cia": "Integrity (potential)",
            "why": (
                "Money left one account without arriving in another, so the "
                "financial record no longer matches reality. That is an "
                "integrity break. Confidentiality and availability are untouched."
            ),
            "confidence": "High",
            "severity": "High",
            "rows": rows,
            "evidence": f"unbalanced by {abs(delta):.2f}",
            "what": (
                f"Transaction {txn} has an unbalanced set of ledger entries. "
                f"The debit and credit legs differ by {abs(delta):.2f}."
            ),
            "benign": [
                "A fee or hold posted on a separate transaction id by design",
                "A partial reversal still in flight at the time of the extract",
                "A currency rounding rule applied downstream of the ledger",
            ],
            "control": (
                "Run this check as a continuous reconciliation job over every "
                "closed transaction, page on any non-zero delta, and make the ledger "
                "write path atomic so a transaction cannot close unbalanced."
            ),
        })
    return findings


# --- detector 3: error-rate spike ----------------------------------------
def detect_error_spike(events):
    """A burst of 5xx responses on one endpoint inside a five-minute bucket.

    Availability impact. Requires a minimum request volume so that a single
    failed request on a quiet endpoint is not reported as an outage.
    """
    requests = [e for e in events if e.get("event") == "api.request"]
    buckets = defaultdict(list)
    for e in requests:
        t = e["_ts"]
        bucket = t.replace(second=0, microsecond=0) - timedelta(
            minutes=t.minute % FIVEXX_BUCKET_MIN
        )
        buckets[(e.get("path"), bucket)].append(e)

    findings = []
    for (path, bucket), rows in sorted(buckets.items(), key=lambda kv: kv[0][1]):
        if len(rows) < FIVEXX_MIN_REQUESTS:
            continue
        errors = [r for r in rows if r.get("status", 0) >= 500]
        rate = len(errors) / len(rows)
        if rate < FIVEXX_RATE:
            continue
        findings.append({
            "detector": "error-rate-spike",
            "title": (
                f"{path} returned 5xx on {len(errors)} of {len(rows)} requests "
                f"({rate:.0%}) in a {FIVEXX_BUCKET_MIN}-minute window"
            ),
            "cia": "Availability (potential)",
            "why": (
                "Customers cannot move money while the endpoint fails, which is "
                "an availability break. No data is changed or disclosed."
            ),
            "confidence": "Medium",
            "severity": "Medium",
            "rows": errors,
            "evidence": f"window starting {bucket.strftime(TS_FMT)}",
            "what": (
                f"One endpoint failed a large share of requests inside a single "
                f"{FIVEXX_BUCKET_MIN}-minute window, while other endpoints stayed healthy."
            ),
            "benign": [
                "A deploy or config push that briefly broke one dependency",
                "A downstream ledger or bank-rail timeout under load",
                "A capacity limit reached during a legitimate traffic peak",
            ],
            "control": (
                "Alert on the error-rate delta against that endpoint's own baseline "
                "rather than a fixed number, and tie the alert to the deploy log so a "
                "known bad rollout is labelled automatically."
            ),
        })
    return findings


def analyse(events):
    findings = []
    findings += detect_denied_burst(events)
    findings += detect_ledger_mismatch(events)
    findings += detect_error_spike(events)
    return findings


# --- report ---------------------------------------------------------------
def render(events, findings):
    out = []
    first, last = events[0]["ts"], events[-1]["ts"]
    out.append("# Payments API audit log: incident report")
    out.append("")
    out.append(
        f"Source: `data/events.jsonl`, {len(events)} events from {first} to {last}."
    )
    out.append("")
    out.append("## Summary")
    out.append("")
    out.append("| # | Detector | Finding | CIA impact (potential) | Confidence |")
    out.append("|---|---|---|---|---|")
    for i, f in enumerate(findings, 1):
        out.append(
            f"| {i} | {f['detector']} | {f['title']} | {f['cia']} | {f['confidence']} |"
        )
    out.append("")
    for i, f in enumerate(findings, 1):
        out.append(f"## {i}. {f['detector']}: {f['title']}")
        out.append("")
        out.append(f"**What the log shows.** {f['what']}")
        out.append("")
        out.append(f"**CIA impact (potential).** {f['cia']}. {f['why']}")
        out.append("")
        out.append("")
        out.append(
            f"**Severity.** {f['severity']}. **Confidence.** {f['confidence']}."
        )
        out.append("")
        out.append("**Benign explanations that produce the same shape.**")
        out.append("")
        for b in f["benign"]:
            out.append(f"- {b}")
        out.append("")
        out.append(f"**Suggested control.** {f['control']}")
        out.append("")
        out.append(f"**Supporting events.** {len(f['rows'])} records, {f['evidence']}.")
        out.append("")
    text = "\n".join(out).rstrip() + "\n"
    while "\n\n\n" in text:
        text = text.replace("\n\n\n", "\n\n")
    return text


# --- self test: detections and non-detections ----------------------------
def self_test(events):
    findings = analyse(events)
    bursts = [f for f in findings if f["detector"] == "access-denied-burst"]
    ledgers = [f for f in findings if f["detector"] == "ledger-mismatch"]
    spikes = [f for f in findings if f["detector"] == "error-rate-spike"]

    assert len(bursts) == 1, f"expected 1 burst, got {len(bursts)}"
    assert "198.51.100.23" in bursts[0]["title"], bursts[0]["title"]

    assert len(ledgers) == 1, f"expected 1 ledger finding, got {len(ledgers)}"
    assert "txn_8842" in ledgers[0]["title"], ledgers[0]["title"]

    assert len(spikes) == 1, f"expected 1 error spike, got {len(spikes)}"
    assert "/api/v1/transfers" in spikes[0]["title"], spikes[0]["title"]
    assert "2026-12-20T02:00:00Z" not in spikes[0]["evidence"], "deploy window fired"

    # non-detections: the two confounders must stay quiet
    assert not any("192.0.2.10" in f["title"] for f in findings), "monitor fired"
    assert not any("10.0.4.7" in f["title"] for f in findings), "deploy fired"

    print(f"self-test passed: {len(findings)} findings, 3 expected detections, "
          f"2 expected non-detections")
    for f in findings:
        print(f"  - {f['detector']}: {f['title']}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", default="data/events.jsonl")
    ap.add_argument("--out", default="sample_report.md")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)

    events = load(args.input)
    if args.self_test:
        self_test(events)
        return 0

    report = render(events, analyse(events))
    if args.out == "-":
        sys.stdout.write(report)
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
