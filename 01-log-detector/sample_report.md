# Payments API audit log: incident report

Source: `data/events.jsonl`, 976 events from 2026-12-20T00:00:03Z to 2026-12-20T23:56:54Z.

## Summary

| # | Detector | Finding | CIA impact (potential) | Confidence |
|---|---|---|---|---|
| 1 | access-denied-burst | 26 denied logins from 198.51.100.23 across 22 accounts | Confidentiality (potential) | High |
| 2 | ledger-mismatch | txn_8842 debits 500.00 but credits 450.00 | Integrity (potential) | High |
| 3 | error-rate-spike | /api/v1/transfers returned 5xx on 28 of 43 requests (65%) in a 5-minute window | Availability (potential) | Medium |

## 1. access-denied-burst: 26 denied logins from 198.51.100.23 across 22 accounts

**What the log shows.** One source address produced a rapid run of failed authentication attempts against many different accounts.

**CIA impact (potential).** Confidentiality (potential). A successful guess hands over that customer's account data, which is a confidentiality break. Every attempt here was rejected, so no access is confirmed.

**Severity.** High. **Confidence.** High.

**Benign explanations that produce the same shape.**

- A shared corporate or campus NAT address where several people mistyped passwords
- A mobile carrier gateway rotating users behind one egress address
- A password manager retrying after a client-side outage

**Suggested control.** Rate-limit and progressively delay authentication per source address, alert the account owners on repeated failures, and block the address at the edge once the pattern crosses threshold.

**Supporting events.** 26 records, 2026-12-20T10:13:00Z to 2026-12-20T10:18:00Z.

## 2. ledger-mismatch: txn_8842 debits 500.00 but credits 450.00

**What the log shows.** Transaction txn_8842 has an unbalanced set of ledger entries. The debit and credit legs differ by 50.00.

**CIA impact (potential).** Integrity (potential). Money left one account without arriving in another, so the financial record no longer matches reality. That is an integrity break. Confidentiality and availability are untouched.

**Severity.** High. **Confidence.** High.

**Benign explanations that produce the same shape.**

- A fee or hold posted on a separate transaction id by design
- A partial reversal still in flight at the time of the extract
- A currency rounding rule applied downstream of the ledger

**Suggested control.** Run this check as a continuous reconciliation job over every closed transaction, page on any non-zero delta, and make the ledger write path atomic so a transaction cannot close unbalanced.

**Supporting events.** 2 records, unbalanced by 50.00.

## 3. error-rate-spike: /api/v1/transfers returned 5xx on 28 of 43 requests (65%) in a 5-minute window

**What the log shows.** One endpoint failed a large share of requests inside a single 5-minute window, while other endpoints stayed healthy.

**CIA impact (potential).** Availability (potential). Customers cannot move money while the endpoint fails, which is an availability break. No data is changed or disclosed.

**Severity.** Medium. **Confidence.** Medium.

**Benign explanations that produce the same shape.**

- A deploy or config push that briefly broke one dependency
- A downstream ledger or bank-rail timeout under load
- A capacity limit reached during a legitimate traffic peak

**Suggested control.** Alert on the error-rate delta against that endpoint's own baseline rather than a fixed number, and tie the alert to the deploy log so a known bad rollout is labelled automatically.

**Supporting events.** 28 records, window starting 2026-12-20T16:40:00Z.
