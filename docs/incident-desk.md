# Investigating periodic HTTP on TCP 443

**Disposition — escalate for endpoint verification.** A client repeatedly submitted HTTP requests to one destination. A second sensor reported unexpected plaintext traffic. A scheduled reporting agent could produce the same pattern. The available network evidence cannot identify the process, confirm malware or establish command execution.

This is a synthetic reconstruction inspired by a NetSupport RAT traffic exercise. The original packet capture is unavailable. All addresses, times, signatures, identifiers and analyst decisions below are simulated. The [Suricata EVE](../fixtures/eve.jsonl) and [Zeek](../fixtures/zeek.jsonl) samples use documentation IP ranges.

## Reproduce the triage

1. Start the stack using the [README](../README.md). Open [the local demo](http://localhost:3000/demo) with no credentials. Its cases are built entirely from the two sample files. Switch sensors or export the case to JSON.
2. Sign in at [Network investigations](http://localhost:3000/investigations) and select both JSON Lines files together. On an empty database the import yields three new cases from 20 records, including one duplicate. Replaying the batch creates zero additional cases. Private cases start without demo notes.
3. Search for `192.0.2.18`. Filter to Zeek and compare the five requests with the single Suricata alert. Assign an analyst and record what evidence would change the decision. Reload and check **Review history**. **Detection history** counts the latest decision per loaded case for each matching rule. A case can contribute to multiple rules.
4. Compare with `192.0.2.42`. In the demo a change record confirms an approved inventory job, explaining the rapid connections. The third case involves a remote desktop connection. A completed connection alone does not prove a successful login.

![Read-only incident desk showing three synthetic cases and a correlated timeline](incident-desk.png)

## Evidence for 192.0.2.18 → 198.51.100.24

| UTC on 1 June 2026 | Sensor | Observation |
| --- | --- | --- |
| 10:00:00 | Zeek | HTTP POST to TCP 443 |
| 10:01:00 | Zeek | Second POST after 60 seconds |
| 10:01:59 | Zeek | Third POST after 59 seconds |
| 10:02:01 | Suricata | Synthetic SID 900018 reports unexpected plaintext HTTP. A repeated copy is discarded. |
| 10:03:00 | Zeek | Fourth POST after 61 seconds meets the cadence rule |
| 10:04:00 | Zeek | Fifth POST after 60 seconds |

The sensor alert supports the plaintext interpretation in this exercise. HTTP metadata could also come from a decrypting proxy. Verify capture placement, inspect authorized packet evidence and compare the endpoint process, binary signer, destination owner and support schedule with approved software. Escalate unexplained remote access under the incident response plan. If an approved client accounts for all events, document that evidence and scope any suppression to that client and time range.

## What the rules measure

- **Periodic POST** needs four TCP 443 POSTs with three consecutive gaps of 55–65 seconds. Observations less than one second after the prior counted request are treated as echoes. This may combine distinct requests. [T1071.001](https://attack.mitre.org/techniques/T1071/001/) is a working hypothesis.
- **Port fan-out** needs ten distinct destination ports in a rolling ten seconds of connection records. [T1046](https://attack.mitre.org/techniques/T1046/) is a hypothesis until the source and purpose are verified.
- **Suricata alert** opens a case independently. Severity 1 or a signature alongside a behavioral match gives high priority. Other behavioral matches and severity 2 give medium priority. Remaining alerts give low priority. Signatures alone receive no automatic technique attribution.

### Reproducible checks

Run from the repository root on Node 24.

```bash
node --test tests/incidents.test.mjs
node scripts/evaluate-incidents.mjs
```

The [scenario generator](../scripts/evaluate-incidents.mjs) defines four suspicious and four benign scenarios per rule. Each scenario is a single evaluation unit. These examples illustrate edge cases. They are too small and deliberately constructed to estimate field performance.

| Rule | TP | FP | FN | TN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Periodic POST | 2 | 1 | 2 | 3 | 66.7% | 50% | 57.1% |
| Port fan-out | 3 | 1 | 1 | 3 | 75% | 75% | 75% |

The cadence rule flagged a scheduled health report and missed a missing observation and irregular callbacks. Fan-out flagged authorized inventory and missed slow discovery. Evaluating the independent signature rule requires a separately labeled set of sensor alerts.

## Boundaries and data handling

- Accept UTF-8 JSON Lines up to 1,000,000 bytes, 5,000 nonempty records and 500 observations per resulting case. Supported events are Suricata alert, flow and HTTP with IP endpoints and ports, plus Zeek conn and HTTP with numeric epoch seconds or offset-aware ISO timestamps. Zeek records without a path require a method or connection state. Unsupported types are counted. Malformed supported records abort the batch.
- Correlation runs per upload. Observations sharing source, destination and protocol form five-minute windows starting at the first event. Boundaries can split a pattern or combine unrelated sessions. Import related logs together. Identical normalized observations collapse at millisecond resolution. A SHA-256 digest of the ordered normalized timeline identifies a case. A changed batch can create a new case.
- Only matching timelines are persisted. Raw logs, packet payloads, URLs and headers are excluded. IPs, signatures, identifiers, timestamps and analyst notes can still be sensitive. Use authorized data and protect exports. An export includes the full normalized case timeline and latest 20 reviews. The database retains earlier reviews.
- Production uses the existing dashboard credentials and checks the configured origin on writes. The review log records the authenticated account and a separate assigned owner. Shared credentials cannot establish individual identity. Each save checks the current version and appends a review in one transaction. A stale save returns HTTP 409.
- Vercel production builds and Compose apply pending migrations automatically. For a manual installation, run `npm run db:deploy` before serving the updated dashboard. This adds two tables without modifying historical PCAP findings.
