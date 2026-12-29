# Analyst casebook

These investigations use generated records or controlled file operations. All times in the Windows scenarios are UTC on 1 June 2026. Replay time varies by run. The three exercises are independent.

## 01 · Local administrator change on WS-14

**Decision — escalate.** The [identity chain](README.md#case-ws-14) ties three actions to tech1 in 120 seconds. The account SID ending in 1001 joins the creation and group membership records. The final log-clearing event shares the host and actor. It cannot identify which account, if any, the actor meant to conceal.

Retrieve the provisioning ticket, original subject SID and corresponding logon session from the central collector. If the evidence supports approved provisioning, separately establish why the Security log was cleared. Close the case only after both actions are accounted for. Preserve forwarded events before checking the endpoint.

## 02 · What did report.exe do?

**Decision — investigate.** Select **SecureOps | Process and network evidence** and filter to WS-14. Open [the nine source scenarios](windows/sysmon.jsonl) and compare the first three rows with the process case in the CI artifact.

| Time | Event and Wazuh rule | Evidence |
| --- | --- | --- |
| 11:00:01 | Process creation 1 · 110111 | report.exe starts in the designated Tools directory |
| 11:00:02 | Network connection 3 · 110113 | The same process initiates a connection to documentation address 192.0.2.9 on port 443 |
| 11:00:03 | File creation 11 · 110115 | The same process creates summary.txt in Watch |

The host and process GUID match across all three records. A connection on another machine using the same synthetic GUID and a file event with a different GUID stay out of this timeline. Similar directory names and an inbound connection are controls. An Application record is outside the Sysmon subscription.

A scheduled reporter could produce this sequence. Verify its publisher, process parent, job schedule and destination ownership. Check the file hash and authorized output location. Network metadata cannot show that a file was transmitted, particularly when the observed creation follows the connection. Escalate a mismatched binary or unauthorized destination. Record supporting evidence before allowing a recurring job.

## 03 · Controlled configuration change

**Decision — close as an authorized lab exercise after hash verification.** The Wazuh manager monitors a new container-local directory in real time. The replay waits for the baseline and each successive alert. Open **SecureOps | File integrity** and filter to `/secureops-watch/policy.txt`.

| Rule | Evidence | Check |
| --- | --- | --- |
| 554 | New file with one line | Confirm expected path and baseline |
| 550 | A second line is appended | Compare both SHA-256 values in the same alert |
| 553 | Exercise file removed | Confirm the deletion was scheduled |

The file initially contains `owner=blue` and then gains `review=required`. Each line ends in LF. [The verifier](verify_fim.py) independently computes both hashes and checks them against Wazuh output.

| Version | SHA-256 |
| --- | --- |
| Before | `f2ccebc7d758c20ce1f6a10a113718264742c134130b539a3576e794b94bdf8f` |
| After | `9a222f1cade9a52957ce597aa014370cc3df57021bd5a4b07d72052b0101c898` |

An unexpected change on a real endpoint requires an approved baseline and a change record. Preserve the alert, compare the current version with the authorized source, and obtain process or audit evidence for attribution. A hash transition proves a content change. It cannot identify the person who made it.
