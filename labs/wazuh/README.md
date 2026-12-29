# Wazuh SOC lab — Windows identity, process and file investigations

Investigate a privilege change, reconstruct one process timeline and verify a controlled file change. A disposable Wazuh manager processes 12 Security and nine Sysmon scenarios, then a fresh manager monitors a real test file. The Windows records are synthetic. The agents and containers use no production data.

[Casebook](investigations.md) · [Windows onboarding](windows/README.md) · [Three dashboards](dashboards/README.md) · [Workflow runs](https://github.com/shubhkohli28/secureops-360/actions/workflows/wazuh.yml)

## Run the lab

From the repository root on Linux with Docker, Bash and Python 3.10+ installed, run the following command.

```bash
bash labs/wazuh/replay.sh
```

The script runs ten Python tests, downloads the [Wazuh manager image](https://github.com/wazuh/wazuh-docker/tree/v4.14.12/single-node) and starts a disposable container with networking disabled and the lab mounted read-only. It publishes no ports. The container starts the database, analysis daemon and log collector. The collector reads the fixture through a JSON localfile input. Wazuh applies [custom XML rules](rules.xml) and emits actual alerts. No changes are made to Windows accounts or logs.

The [CI run](../../.github/workflows/wazuh.yml) repeats the workflow and retains a lab evidence archive for 14 days. Local outputs land in the ignored results directory.

| Output | Review |
| --- | --- |
| `results/alerts.jsonl` | Wazuh alert metadata, rule IDs, severity and decoded fields |
| `results/cases.json` | Correlated case with ordered event evidence, account SID, elapsed time and suggested disposition |
| `results/sysmon.jsonl` | Eight in-scope Sysmon records including controls |
| `results/process-case.json` | One correlated process timeline |
| `results/fim.jsonl` | Three real file changes and hash evidence |

## Collection and correlation

The Windows agent profile adds EventChannel subscriptions and real-time monitoring for a narrow lab directory. The [Windows runner](windows/Test-Service.ps1) validates the signed MSI, prepares a candidate from the installed configuration and starts the service with a loopback manager address. No Windows logs leave the runner. Native enrollment and live Sysmon collection require the connected lab described in the Windows guide.

[Sysmon rules](windows/sysmon-rules.xml) use Wazuh parents for IDs 1, 3 and 11 and separate fixture parents for JSON replay. The [endpoint parser](endpoint.py) accepts bounded Wazuh alert exports and links events within five minutes by machine and process GUID. It also maps native Security events into the identity workflow by actor and member SID. A shared filename or PID is insufficient. The reports are for analyst review.

## Identity rule evaluation

[Input](events.jsonl) contains 12 scenarios plus a completion marker. Records use a simplified lab schema. The normalized member SID represents the newly created account for 4720 and the added member for 4732. All timestamps and identities are fictional.

| Rule | Condition | Level | Expected record IDs |
| --- | --- | ---: | --- |
| 110101 | 4720 account created | 6 | 1, 4 |
| 110102 | 4732 member added to the built-in Administrators group, SID S-1-5-32-544 | 10 | 2, 6 |
| 110103 | 1102 Security log cleared | 12 | 3, 7 |
| 110100 | Other in-scope audit evidence | 3 | 5, 8, 9, 10 and completion marker |
| No lab match | Wrong channel or source | — | 11, 12 |

[Verification](verify.py) checks the emitted fields, alert levels and exact event set. The baseline retains context for other groups, a missing group SID, a near-match code and a routine sign-in. An absent group SID merits a data-quality check. A rule match alone cannot establish malicious intent.

## Case WS-14

On 1 June at 10:00 UTC, tech1 created an account with SID ending in 1001. One minute later the same actor added that SID to local Administrators. At 10:02 UTC the same actor cleared the Security log. The [correlator](triage.py) orders records by original UTC event time, requires the same endpoint and actor throughout, joins the first two events by SID, and limits the sequence to ten minutes. It collapses exact replays and rejects conflicting record IDs within a host.

**Decision — escalate for verification.** Preserve forwarded records and the original event identifiers. Obtain the change ticket, compare the actor with the assigned technician and verify group membership and session history. Ask for independent endpoint evidence covering the missing log period. If the change was unauthorized, follow the incident response owner’s containment and recovery process. Document any approved exception with its scope and expiry.

**Comparison.** WS-33 has an account creation followed by membership in Users. WS-22 and WS-45 have individual high-severity signals on different machines. Review these separately. Combining them would produce a misleading timeline.

## Scope

The replay exercises the Wazuh JSON decoder. The native Windows agent check is independent of the manager. Event IDs 4720, 4732 and 1102 are mapped into the lab schema before replay. The in-memory correlator assumes unique record IDs per host within a batch and retains the latest matching creation or elevation for each key. It can miss activity across actors, clock skew or a longer time window. The fixtures measure rule behavior only.

References include Microsoft’s [account creation](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720), [local group membership](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732) and [audit log clearing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102) event descriptions.
