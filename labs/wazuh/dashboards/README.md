# Wazuh dashboard pack

[Download the saved objects](secureops.ndjson) and import them into a dedicated Wazuh 4.14.12 lab tenant through **Dashboard management → Saved objects → Import**. Keep overwrite disabled. Use the existing objects if the same IDs already exist or import into a fresh tenant. These views expect alerts indexed under `wazuh-alerts-*` and use the ingestion timestamp for the time picker.

| Dashboard | Metric panels | Evidence table |
| --- | --- | --- |
| SecureOps · Identity and audit | Account creations, administrator additions, audit log clearings | Rule, host and actor |
| SecureOps · Process and network evidence | Process starts, outbound connections, file creations | Host, event, image, destination and path |
| SecureOps · File integrity | Additions, modifications, deletions | Agent, path, change and new hash |

Open **Dashboards**, search for **SecureOps** and use a time range covering ingestion. Confirm the correct tenant and index pattern in Discover if a panel is empty. A standalone replay writes local evidence only. It never sends data to a remote indexer. In a connected lab install the native manager rules and enroll the [Windows endpoint](../windows/README.md). The identity panels also recognize native Windows Security IDs and the built-in Administrators SID.

## Validation design

The pull request workflow builds a disposable stack from the pinned Wazuh Docker release. Only the runner loopback interface serves the dashboard and indexer. It imports a dedicated index pattern, three dashboards, nine metric visualizations and three saved searches. It reads the dashboard references back and executes the twelve saved filters in a temporary index with the actual replay output. Counts represent matching events and can include benign activity.

| Fixture view | Expected metrics in order | Expected evidence rows |
| --- | --- | ---: |
| Identity | 2, 2, 2 | 6 |
| Process | 1, 2, 2 | 5 |
| Integrity | 1, 1, 1 | 3 |

Inspect the CI job for measured counts. The fixture and the Wazuh application use different time fields. Original event time drives the Python timelines. A successful API check establishes import and search behavior, not visual rendering on every client.

Edit [build.py](build.py) and regenerate the bundle with `python3 labs/wazuh/dashboards/build.py`. The unit suite verifies the saved object IDs, references and generated file. To remove this lab pack, delete only the sixteen objects with the corresponding secureops IDs in the dedicated tenant.
