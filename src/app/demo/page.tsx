import { correlate } from "@/lib/incidents";
import Workspace from "@/components/IncidentWorkspace";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export default function Demo() {
  const sample = correlate(
    ["eve.jsonl", "zeek.jsonl"]
      .map((name) => readFileSync(join(process.cwd(), "fixtures", name), "utf8"))
      .join("\n"),
  );
  const reviews = [
    [
      "Escalated",
      "Five plaintext POSTs arrived roughly one minute apart. This pattern resembles the NetSupport RAT training case. An approved reporting agent could behave similarly. Check process ownership and the remote access allowlist before containment.",
    ],
    [
      "False positive",
      "The asset team confirmed an authorized inventory job for this source and time. Document the approved window and retain the alert outside that window.",
    ],
    [
      "Investigating",
      "The connection completed outside approved hours. A network session alone does not establish an interactive sign-in. Request the destination’s logon records and support ticket.",
    ],
  ];
  const cases = sample.cases
    .sort((a, b) => a.evidence.timeline[0].at.localeCompare(b.evidence.timeline[0].at))
    .map((entry, i) => ({
      ...entry,
      version: 1,
      reviews: [
        {
          owner: "Demo analyst",
          analyst: "Training lab",
          createdAt: "2026-06-01T11:00:00.000Z",
          verdict: reviews[i][0],
          notes: reviews[i][1],
        },
      ],
    }));
  return <Workspace sample={cases} />;
}
