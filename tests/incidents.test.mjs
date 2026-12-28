import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { correlate, InvalidLog } from "../src/lib/incidents.ts";

const lines = ["eve", "zeek"].flatMap((f) =>
  readFileSync("fixtures/" + f + ".jsonl", "utf8")
    .trim()
    .split("\n"),
);
const alert = JSON.parse(lines[0]);
const http = JSON.parse(lines[3]);
const conn = JSON.parse(lines[8]);
const run = (...rows) => correlate(rows.map((r) => JSON.stringify(r)).join("\n"));
test("mixed fixture is ordered, deduplicated and replay stable", () => {
  const result = correlate(lines.join("\n"));
  assert.deepEqual(correlate(lines.toReversed().join("\r\n")), result);
  assert.deepEqual([result.unique, result.duplicates, result.cases.length], [19, 1, 3]);
  const periodic = result.cases.find((c) => c.evidence.priority === "High").evidence;
  assert.equal(periodic.timeline.length, 6);
  assert.equal(periodic.timeline[3].sensor, "Suricata");
  assert.deepEqual(periodic.techniques, ["T1071.001"]);
  assert.deepEqual(run(alert).cases[0].evidence.techniques, []);
});
test("reject invalid records atomically with safe line numbers", () => {
  for (const row of [
    null,
    [],
    { ...alert, src_ip: "bad" },
    { ...alert, dest_port: 65536 },
    { ...alert, timestamp: "2026-02-30T12:00:00Z" },
    { ...http, ts: -1 },
    { ...http, method: "\0" },
  ])
    assert.throws(() => run(alert, row), /line 2/);
  assert.throws(() => correlate("bad"), InvalidLog);
  assert.throws(() => correlate((lines[0] + "\n").repeat(5001)), /5,000/);
});
test("unrelated logs aren't counted as connections and payloads stay out", () => {
  const result = run(
    { ...alert, payload: "secret" },
    { ...http, uri: "secret" },
    { ...http, _path: undefined, method: undefined, query: "secret" },
    { event_type: "stats" },
  );
  assert.equal(result.skipped, 2);
  assert.ok(!JSON.stringify(result).includes("secret"));
});
test("five-minute windows are inclusive and respect direction and protocol", () => {
  const later = (timestamp) => ({ ...alert, timestamp });
  assert.equal(run(alert, later("2026-06-01T10:07:01.000000+0000")).cases.length, 1);
  assert.equal(
    run(
      alert,
      later("2026-06-01T10:07:01.001Z"),
      { ...alert, proto: "UDP" },
      { ...alert, src_ip: alert.dest_ip, dest_ip: alert.src_ip },
    ).cases.length,
    4,
  );
});
test("cross-sensor echoes do not interrupt or manufacture a POST streak", () => {
  const rows = [0, 55, 120, 180].flatMap((n) => [
    { ...http, ts: http.ts + n },
    {
      ...alert,
      event_type: "http",
      http: { http_method: "POST" },
      timestamp: new Date((http.ts + n) * 1000 + 300).toISOString(),
    },
  ]);
  assert.equal(run(...rows.slice(0, 6)).cases.length, 0);
  assert.equal(run(...rows).cases[0].evidence.timeline.length, 8);
});
test("rolling port window preserves repeated ports after an old observation expires", () => {
  const rows = Array.from({ length: 10 }, (_, i) => ({
    ...conn,
    ts: conn.ts + 5 + i,
    "id.resp_p": 8000 + i,
  }));
  assert.equal(run(conn, ...rows).cases.length, 1);
  assert.equal(run(conn, ...rows.slice(1)).cases.length, 0);
  assert.equal(run(...rows.map((r) => ({ ...r, _path: undefined }))).cases.length, 1);
});
import { evaluate } from "../scripts/evaluate-incidents.mjs";
test("documented scenario counts remain reproducible", () => {
  assert.deepEqual(
    evaluate().map(({ TP, FP, FN, TN }) => [TP, FP, FN, TN]),
    [
      [2, 1, 2, 3],
      [3, 1, 1, 3],
    ],
  );
});
