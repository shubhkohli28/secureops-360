// Scenario intent is assigned independently of the rule outcome. All data is fictional.
import { correlate } from "../src/lib/incidents.ts";
const row = (offset, port) => ({
  ts: 1780308000 + offset,
  "id.orig_h": "192.0.2.1",
  "id.resp_h": "198.51.100.1",
  "id.resp_p": port,
  proto: "tcp",
});
const posts = (times, port = 443, method = "POST") =>
  times.map((t) => ({ ...row(t, port), _path: "http", method }));
const connections = (n, step, ports = n) =>
  Array.from({ length: n }, (_, i) => ({ ...row(i * step, 3000 + (i % ports)), _path: "conn" }));
const scenarios = {
  "Periodic POST on TCP 443": [
    ["simulated beacon", true, posts([0, 60, 120, 180])],
    ["jitter", true, posts([0, 58, 121, 177, 240])],
    ["missing observation", true, posts([0, 60, 180, 240])],
    ["irregular callback", true, posts([0, 53, 130, 191])],
    ["scheduled health report", false, posts([0, 60, 120, 180, 240])],
    ["polling", false, posts([0, 60, 120, 180], 443, "GET")],
    ["form submissions", false, posts([0, 3, 40, 42, 120])],
    ["other service", false, posts([0, 60, 120, 180], 8080)],
  ],
  "Port fan-out": [
    ["rapid discovery", true, connections(16, 0.3)],
    ["threshold", true, connections(10, 1)],
    ["repeated probes", true, connections(26, 0.2, 12)],
    ["slow discovery", true, connections(18, 2)],
    ["authorized inventory", false, connections(12, 0.5)],
    ["retries", false, connections(25, 0.3, 3)],
    ["service checks", false, connections(9, 0.5)],
    ["scheduled checks", false, connections(12, 15)],
  ],
};
export function evaluate() {
  return Object.entries(scenarios).map(([rule, samples]) => {
    const counts = { TP: 0, FP: 0, FN: 0, TN: 0 };
    const errors = [];
    for (const [name, positive, events] of samples) {
      const predicted = correlate(events.map((e) => JSON.stringify(e)).join("\n")).cases.some((c) =>
        c.evidence.rules.includes(rule),
      );
      const result = (positive === predicted ? "T" : "F") + (predicted ? "P" : "N");
      counts[result]++;
      if (!result.startsWith("T")) errors.push(result + " " + name);
    }
    const { TP, FP, FN } = counts;
    return {
      rule,
      ...counts,
      precision: TP / (TP + FP),
      recall: TP / (TP + FN),
      f1: (2 * TP) / (2 * TP + FP + FN),
      errors,
    };
  });
}
if (import.meta.main) console.log(JSON.stringify(evaluate(), null, 2));
