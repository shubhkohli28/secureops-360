import { createHash } from "node:crypto";
import { isIP } from "node:net";

export type Observation = {
  at: string;
  source: string;
  destination: string;
  port: number;
  protocol: string;
  sensor: "Suricata" | "Zeek";
  kind: "Alert" | "HTTP" | "Connection";
  detail: string;
  priority: number;
  originPort: number | null;
  reference: string;
};
export type Evidence = {
  title: string;
  priority: "High" | "Medium" | "Low";
  timeline: Observation[];
  rules: string[];
  techniques: string[];
  guidance: string;
};
export type Review = {
  analyst: string;
  owner: string;
  notes: string;
  verdict: string;
  createdAt: string;
};
export type Incident = {
  id: string;
  version: number;
  evidence: Evidence;
  reviews: Review[];
};

type Row = Record<string, unknown>;
export class InvalidLog extends Error {}

function object(value: unknown): Row {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new InvalidLog();
  return value as Row;
}

function field(value: unknown, limit = 180) {
  if (
    typeof value !== "string" ||
    !value.trim() ||
    value.length > limit ||
    /[\p{Cc}\p{Cs}]/u.test(value)
  )
    throw new InvalidLog();
  return value.trim();
}

function port(value: unknown) {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > 65535)
    throw new InvalidLog();
  return value;
}

function normalize(row: Row): Observation | null {
  const zeek = "id.orig_h" in row || "_path" in row;
  const kind = zeek
    ? (row._path ?? ("method" in row ? "http" : "conn_state" in row ? "conn" : "unknown"))
    : row.event_type;
  if (typeof kind !== "string") throw new InvalidLog();
  if (!(zeek ? ["conn", "http"] : ["alert", "http", "flow"]).includes(kind)) return null;
  const source = field(zeek ? row["id.orig_h"] : row.src_ip, 45);
  const destination = field(zeek ? row["id.resp_h"] : row.dest_ip, 45);
  if (!isIP(source) || !isIP(destination)) throw new InvalidLog();
  const destinationPort = port(zeek ? row["id.resp_p"] : row.dest_port);
  const srcPort = zeek ? row["id.orig_p"] : row.src_port;
  const protocol = field(row.proto ?? (kind === "http" ? "TCP" : null), 12).toUpperCase();
  const stamp = zeek ? row.ts : row.timestamp;
  let time: number;
  if (zeek && typeof stamp === "number") time = stamp * 1000;
  else {
    if (
      typeof stamp !== "string" ||
      !/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)$/.test(stamp)
    )
      throw new InvalidLog();
    const date = stamp.slice(0, 10);
    if (new Date(date).toISOString().slice(0, 10) !== date) throw new InvalidLog();
    time = Date.parse(stamp);
  }
  if (!Number.isFinite(time) || time < 0 || time > 253402300799999) throw new InvalidLog();
  const base = {
    at: new Date(time).toISOString(),
    source,
    destination,
    port: destinationPort,
    protocol,
    sensor: zeek ? ("Zeek" as const) : ("Suricata" as const),
    originPort: srcPort == null ? null : port(srcPort),
    reference: zeek && row.uid ? field(row.uid, 80) : "",
  };
  if (kind === "alert") {
    const alert = object(row.alert);
    const priority = alert.severity ?? 2;
    if (priority !== 1 && priority !== 2 && priority !== 3 && priority !== 4) throw new InvalidLog();
    return {
      ...base,
      kind: "Alert",
      detail: field(alert.signature),
      priority,
      reference: Number.isSafeInteger(alert.signature_id) ? "SID " + alert.signature_id : "",
    };
  }
  if (kind === "http") {
    const method = field(zeek ? row.method : object(row.http).http_method, 16).toUpperCase();
    return { ...base, kind: "HTTP", detail: method, priority: 0 };
  }
  return {
    ...base,
    kind: "Connection",
    detail: zeek && row.conn_state ? field(row.conn_state, 12) : "Flow observed",
    priority: 0,
  };
}

// Count near-simultaneous observations of the same request once across sensors.
function recurringPosts(events: Observation[]) {
  let last = -Infinity,
    streak = 0;
  for (const e of events) {
    if (e.port !== 443 || e.protocol !== "TCP" || e.kind !== "HTTP" || e.detail !== "POST") continue;
    const now = Date.parse(e.at);
    if (now - last < 1000) continue;
    streak = Math.abs(now - last - 60000) <= 5000 ? streak + 1 : 1;
    if (streak >= 4) return true;
    last = now;
  }
  return false;
}

function fanout(events: Observation[]) {
  const ports = new Map<number, number>();
  let first = 0;
  for (const e of events) {
    if (e.kind !== "Connection") continue;
    const now = Date.parse(e.at);
    while (Date.parse(events[first].at) < now - 10000) {
      const expired = events[first++];
      if (expired.kind === "Connection" && ports.get(expired.port) === Date.parse(expired.at))
        ports.delete(expired.port);
    }
    ports.set(e.port, now);
    if (ports.size >= 10) return true;
  }
  return false;
}

function investigate(timeline: Observation[]): Evidence | null {
  const periodic = recurringPosts(timeline);
  const discovery = fanout(timeline);
  const alerts = timeline.filter((e) => e.kind === "Alert");
  if (!periodic && !discovery && !alerts.length) return null;
  const rules: string[] = [],
    techniques: string[] = [];
  if (periodic) {
    rules.push("Periodic POST on TCP 443");
    techniques.push("T1071.001");
  }
  if (discovery) {
    rules.push("Port fan-out");
    techniques.push("T1046");
  }
  if (alerts.length) rules.push("Suricata alert");
  const priority =
    alerts.some((e) => e.priority === 1) || (alerts.length && (periodic || discovery))
      ? "High"
      : periodic || discovery || alerts.some((e) => e.priority === 2)
        ? "Medium"
        : "Low";
  return {
    title: periodic
      ? "Periodic HTTP activity"
      : discovery
        ? "Network service discovery"
        : alerts[0].detail,
    timeline,
    rules,
    techniques,
    priority,
    guidance: periodic
      ? "Compare the request interval with approved telemetry jobs. Check endpoint process ownership before attributing command and control."
      : discovery
        ? "Check whether the source belongs to an approved inventory job. Compare the observed ports and time with its change record."
        : "Review the signature and destination with the service owner. Check endpoint evidence before escalation.",
  };
}

export function correlate(text: string) {
  const unique = new Map<string, Observation>();
  let duplicates = 0,
    skipped = 0,
    count = 0;
  for (const [index, line] of text.split(/\r?\n/).entries()) {
    if (!line.trim()) continue;
    if (++count > 5000) throw new InvalidLog("Import at most 5,000 records together.");
    try {
      const event = normalize(object(JSON.parse(line)));
      if (!event) {
        skipped++;
        continue;
      }
      const key = JSON.stringify(event);
      if (unique.has(key)) duplicates++;
      unique.set(key, event);
    } catch {
      throw new InvalidLog(
        `Invalid record on line ${index + 1}. Check the JSON, timestamp and endpoints.`,
      );
    }
  }
  if (!unique.size) throw new InvalidLog("No supported Suricata EVE or Zeek JSON records found.");
  const groups = new Map<string, Observation[]>();
  const cases: { id: string; evidence: Evidence }[] = [];
  function finish(group: Observation[]) {
    const evidence = investigate(group);
    if (evidence)
      cases.push({ id: createHash("sha256").update(JSON.stringify(group)).digest("hex"), evidence });
  }
  // The first normalized field is the UTC timestamp. Break ties by the full record.
  for (const [, event] of [...unique.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const key = [event.source, event.destination, event.protocol].join("/");
    const group = groups.get(key) ?? [];
    if (group.length && Date.parse(event.at) - Date.parse(group[0].at) > 300000) {
      finish(group.splice(0));
    }
    group.push(event);
    groups.set(key, group);
  }
  groups.forEach(finish);
  return { cases, duplicates, skipped, unique: unique.size };
}
