import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const url = process.env.APP_ORIGIN ?? "http://localhost:3000";
const username = process.env.APP_USERNAME ?? "analyst";
const password = process.env.APP_PASSWORD;
assert(password, "APP_PASSWORD is required for the smoke test.");
const authorization = `Basic ${Buffer.from(`${username}:${password}`).toString("base64")}`;

function request(path, init = {}) {
  const headers = new Headers(init.headers);
  headers.set("Authorization", authorization);
  return fetch(new URL(path, url), { ...init, headers });
}

async function read(response, status) {
  assert.equal(response.status, status, `${response.url} ${response.status} ${response.statusText}`);
  return response.json();
}

await read(await fetch(new URL("/api/healthz", url)), 200);
assert.equal((await fetch(new URL("/api/alerts", url))).status, 401);
assert.equal((await request("/api/network/captures", {
  method: "POST",
  headers: { Origin: "https://unrelated.example" },
})).status, 403);

const fixture = new URL("../sample_port_scan.pcap", import.meta.url);
const upload = await read(await request("/api/packet-analyze?name=sample_port_scan.pcap", {
  method: "POST",
  headers: { "Content-Type": "application/octet-stream" },
  body: await readFile(fixture),
}), 200);
assert.equal(upload.packetScan.totalPackets, 15);
const alert = upload.alerts.find((item) => item.type === "Possible Port Scan");
assert(alert, "A port-scan alert should be created for the repository's synthetic fixture.");
assert.equal(alert.ip, "192.168.1.50");

const investigation = await read(await request(`/api/alerts/${alert.id}`), 200);
assert.equal(investigation.capture.id, upload.captureId);
assert.equal(investigation.capture.packets.length, 15);
assert.equal(investigation.evidence.destination_ip, "10.0.0.5");

await read(await request(`/api/alerts/${alert.id}`, {
  method: "PATCH",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ status: "Resolved", verdict: "True positive", notes: "Known synthetic fixture." }),
}), 200);

const persisted = await read(await request(`/api/alerts/${alert.id}`), 200);
assert.equal(persisted.verdict, "True positive");
assert.equal(persisted.notes, "Known synthetic fixture.");
assert.equal(persisted.status, "Resolved");
assert((await read(await request("/api/alerts"), 200)).some((item) => item.id === alert.id));

await read(await request("/api/packet-analyze?name=invalid.pcap", {
  method: "POST",
  body: "not a capture",
}), 422);

if (process.env.SMOKE_LIVE === "1") {
  const { interfaces } = await read(await request("/api/network/captures"), 200);
  assert(interfaces.length > 0, "At least one approved capture interface is required.");
  const result = await read(await request("/api/network/captures", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ interface: interfaces[0], duration: 1 }),
  }), 201);
  assert(result.capture.id > 0);
  assert(result.capture.packetCount >= 0);
  console.log("Live sensor discovered an approved interface and persisted a bounded capture.");
}

console.log("Smoke test passed: access controls, PCAP ingestion, evidence, and persisted analyst verdict.");
