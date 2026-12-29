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

for (const [path, body] of [
  ["/api/file-analyze", { fileName: 42 }],
  ["/api/file-analyze", { fileName: "report.pdf", fileSize: -1 }],
  ["/api/email-analyze", { sender: "analyst@example.test", subject: "Report", body: [] }],
  ["/api/db-query-analyze", { query: false }],
  ["/api/login-simulate", { email: "analyst@example.test", password: "fixture", ip: "invalid" }],
  ["/api/detect", { input: 99 }],
]) {
  const invalid = await read(await request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  }), 400);
  assert.equal(typeof invalid.error, "string");
}
await read(await request("/api/file-analyze", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: "{",
}), 400);
assert.equal((await read(await request("/api/file-analyze", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ fileName: "report.pdf", fileSize: 0 }),
}), 200)).fileScan.fileSize, 0);

const fixture = new URL("../sample_port_scan.pcap", import.meta.url);
const fixtureBytes = await readFile(fixture);
const firstRecordEnd = 40 + fixtureBytes.readUInt32LE(32);
const benignUpload = await read(await request("/api/packet-analyze?name=one-packet.pcap", {
  method: "POST",
  headers: { "Content-Type": "application/octet-stream" },
  body: fixtureBytes.subarray(0, firstRecordEnd),
}), 200);
assert.equal(benignUpload.packetScan.totalPackets, 1);
assert.equal(benignUpload.alerts.length, 0);

const benignCapture = await read(await request(`/api/network/captures/${benignUpload.captureId}`), 200);
assert.equal(benignCapture.capture.packets.length, 1);
assert.equal(benignCapture.capture.alerts.length, 0);
await read(await request("/api/network/captures?view=history&before=invalid"), 400);
await read(await request("/api/network/captures/invalid"), 400);
await read(await request("/api/network/captures/2147483647"), 404);

const history = await read(await request("/api/network/captures?view=history"), 200);
const summary = history.captures.find((capture) => capture.id === benignUpload.captureId);
assert(summary);
assert.equal(summary.findingCount, 0);
assert(!("packets" in summary));

const upload = await read(await request("/api/packet-analyze?name=sample_port_scan.pcap", {
  method: "POST",
  headers: { "Content-Type": "application/octet-stream" },
  body: fixtureBytes,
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

if (process.env.NEXT_PUBLIC_VERCEL_DEMO === "1") {
  const discovery = await read(await request("/api/network/captures"), 200);
  assert.deepEqual(discovery.interfaces, []);
  await read(await request("/api/network/captures", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ interface: "eth0", duration: 1 }),
  }), 403);
  const tooLarge = await read(await request("/api/packet-analyze?name=oversize.pcap", {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream" },
    body: Buffer.alloc(4_000_001),
  }), 413);
  assert.match(tooLarge.error, /4 MB/);
  console.log("Hosted demo disables live capture and rejects uploads larger than 4 MB.");
} else if (process.env.SMOKE_LIVE === "1") {
  const { interfaces } = await read(await request("/api/network/captures"), 200);
  assert(interfaces.length > 0, "At least one approved capture interface is required.");
  const result = await read(await request("/api/network/captures", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ interface: interfaces[0], duration: 1 }),
  }), 201);
  assert(result.capture.id > 0);
  assert(result.capture.packetCount >= 0);
  const saved = await read(await request(`/api/network/captures/${result.capture.id}`), 200);
  assert.equal(saved.capture.kind, "live");
  assert.equal(saved.capture.packetCount, result.capture.packetCount);
  console.log("Live sensor discovered an approved interface and persisted a bounded capture.");
}

console.log("Smoke test passed: authorization, input validation, capture history, evidence, and persisted analyst verdict.");

for (const path of ["/investigations", "/api/incidents"]) {
  assert.equal((await fetch(new URL(path, url))).status, 401);
}
assert.equal((await fetch(new URL("/demo",url),{method:"POST"})).status,401);
const endpoint = "/api/incidents";
const headers = {Origin:url};
const logs = (await Promise.all(["eve","zeek"].map(name=>readFile("fixtures/"+name+".jsonl","utf8")))).join("\n");
for(const method of ["POST","PATCH"]) {
  assert.equal((await request(endpoint,{method})).status,403);
  assert.equal((await request(endpoint,{method,headers:{Origin:"https://unrelated.example"}})).status,403);
}
const post = body => request(endpoint,{method:"POST",headers,body});
await read(await post(logs+"\n{"),400);
await read(await post("x".repeat(1000001)),400);
const imported = await read(await post(logs),200);
assert.equal(imported.created+imported.existing,3);
assert.equal(imported.duplicates,1);
assert.equal(imported.unique,19);
assert.equal((await read(await post(logs),200)).created,0);
const items = async()=> (await read(await request(endpoint),200)).cases;
const incident = (await items()).find(c=>c.evidence.priority==="High");
const patch = notes=>request(endpoint,{method:"PATCH",headers,body:JSON.stringify({
  id:incident.id,version:incident.version,owner:"Analyst",notes,verdict:"Investigating",
})});
await read(await patch(" "),400);
const writes=await Promise.all([patch("private-review-A"),patch("private-review-B")]);
assert.deepEqual(writes.map(w=>w.status).sort(),[200,409]);
const afterReview=(await items()).find(c=>c.id===incident.id);
assert.equal(afterReview.version,incident.version+1);
assert.equal(afterReview.reviews[0].analyst,username);
assert.match(afterReview.reviews[0].notes,/private-review-/);
const demo=await fetch(new URL("/demo",url));
assert.equal(demo.status,200);
assert.doesNotMatch(await demo.text(),/private-review-/);
console.log("Incident imports, origin checks, concurrent reviews and demo isolation passed.");
