# SecureOps 360

SecureOps 360 is a small SOC investigation lab. A FastAPI sensor analyzes uploaded captures or observes an approved network interface. The Next.js dashboard stores findings and packet metadata in PostgreSQL, lets an analyst review the supporting timeline, and records a verdict with investigation notes.

## What the demo covers

- Upload PCAP or PCAPNG, or start a time-limited live capture on an approved sensor interface.
- Review rule-based findings for rapid port fan-out, high SYN counts, sensitive service access, and high packet counts.
- Reopen live captures and uploads in **Capture History**, including those with zero findings.
- Open a finding to inspect the source, rule evidence, and a timestamped host packet timeline. Save a status, verdict, and notes.
- Explore the earlier login simulation and file, email, and SQL text triage tools from the same dashboard.

```mermaid
flowchart LR
  Browser["Analyst dashboard"] --> API["Next.js API"]
  API --> Sensor["FastAPI sensor"]
  Interface["Authorized interface"] --> Sensor
  API --> DB["PostgreSQL"]
```

## Run on a Linux VM or workstation

Requires Docker Engine and Docker Compose v2. Clone the repository, then create a local environment file.

```bash
cp .env.example .env
```

Set separate, strong values for `APP_PASSWORD`, `POSTGRES_PASSWORD`, and `SENSOR_TOKEN`. Generate each independently with `openssl rand -hex 32`. Hex values also work without URL-encoding in the database connection string. Set `APP_ORIGIN` to the browser origin, including the port if it differs from the scheme default.

```bash
docker compose up --build -d --wait --wait-timeout 180
docker compose ps -a
```

Open `http://localhost:3000` and sign in with `APP_USERNAME` and `APP_PASSWORD`. Compose applies database migrations before starting the web app. The database uses a named volume and stays private, along with the token-protected sensor. By default the dashboard binds to the host loopback interface only. On a VPS, open an SSH tunnel such as `ssh -N -L 3000:127.0.0.1:3000 user@your-vm` and use the same browser URL. If you choose to make the dashboard remotely accessible through a reverse proxy, terminate TLS, restrict access to intended users, preserve the Authorization header, and set `APP_ORIGIN` to the external HTTPS origin. Never expose plain HTTP Basic credentials over an untrusted network.

The default sensor is allowlisted to `eth0` inside its own container. It observes traffic visible to that interface. To cover a separate monitored network, run the sensor on an authorized Linux interface with the necessary packet-capture permissions. Keep the sensor private and keep the interface allowlist restricted. Docker Compose does not attach the sensor to host networking.

## Demo and verification

1. Under **Packet Analyzer**, upload [sample_port_scan.pcap](sample_port_scan.pcap), a synthetic fixture. The demo opens a generated alert automatically.
2. Review the source IP, destination, observed ports, and timestamps. Mark the matching port-scan alert **Resolved**, choose **True positive**, and add a note explaining the fixture. Reload and open the alert again to see the stored verdict.
3. Open **Capture History** to view a saved capture and its findings or confirm that no findings were recorded.
4. Under **Live network capture**, load the sensor interfaces and start a short capture. A quiet interface can legitimately save a capture with zero findings.

See the [investigation write-up](docs/port-scan-investigation.md) for the detector comparison and the evidence from the fixture.

Run the smoke test against the running stack using the same local credentials. It uploads the synthetic fixture and writes a test investigation to the database. Set `SMOKE_LIVE=1` to also verify that an approved interface supports a bounded capture.

```bash
node --env-file=.env scripts/smoke.mjs
```

For local development without Docker, use Node 24, npm 11, Python 3.12, and PostgreSQL. Install with `npm ci --ignore-scripts --no-audit --no-fund`, set `DATABASE_URL`, then run `npm run db:generate` and `npm run db:deploy`. Install the Python dependencies with `python -m pip install -r sensor/requirements.txt`. Start the private sensor with `uvicorn --app-dir sensor app.main:app` and set `SENSOR_URL=http://127.0.0.1:8000` and the same `SENSOR_TOKEN` for Next.js. Start the web app with `npm run dev`. Run the detector suite with `PYTHONPATH=sensor python -m unittest discover -s sensor/tests -v`.

## Operational scope

This is a single-analyst lab with shared dashboard credentials. It stores packet metadata and findings, including addresses and ports. Use approved traffic and set your own backup and data retention procedures before ingesting sensitive captures. The dashboard supports Ethernet, Linux cooked v1, and raw IP capture files up to 8 MiB and 5,000 packets. The live UI limits captures to 30 seconds and 500 packets. Rule matches are investigation leads, and the test results describe a small synthetic suite. The file tool flags extensions and does not inspect file contents.
