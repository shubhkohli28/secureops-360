# SecureOps 360

SecureOps 360 is a SOC investigation lab that turns packet captures, Suricata alerts and Zeek logs into findings an analyst can review and close. A Python/FastAPI sensor analyzes packet metadata. A Next.js and TypeScript dashboard displays the evidence and stores captures, findings, and investigation notes in PostgreSQL through Prisma.

**[Live dashboard](https://secureops-360-dashboard.vercel.app)** (sign-in required) · **[Sample PCAP](sample_port_scan.pcap)** · **[Investigation write-up](docs/port-scan-investigation.md)**

**[Wazuh SOC lab](labs/wazuh/README.md)** · Replay 12 synthetic Windows audit scenarios through a disposable Wazuh manager and inspect a correlated privilege-change case.

## Explore the incident desk

[Read the investigation and evaluation](docs/incident-desk.md) · [Suricata sample](fixtures/eve.jsonl) · [Zeek sample](fixtures/zeek.jsonl)

After starting the stack, open [the read-only demo](http://localhost:3000/demo) to explore three synthetic cases without signing in. Follow five periodic POSTs, inspect the corroborating alert and decide what endpoint evidence to request. The demo uses static fixtures and never queries the private case database.

[![Incident desk showing correlated Suricata and Zeek evidence](docs/incident-desk.png)](docs/incident-desk.md)

Sign in at [Network investigations](http://localhost:3000/investigations) to import both samples together, assign cases, record decisions and export evidence. Run `node scripts/evaluate-incidents.mjs` to reproduce the two rules’ results on 16 synthetic scenarios, including misses and false positives.

## Walk through a packet investigation

1. In **Packet Analyzer**, upload the synthetic sample above. The hosted demo processes **15 packets** and reports **Possible Port Scan** and **Suspicious Service Access**.
2. Open **Possible Port Scan** and review the source and destination, the ports that triggered the rule, and the timestamped packet timeline.
3. Mark the finding **Resolved**, select **True positive** for this synthetic sample, and save a note. Reload and reopen the capture from **Capture History** to check that the findings and verdict persisted.

The [investigation write-up](docs/port-scan-investigation.md) explains the detection logic, documents the evidence, and compares rule behavior on a separate labeled synthetic suite.

| Deployment | Supported capture workflow |
| --- | --- |
| Vercel dashboard and sensor with Neon PostgreSQL | Upload PCAP or PCAPNG files up to 4 MB |
| Docker Compose on Linux | Upload capture files and run bounded live captures on an approved interface |

## How it works

- The dashboard sends the capture to the FastAPI sensor using a server-side bearer token. The sensor returns packet metadata and rule findings.
- The API persists capture records and findings, including captures with zero findings. Analysts can review evidence and save a status, verdict, and notes.
- The dashboard also includes login-event simulation and lightweight file, email, and SQL text triage.

```mermaid
flowchart LR
  Analyst["Analyst"] --> Dashboard["Next.js dashboard and API"]
  Dashboard --> Sensor["FastAPI sensor"]
  Dashboard --> Database["PostgreSQL"]
  Interface["Approved Linux interface"] --> Sensor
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

## Verify the local stack

For a live test, load the interfaces under **Live network capture** and start a short capture on an approved interface. A quiet interface can legitimately produce zero findings.

Run the smoke test against the running stack using the same local credentials. It uploads the synthetic fixture and writes a test investigation to the database. Set `SMOKE_LIVE=1` to also verify that an approved interface supports a bounded capture.

```bash
node --env-file=.env scripts/smoke.mjs
```

For local development without Docker, use Node 24, npm 11, Python 3.12, and PostgreSQL. Install with `npm ci --ignore-scripts --no-audit --no-fund`, set `DATABASE_URL`, then run `npm run db:generate` and `npm run db:deploy`. Install the Python dependencies with `python -m pip install -r sensor/requirements.txt`. Start the private sensor with `uvicorn --app-dir sensor app.main:app` and set `SENSOR_URL=http://127.0.0.1:8000` and the same `SENSOR_TOKEN` for Next.js. Start the web app with `npm run dev`. Run the detector suite with `PYTHONPATH=sensor python -m unittest discover -s sensor/tests -v`.

## Hosted demo on Vercel and Neon

Use two Vercel Hobby projects from this repository and a Neon Free PostgreSQL database. The hosted workflow uses PCAP uploads. Keep Docker Compose for live capture.

1. In Neon, create a project. In **Connect**, switch connection pooling off and copy the direct PostgreSQL URI. Keep the SSL options.
2. From the repo root on Windows with Node.js 24, apply the Prisma migrations in PowerShell:

   ```powershell
   npm.cmd ci --ignore-scripts --no-audit --no-fund
   $neonUri = Read-Host "Paste the direct Neon URI" -AsSecureString
   $env:DATABASE_URL = [System.Net.NetworkCredential]::new("", $neonUri).Password
   try {
     npm.cmd run db:deploy
     if ($LASTEXITCODE -ne 0) { throw "Prisma migration failed." }
   } finally {
     Remove-Item Env:DATABASE_URL
     Remove-Variable neonUri
   }
   ```

3. Create the **sensor** Vercel project. Import this repository, use root directory `sensor`, and select **FastAPI**. Turn off **Include source files outside of the Root Directory** in the sensor's project settings, and leave its install and build command overrides off. Set the following variables for **Production**. Deploy and open the stable production domain with `/health` appended. It should return a healthy status in a private browsing window.

   | Variable | Value |
   | --- | --- |
   | `SENSOR_TOKEN` | A strong random secret |
   | `SENSOR_OFFLINE_ONLY` | `1` |

4. Create the **dashboard** Vercel project from the same repository. Leave the root directory at the repository root, select **Next.js**, and use Node.js **24.x**. In **Settings → Build and Deployment**, leave the **Build Command** override off and set the **Install Command** override as shown below.

   | Setting | Command |
   | --- | --- |
   | Install Command | `npm ci --ignore-scripts --no-audit --no-fund` |
   | Build Command | Default (`npm run build`) |

   The default build generates Prisma Client before compiling Next.js. Set these variables for **Production**:

   | Variable | Value |
   | --- | --- |
   | `DATABASE_URL` | The pooled Neon PostgreSQL URI, with the SSL options from Neon |
   | `SENSOR_URL` | The sensor's stable production URL, including `https://`, on one line with no path |
   | `SENSOR_TOKEN` | The same secret used in the sensor project |
   | `APP_USERNAME` | `analyst` |
   | `APP_PASSWORD` | A different strong password for the dashboard |
   | `APP_ORIGIN` | The dashboard's stable production HTTPS URL, without a trailing slash |
   | `NEXT_PUBLIC_VERCEL_DEMO` | `1` |

   Add or correct `APP_ORIGIN` once Vercel shows the stable dashboard URL, then redeploy. The sensor's production domain must be reachable by the dashboard service without an interactive Vercel login. SecureOps authenticates the sensor's PCAP endpoint with the server-side bearer token.

5. Open the dashboard's `/api/healthz` and check for `{"status":"ok"}`. Sign in on the dashboard URL, upload the [synthetic sample](sample_port_scan.pcap), open a finding, save a verdict, and reopen it from **Capture History**.

The hosted demo limits PCAP and PCAPNG uploads to 4 MB and disables live capture on both services. Upload and investigation requests are still authenticated. The root vercel.json runs pending Prisma migrations after a successful production build, before release. Keep Vercel system variables enabled. Preview builds skip migrations. The migration process uses the direct Neon hostname while the running app keeps its pooled connection. Review pending SQL for compatibility with the previous release before merging.

## Operational scope

This is a single-analyst lab with shared dashboard credentials. It stores packet metadata and findings, including addresses and ports. Use approved traffic and set your own backup and data retention procedures before ingesting sensitive captures. The parser supports Ethernet, Linux cooked v1, and raw IP captures, with a 5,000-packet limit and an upload limit of 8 MiB in the local stack. The live UI limits captures to 30 seconds and 500 packets. Rule matches are investigation leads, and the test results describe a small synthetic suite. The file tool flags extensions and does not inspect file contents.
