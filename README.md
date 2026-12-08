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
   | `DATABASE_URL` | The Neon PostgreSQL URI |
   | `SENSOR_URL` | The sensor's stable production HTTPS URL, without a path |
   | `SENSOR_TOKEN` | The same secret used in the sensor project |
   | `APP_USERNAME` | `analyst` |
   | `APP_PASSWORD` | A different strong password for the dashboard |
   | `APP_ORIGIN` | The dashboard's stable production HTTPS URL, without a trailing slash |
   | `NEXT_PUBLIC_VERCEL_DEMO` | `1` |

   Add or correct `APP_ORIGIN` once Vercel shows the stable dashboard URL, then redeploy. The sensor's production domain must be reachable by the dashboard service without an interactive Vercel login. SecureOps authenticates the sensor's PCAP endpoint with the server-side bearer token.

5. Open the dashboard's `/api/healthz` and check for `{"status":"ok"}`. Sign in on the dashboard URL, upload the [synthetic sample](sample_port_scan.pcap), open a finding, save a verdict, and reopen it from **Capture History**.

The hosted demo limits PCAP and PCAPNG uploads to 4 MB and disables live capture on both services. Upload and investigation requests are still authenticated. For PostgreSQL schema changes, run `npm run db:deploy` with the appropriate database connection before deploying the updated dashboard.

## Operational scope

This is a single-analyst lab with shared dashboard credentials. It stores packet metadata and findings, including addresses and ports. Use approved traffic and set your own backup and data retention procedures before ingesting sensitive captures. The dashboard supports Ethernet, Linux cooked v1, and raw IP capture files up to 8 MiB and 5,000 packets. The live UI limits captures to 30 seconds and 500 packets. Rule matches are investigation leads, and the test results describe a small synthetic suite. The file tool flags extensions and does not inspect file contents.
