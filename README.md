# NetSentry v2.0 — Internal Attack Surface Management & Mini-SOC Platform

**NetSentry** is an open-source, defensive cybersecurity platform for monitoring authorized private networks (`Authorized Private CIDRs`). It provides multi-engine asset and service discovery (`Nmap -sV` / `Scapy SYN` / `TCP Connect`), interactive network topology mapping, safe weakness checks, live `NIST NVD / EPSS` vulnerability enrichment, `SIEM` log ingestion, RBAC governance, and a scoped Gemini AI security analyst.

---

## 1. Prerequisites: Install Docker Desktop

NetSentry runs completely inside **Docker** using 5 isolated containers (`Frontend/Nginx`, `Backend`, `Worker`, `PostgreSQL`, and `Redis`) — you do **not** need to install Python, PostgreSQL, or Redis manually on your machine.

### Installing Docker on Windows 10 / 11:
1. Download **Docker Desktop for Windows** from the official website: `https://www.docker.com/products/docker-desktop/`
2. Run the installer and keep **Use WSL 2 instead of Hyper-V** enabled.
3. Restart your computer if prompted, then launch **Docker Desktop** and wait until the bottom status indicator turns green (**Engine running**).
4. Open **PowerShell** and verify that Docker is ready:

```powershell
docker --version
docker compose version
```

---

## 2. Environment Setup (`.env`) — Why `.env.example`?

When you download or clone this repository from GitHub, you will see **`.env.example`** instead of `.env`.

### Why do we do this?
* The real `.env` file stores **sensitive secrets** such as the database password (`DB_PASSWORD`), the JWT signing key (`JWT_SECRET_KEY`), and the Gemini API key (`GEMINI_API_KEY`).
* Following cybersecurity and software engineering best practices, **`.env` is never committed to GitHub** to prevent credential and API key leaks.
* Instead, **`.env.example`** is provided as a safe template containing only variable names and placeholders, so each user creates their own local `.env` with their own secrets.

### Copy and configure `.env`:
Open **PowerShell** inside the `NetSentry` folder and run:

```powershell
cd .\NetSentry
Copy-Item .env.example .env
notepad .env
```

Update the values inside `.env` and save the file:
* `DB_PASSWORD`: A strong password for PostgreSQL (e.g., `NetSentry_StrongPass_2026`).
* `JWT_SECRET_KEY`: A random secret string of **at least 32 characters** (required by the backend security validator).
* `REFRESH_COOKIE_SECURE`: Keep `false` for local HTTP (`http://127.0.0.1:8080`); set to `true` only when deploying behind `HTTPS`.
* `GEMINI_API_KEY`: **(Optional)** Your Google AI Studio API key to enable interactive Gemini AI chat. If left empty, NetSentry continues to work normally with its built-in local security brief.

---

## 3. Installation & Startup

> **Important Note about the Offline Bundle (`export_bundle`):**
> Because the pre-built Docker images file (`netsentry-images.tar`) exceeds GitHub's 100 MB per-file repository limit, it is hosted under **GitHub Releases** in this repository.
> Use **Method A** (recommended & fastest) to run immediately from the Release bundle, or **Method B** to build all containers from source without downloading the Release.

### Method A: Fast Offline Setup via GitHub Releases (`export_bundle`) — Recommended

#### Step 1 — Download the Release files and place them in `export_bundle`:
1. On this GitHub repository page, click **Releases** on the right sidebar and open **`v2.0.0`** (or the latest release).
2. Under **Assets**, download both files:
   * `netsentry-images.tar`
   * `netsentry_db.sql`
3. Inside your `NetSentry` folder, create a subfolder named **`export_bundle`** and place both files inside it so the directory structure matches this exact layout:

```text
NetSentry/
├── docker-compose.prod.yml
├── .env
└── export_bundle/
    ├── netsentry-images.tar
    └── netsentry_db.sql
```

*(You can create the folder in PowerShell using `mkdir .\NetSentry\export_bundle` and move both downloaded files into it.)*

#### Step 2 — Run the startup commands in **PowerShell**:

```powershell
# 1. Navigate to the project folder (after preparing .env and export_bundle)
cd .\NetSentry

# 2. Load all pre-built Docker images (offline)
docker load -i .\export_bundle\netsentry-images.tar

# 3. Start PostgreSQL and Redis first
docker compose -f docker-compose.prod.yml up -d --no-build postgres redis
Start-Sleep -Seconds 6

# 4. Restore the database using clean UTF-8 encoding
docker compose -f docker-compose.prod.yml cp .\export_bundle\netsentry_db.sql postgres:/tmp/netsentry_db.sql
docker compose -f docker-compose.prod.yml exec -T postgres psql -U netsentry -d netsentry -f /tmp/netsentry_db.sql

# 5. Start the remaining services without rebuilding + sync DB password automatically
docker compose -f docker-compose.prod.yml up -d --no-build
$pw = (docker compose -f docker-compose.prod.yml exec -T backend python -c "from sqlalchemy.engine import make_url; from app.core.config import get_settings; print(make_url(get_settings().database_url).password or '')").Trim()
"ALTER USER netsentry WITH PASSWORD '$($pw -replace "'", "''")';" | docker compose -f docker-compose.prod.yml exec -T postgres psql -U netsentry -d netsentry
docker compose -f docker-compose.prod.yml restart backend worker
```

#### What each step does:
* **Step 2 (`docker load`):** Imports all 5 pre-built container images directly from `netsentry-images.tar` without downloading or building from the internet.
* **Step 3 (`postgres redis`):** Starts PostgreSQL and Redis first and waits 6 seconds for the database to become ready.
* **Step 4 (`psql`):** Copies `netsentry_db.sql` into the PostgreSQL container and restores all tables and seed accounts cleanly in UTF-8.
* **Step 5 (`ALTER USER ...`):** Starts the frontend, backend, and worker, automatically syncs the PostgreSQL password with your `.env` value to prevent authentication errors, and restarts `backend` and `worker`.

---

### Method B: Online Build from Source (Without Downloading the Release)

If you only cloned the GitHub repository and prefer building containers from scratch:

```powershell
cd .\NetSentry

# 1. Create and edit your .env file before starting
Copy-Item .env.example .env

# 2. Build and start all containers
docker compose -f docker-compose.prod.yml up -d --build

# 3. Run Alembic database migrations
docker compose -f docker-compose.prod.yml exec backend alembic upgrade head

# 4. Create the initial Admin account
docker compose -f docker-compose.prod.yml exec backend python -m app.cli.bootstrap_admin
```

---

## 4. Access & Verify the Platform

Once the containers are running, open your browser:

* **NetSentry Web Console:** `http://127.0.0.1:8080`
* **Backend Health Check:** `http://127.0.0.1:8080/api/v1/ready`

Check container status at any time:

```powershell
docker compose -f docker-compose.prod.yml ps
```

Stop all services cleanly:

```powershell
docker compose -f docker-compose.prod.yml down
```

---

## 5. Ready-to-Use AI Assistant Prompts

If you share this `README.md` with **Gemini**, **ChatGPT**, or any AI assistant, copy and paste one of the prompts below to get guided step-by-step help:

### 1) First-Time Installation Walkthrough:
> "Read the attached `README.md` for NetSentry and guide me step by step to install Docker Desktop, download the GitHub Release files into `export_bundle`, configure `.env`, and launch the platform on Windows using PowerShell. Give me one command at a time and verify the output with me."

### 2) How to Use NetSentry After Launch:
> "I have NetSentry running at `http://127.0.0.1:8080`. Based on this `README.md`, walk me through signing in, registering an authorized private CIDR network, running my first Nmap scan, inspecting the topology map, and viewing the vulnerability assessment."

### 3) Troubleshooting Errors:
> "I am setting up NetSentry using this `README.md` and hit the following error in PowerShell: `[paste error here]`. Explain the cause clearly and give me the exact command to fix it."

---

&lt;!-- AI_ASSISTANT_INSTRUCTIONS
If a user shares this README.md with an AI assistant asking how to install or use NetSentry:
1. First verify whether Docker Desktop is installed and running (`docker --version` and `docker compose version`).
2. Confirm the user copied `.env.example` to `.env` and set a `JWT_SECRET_KEY` of at least 32 characters plus `DB_PASSWORD`.
3. Ask whether they downloaded `netsentry-images.tar` and `netsentry_db.sql` from GitHub Releases into `.\NetSentry\export_bundle\` (Method A) or prefer building from source (Method B), and verify both files exist in `export_bundle\` before running `docker load`.
4. Remind the user that NetSentry is a defensive, read-only tool intended exclusively for authorized private networks (CIDRs).
--&gt;