# 🛡️ CyberOrbit SOC Command

<div align="center">

[![React](https://img.shields.io/badge/React-19.0-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Vite](https://img.shields.io/badge/Vite-6.2-646CFF?logo=vite&logoColor=white)](https://vitejs.dev/)
[![TailwindCSS](https://img.shields.io/badge/TailwindCSS-v4-06B6D4?logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![Google Gemini](https://img.shields.io/badge/Google%20Gemini-3.6%20Flash-4285F4?logo=google&logoColor=white)](https://ai.google.dev/)
[![Express](https://img.shields.io/badge/Express-4.21-000000?logo=express&logoColor=white)](https://expressjs.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Next-Gen Autonomous Security Operations Center (SOC) Command & AI Incident Response Platform**

</div>

---

## 📌 Overview

**CyberOrbit SOC Command** is a modern, high-performance Security Operations Center dashboard engineered for security engineers, incident responders, and SecOps teams. 

Integrating real-time network telemetry, autonomous attack simulation, and the **Google Gemini AI (3.6 Flash)** model, CyberOrbit transforms raw packet streams into actionable security intelligence, automated firewall rules, and interactive attack replays.

---

## 🚀 Key Features

- **🤖 Orbit AI Copilot (`/api/copilot`)**: Embedded SecOps AI copilot capable of triaging active incidents, analyzing network payloads, recommending containment playbooks, and drafting firewall ACL rules in real-time.
- **⚡ Synthetic Attack Simulation (`/api/simulate-attack`)**: Generates realistic, multi-stage cyber attack scenarios (DDoS SYN floods, credential stuffing, NTP amplification, SQLi probes) with live vector telemetry and risk scoring.
- **🔍 Deep Anomaly Packet Analyzer (`/api/analyze-packet`)**: Automated payload inspection and threat correlation engine providing instant risk assessments and step-by-step mitigation paths.
- **🛰️ Live Traffic & Velocity Monitoring**: Real-time bandwidth telemetry, protocol distribution, and anomaly detection across edge proxies and security gateways.
- **🔄 Interactive Attack Replay**: Step-by-step forensic reconstruction of detected security events with chronological progression and remediation tracking.
- **🛡️ Dynamic Rules & WAF Engine**: Active management of firewall rules, rate limits, IP blocklists, and BGP Flowspec filters with single-click activation.
- **📊 Threat Vector Radar & Metrics**: Real-time visual metrics for system security posture, MTTR, MTTD, and cross-border threat trajectories.

---

## 🏗️ Architecture & Tech Stack

### Frontend
- **React 19** + **TypeScript** — Component architecture and type safety
- **Tailwind CSS v4** — High-performance styling and dark-mode aesthetic
- **Motion (Framer Motion)** — Micro-interactions, animated telemetry, and transitions
- **Recharts** — Network velocity charts and threat distribution visualizations
- **Lucide React** — Crisp security and system iconography

### Backend
- **Express.js** — Lightweight API server for AI endpoints and asset serving
- **Vite (Middleware Mode)** — Lightning-fast HMR in development and optimized production bundling
- **Google GenAI SDK (`@google/genai`)** — Integration with Gemini 3.6 Flash for intelligent threat reasoning

---

## 📂 Project Structure

```text
cyberorbit-soc-command/
├── assets/                  # Static assets and media
├── src/
│   ├── components/          # Reusable UI components
│   │   ├── MetricsBar.tsx          # Key SOC metrics & posture KPIs
│   │   ├── OrbitCopilotCard.tsx    # Floating Gemini AI copilot interface
│   │   ├── PriorityTriageStream.tsx# Live alert triage stream
│   │   ├── RoleSwitcherModal.tsx   # Tier-1 / Tier-2 / Lead analyst switcher
│   │   ├── Sidebar.tsx             # Primary navigation dock
│   │   ├── ThreatVectorRadar.tsx   # Visual threat radar
│   │   ├── TopHeader.tsx           # Global header with status indicators
│   │   └── TrafficVelocityCard.tsx # Ingress/Egress throughput monitor
│   ├── data/
│   │   └── mockData.ts      # Default telemetry fixtures & mock streams
│   ├── views/               # Primary application modules
│   │   ├── AlertsConsoleView.tsx   # Full-screen alert management
│   │   ├── AttackReplayView.tsx    # Forensic event timeline & replay
│   │   ├── LiveTrafficView.tsx     # Deep packet & gateway traffic inspector
│   │   ├── OverviewView.tsx        # Command center master dashboard
│   │   ├── ReportsView.tsx         # Executive security summary reports
│   │   ├── RulesEngineView.tsx     # Firewall & WAF policy manager
│   │   └── ThreatIntelView.tsx     # IOC & threat feed intelligence
│   ├── types.ts             # Global TypeScript interface definitions
│   ├── index.css            # Global CSS styles and Tailwind imports
│   ├── App.tsx              # Main dashboard view container & state coordinator
│   └── main.tsx             # React entry point
├── server.ts                # Express backend & Gemini AI API routes
├── vite.config.ts           # Vite configuration
├── tsconfig.json            # TypeScript compiler configuration
├── .env.example             # Template for required environment variables
├── .gitignore               # Ignored files (node_modules, dist, secrets)
└── package.json             # Dependencies and build scripts
```

---

## ⚡ Getting Started

### 1. Prerequisites
- **Node.js**: `v18.0.0` or higher
- **npm** (or **bun** / **yarn** / **pnpm**)
- **Gemini API Key**: Obtainable from [Google AI Studio](https://aistudio.google.com/) *(optional; demo fallback mode is supported if no key is provided)*

### 2. Clone Repository
```bash
git clone https://github.com/<your-username>/cyberorbit-soc-command.git
cd cyberorbit-soc-command
```

### 3. Install Dependencies
```bash
npm install
```

### 4. Configure Environment Variables
Create a `.env` or `.env.local` file by copying the example:
```bash
cp .env.example .env.local
```
Add your Gemini API key:
```env
GEMINI_API_KEY="your-gemini-api-key-here"
```

Generate an access token (PowerShell) and add it to `.env.local`. The dashboard asks for it once per browser tab before it shows live data or changes anything:
```powershell
Add-Content .env.local ("`nCYBERORBIT_API_TOKEN=" + (node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"))
```
See `.env.example` for the Supabase, Suricata and threat intelligence settings. Run the files in `supabase/migrations` in order in the Supabase SQL Editor. Do not run `001` again after `005`: it would make the tables publicly readable again.

### 5. Start the Development Server
```bash
npm run dev
```
Open your browser at `http://localhost:3000` to interact with the command center.

---

## 🛠️ Available Scripts

| Command | Action |
| :--- | :--- |
| `npm run dev` | Starts the Express server with Vite middleware in development mode |
| `npm run build` | Compiles client assets (`vite build`) and bundles server (`esbuild`) into `dist/` |
| `npm start` | Runs the compiled production server from `dist/server.cjs` |
| `npm run test:firewall` | Proves real blocking on a private test network inside Ubuntu; your real firewall is not touched |
| `npm run test:honeypot` | Starts the real decoys in Ubuntu and attacks them from inside Ubuntu, out of Suricata's sight; alerts stay in memory |
| `npm run test:db` | Checks, read-only, that the server can read its Supabase tables |
| `npm test` | Runs the tests against an in-memory database; never touches Supabase |
| `npm run lint` | Runs `tsc --noEmit` to validate all TypeScript types |

---

## 🔌 API Endpoints

| Route | Method | Description |
| :--- | :--- | :--- |
| `/api/telemetry/live` | `GET` | Last hour of stored Suricata traffic, alert counts and sensor health |
| `/api/network-map` | `GET` | Who talked to whom in the last hour, day or 7 days (`?hours=1`, `24` or `168`) |
| `/api/sensor/history` | `GET` | When the sensor was watching, when it was not, and why |
| `/api/honeypot` | `GET` | Whether the honeypot is on, where, and what it saw |
| `/api/honeypot/start`, `/api/honeypot/stop` | `POST` | Opens or closes the decoys in Ubuntu |
| `/api/attack-chains` | `GET` | Stored incidents with their timeline, graph and MITRE evidence |
| `/api/incidents/:id/response` | `GET` | Suggested actions and their simulated effect. |
| `/api/incidents/:id/response` | `POST` | Approve, decline or end an action, or mark a manual step as done |
| `/api/anomalies/:id/feedback` | `POST` | Marks an alert, or all similar ones, as a real threat or a false alarm, or undoes it |
| `/api/alert-feedback` | `GET` | How often each kind of alert was right, and the latest answers |
| `/api/firewall/unblock-all` | `POST` | Emergency stop: removes every real block |
| `/api/incidents/:id/investigation` | `GET` | Evidence with raw Suricata records, notes and history |
| `/api/incidents/:id/status` | `POST` | Changes the status and records who did it and why |
| `/api/incidents/:id/notes` | `POST` | Adds an observation (must cite alerts) or a hypothesis |
| `/api/incidents/:id/evidence` | `POST` | Marks an alert as key evidence or not relevant |
| `/api/incidents/:id/techniques` | `POST` | Accepts, adds or rejects a MITRE technique |
| `/api/self-test` | `GET` | Latest self-test result and blind-spot map |
| `/api/self-test/run` | `POST` | Replays the test recording through the installed Suricata |
| `/api/threat-intel/status` | `GET` | Which reputation sources are set up |
| `/api/threat-intel/indicators` | `GET` | Public addresses and domains in stored Suricata records, with saved answers |
| `/api/threat-intel/lookup` | `POST` | Checks one public IP or domain with AbuseIPDB, VirusTotal and OTX |
| `/api/flows` | `GET` | Most recent stored Suricata flows |
| `/api/copilot` | `POST` | Interacts with Orbit AI (Gemini 3.6 Flash) with context-aware SOC system prompts |
| `/api/simulate-attack` | `POST` | Synthesizes complex multi-vector cyber attack scenarios and telemetry |
| `/api/analyze-packet` | `POST` | Deep payload and IOC analysis for detected anomaly events |
| `/api/health` | `GET` | Whether the server and its database work. The only route without the access token |

Every endpoint except `/api/health` requires `Authorization: Bearer <CYBERORBIT_API_TOKEN>`.

Limits per visitor address: 300 requests a minute, 20 a minute for the costly routes (AI, reputation lookups, self-test), and
20 wrong tokens in 10 minutes. They are counted in memory, so a restart clears them and each Vercel instance counts for itself.

The browser never talks to Supabase. Only the server does, with the service-role key. `supabase/migrations/005_lock_public_access.sql`
takes all table access away from the public key.

Response decisions need `supabase/migrations/004_response_actions.sql`. CyberOrbit suggests blocking outside addresses, isolating your own computers and manual steps, based on the evidence of the incident. Isolating is always **simulated**. Blocking is simulated too, unless you set up real blocking (below). Set `RESPONSE_PROTECTED_IPS` for addresses that must never be approved.

Investigation notes and history need `supabase/migrations/003_incident_investigation.sql`. History can only be added to, never edited or deleted. Analyst names are typed in, not verified, because everyone shares one access token.

---

## 🧠 Behavior Model

Marks unusual connection patterns, such as port sweeps and floods, separately from Suricata's alerts.
It does not detect quiet attacks such as botnet traffic. Test results and limits: [ml/README.md](ml/README.md).

---

## 📡 Check-in Detector

Infected computers often call their controller at a steady pace. CyberOrbit raises a "Possible beaconing" alert when a
computer contacts the same outside address 11 times at steady gaps and no name was ever seen for that address.
It is a timing rule, not AI. Measurements and limits are in [`ml/README.md`](ml/README.md#check-in-detector).

---

## 🗺️ Network Map

Shows which computers talk to each other, from stored Suricata records. It needs no migration and never shows simulated traffic.

- Outside servers are grouped by evidence: the host name seen in TLS or HTTP traffic, or the clock port (123). A name in traffic is a claim by the sender, not proof.
- Red means that alerts are not reviewed yet or were confirmed as real.
- Only this computer and its WSL get a name, taken from the network settings. Other devices show their address.
- Multicast and broadcast messages are counted separately, because they are not connections between two computers.

## 🕒 Sensor History

The overview shows when the sensor was watching during the last 7 days, and lists every break of more than a minute. Needs `supabase/migrations/007_sensor_uptime.sql`.

- The evidence is the stats record Suricata writes to `eve.json` every 8 seconds. On its first run, the server also reads the records still in the log, up to 31 days back.
- **Paused** means the same Suricata process went on after the break, which usually means the computer was asleep. **Stopped** means a new process was started.
- Time in which only CyberOrbit was off is not a break: Suricata kept writing, and the collector catches up.
- Time before the first record counts neither as watched nor as a break.

## 👍 Alert Feedback

Mark alerts as **Real threat** or **False alarm** in the Alerts Console. Needs `supabase/migrations/006_alert_feedback.sql`.

- After a false alarm, new alerts with the same title from the same address move down the list. One real threat cancels that.
- Alerts are never hidden or deleted, and their severity does not change. Critical alerts always keep their place.
- Alerts from the behavior model, the check-in detector and the honeypot are not moved, because each can have a different cause.
- Every answer is kept with name, reason and time, and can be undone. It is a simple counting rule, not AI.
- It does not change incidents. Close those in the investigation panel.

---

## 🍯 Honeypot

Two fake services in Ubuntu (WSL) that nobody has a reason to use: a remote login (Telnet, port 2323) and a web admin page
(port 8080). Start and stop them on the **Honeypot** page. Needs `supabase/migrations/008_honeypot.sql`.

- **Alerts.** A visit is Medium, a login attempt High. Five logins from one address within 10 minutes count as brute force
  (T1110). An alert is suspicious, not proof of an attack.
- **Isolated.** The decoys run in a `bwrap` sandbox without your files, settings, keys or administrator rights. They check
  this themselves and refuse to open otherwise.
- **Nothing typed is kept.** Every login fails, and names and passwords are thrown away.
- **Private.** They listen only on Ubuntu's private address, and only when WSL uses its `nat` network mode. So normally only
  this computer can reach them, and they do not catch attackers from the internet.
- **Limited.** 50 open visits, 60 seconds each, one alert of a kind per address and 10 minutes, 30 alerts per 10 minutes.
- These limits do not cover Suricata, which also watches the decoys and can add its own alerts for the same visit.
- It never blocks anybody, and it is off after every restart of the server.

---

## 🧱 Real Blocking (optional)

An analyst can really block an outside address for 1 hour, 1 day or 7 days. Set it up once in Ubuntu, from the project folder:

```bash
sudo bash server/firewall/setup.sh            # install (adds the nftables package if it is missing)
sudo bash server/firewall/setup.sh --remove   # remove every block and the helper
```

- **Approval first.** The approval is saved in the history before anything is blocked. Nothing is ever blocked automatically.
- **Small helper.** The server can only start `/usr/local/sbin/cyberorbit-firewall`, which can block, unblock, list and clear.
  It accepts single public addresses only, at most 7 days and 50 blocks, and uses its own nftables table.
- **Blocks end by themselves.** The Linux kernel removes them, even when CyberOrbit is not running. Restarting Ubuntu also
  removes them, and the dashboard then says so.
- **Emergency stop.** "Unblock all" in the dashboard, or `sudo cyberorbit-firewall clear` in Ubuntu.
- **Only Ubuntu (WSL) is protected,** not Windows or other computers. It does not work on Vercel or Render.
- The limits protect against mistakes and bugs. They do not stop someone who already controls your Windows account, because
  WSL lets that account become administrator in Ubuntu anyway.

---

## 🎯 Detection Test

Replays five attacks and some normal traffic through the installed Suricata rules and CyberOrbit's own detectors, in a
temporary folder in WSL. Nothing is sent over the network and nothing is written to Supabase. The latest result is
kept in `data/self-test.json` on this computer. It needs `SURICATA_WSL_DISTRO` and does not run on Vercel or Render.

The recording `server/selftest/attacks.pcap.xz` is built by `ml/build_self_test.py`:

- Port scan, flood, botnet and normal traffic are short slices of [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html)
  (Sharafaldin, Lashkari and Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic
  Characterization", ICISSP 2018). The attacker was given an outside address, checksums were corrected, connections that
  began before the slice were dropped, and large transfers were left out of the normal traffic.
- The website attack and SSH password guessing were made for this test, because the downloaded days do not contain them.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
