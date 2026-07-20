# NetScan — Network Security Scanner v3.0
### A Defense-in-Depth Vulnerability Assessment Tool

> **Legal Notice:** Only scan systems you own or have explicit written permission
> to test. Unauthorized network scanning is illegal in most jurisdictions.

---

## Table of Contents

1. [What This Is](#1-what-this-is)
2. [System Requirements](#2-system-requirements)
3. [Installation](#3-installation)
4. [Quick Start — Flask UI](#4-quick-start--flask-ui)
5. [Quick Start — CLI](#5-quick-start--cli)
6. [Demo Walkthrough](#6-demo-walkthrough)
7. [All 13 Modules Explained](#7-all-13-modules-explained)
8. [UI Features Guide](#8-ui-features-guide)
9. [CLI Reference](#9-cli-reference)
10. [Export Formats](#10-export-formats)
11. [Optional Tools and Integrations](#11-optional-tools-and-integrations)
12. [Troubleshooting](#12-troubleshooting)
13. [Architecture Overview](#13-architecture-overview)

---

## 1. What This Is

NetScan is a comprehensive Python-based network security scanner that implements
every technique from the project abstract:

| Abstract Requirement | Implemented As |
|---|---|
| Scan hosts, devices, ports, services | Module 1 (Host Discovery) + Module 2 (Port Scanner) |
| Outdated software / missing patches | Module 3 (CVE Vulnerability Checker) |
| Open / unnecessary ports | Module 3 (Port Risk Assessment) |
| Insecure configurations | Module 4 (SSL/TLS Auditor) + Module 6 (HTTP Scanner) |
| Signs of malicious activity | Module 9 (Behavioral Analyzer) |
| Automated detection engines + vulnerability databases | Module 3 (CVE DB + confidence scoring) |
| Behavioral analytics | Module 9 (port anomalies, suspicious combos, evasion detection) |
| Prioritize by severity and exploitability | Module 7 (Risk Scorer, CVSS-weighted) |
| Continuous monitoring | Module 10 (scheduled scan daemon with delta diffing) |
| Compliance checks | Module 11 (PCI-DSS / NIST SP 800-53 / ISO 27001) |
| Detailed reporting | Module 8 (JSON, HTML, SIEM CEF, Snort, Ansible, Remediation) |
| False positive reduction | Confidence scoring + per-finding suppression list |
| Authenticated scanning | Module 12 (FTP, Redis, HTTP Basic Auth) |
| SIEM integration | CEF output for Splunk / Sentinel / QRadar |
| IDS integration | Auto-generated Snort rules from confirmed findings |
| Network segmentation | Module 13 (inter-VLAN reachability probing) |
| Patch management automation | Ansible playbook generation |
| Remediation workflow | Prioritized 4-track action report with SLAs |

---

## 2. System Requirements

### Mandatory

| Requirement | Minimum | Notes |
|---|---|---|
| Python | 3.10 | 3.11 or 3.12 recommended |
| pip | 22+ | Comes bundled with Python |
| OS | Linux / macOS / Windows 10+ | Linux recommended for full ICMP support |

```bash
# Check your Python version first
python3 --version
```

---

## 3. Installation

### Step 1 — Unzip

```bash
unzip netscan_full.zip
cd netscan_full
```

### Step 2 — Create a virtual environment (recommended)

```bash
# Create
python3 -m venv venv

# Activate on Linux/macOS
source venv/bin/activate

# Activate on Windows
venv\Scripts\activate
```

### Step 3 — Install Python dependencies

```bash
pip install -r requirements.txt
```

What gets installed:

| Package | Purpose |
|---|---|
| flask | Web UI server and SSE streaming |
| requests | HTTP security scanning (Module 6) |
| dnspython | DNS enumeration and zone transfer (Module 5) |
| colorama | Colored terminal output in CLI mode |
| tabulate | Terminal table formatting |
| cryptography | SSL/TLS certificate inspection (Module 4) |
| schedule | Continuous monitoring scheduler (Module 10) |

### Step 4 — Verify

```bash
python3 -c "
import flask, requests, dns.resolver, colorama, cryptography, schedule
print('All dependencies OK')
"
```

---

## 4. Quick Start — Flask UI

```bash
python app.py
```

Open your browser at **http://localhost:5000**

Optional flags:
```bash
python app.py --port 8080     # use different port
python app.py --debug         # show Python errors in browser
```

---

## 5. Quick Start — CLI

The scanner also runs as a standalone CLI tool without the Flask UI.

```bash
# Full scan — all 13 modules
python network_scanner.py --target 192.168.1.1 --full

# Subnet sweep
python network_scanner.py --target 192.168.1.0/24 --ports 1-1024

# Web + SSL + DNS audit
python network_scanner.py --target example.com --web --ssl --dns

# Everything including SIEM, IDS, Ansible, compliance
python network_scanner.py --target 10.0.0.1 \
  --full --siem --ids --patch-report --compliance pci_dss
```

---

## 6. Demo Walkthrough

Use your own machine (127.0.0.1) or a VM you control for all demos.

---

### Demo 1 — Basic port scan

1. Run `python app.py` and open http://localhost:5000
2. Enter `127.0.0.1` in the Target field
3. Set Ports to: `21,22,23,80,443,3306,5432,6379,8080,8443`
4. Enable: Port Scan only
5. Click **INITIATE SCAN**

What you will see:
- Phase tracker lights up as each phase activates
- Ports tab fills with a table of open ports, service names, versions, and banners
- Vulnerabilities tab shows CVE matches with confidence percentage and patch guidance
- Behavioral Analyzer fires if any suspicious port combinations are present
- Terminal streams every event live

---

### Demo 2 — Web security audit

1. Enter a domain or local web server address
2. Enable: Port Scan + SSL/TLS + HTTP Audit
3. Click **INITIATE SCAN**

What you will see:
- SSL/TLS card in Ports tab showing TLS version, days to certificate expiry, weak cipher findings
- HTTP tab showing security header checklist (green = present, red = MISSING)
- Sensitive path findings if any of the 24 probed paths respond with non-404

---

### Demo 3 — DNS enumeration

1. Enter a domain name
2. Enable: DNS Enum
3. Click **INITIATE SCAN**

What you will see:
- DNS tab with all record types found (A, AAAA, MX, NS, TXT, CNAME, SOA)
- Discovered subdomains listed as green pills
- MEDIUM finding if SPF or DMARC records are missing
- CRITICAL finding if zone transfer succeeds

---

### Demo 4 — Compliance check

1. Enter your target
2. Set Compliance Framework dropdown to: PCI-DSS
3. Enable: Port Scan + SSL/TLS + HTTP Audit
4. Click **INITIATE SCAN**

What you will see:
- Compliance tab with a table of all PCI-DSS controls checked
- PASS / FAIL per control with violation count and detail
- Summary row showing pass rate (e.g. "14/22 controls passed")
- Controls covered include 1.1.6, 1.2.1, 4.1, 6.3.3, 6.4.1, 8.3.6

---

### Demo 5 — All six export formats

After any completed scan:
1. Scroll down in the sidebar to the Export Reports section
2. Click each button:

| Button | Downloads |
|---|---|
| JSON | Full machine-readable scan result |
| HTML | Dark-themed compliance report |
| SIEM | CEF-format events for Splunk / Sentinel / QRadar |
| Snort | IDS rule file ready to load |
| Ansible | Remediation playbook per vulnerable host |
| Workflow | Prioritized 4-track action plan with SLA assignments |

---

### Demo 6 — Authenticated scanning

1. Set up a service with default credentials on your test system.
   Good options: Redis without a password, FTP with anonymous login enabled.
2. Enable: Port Scan + Auth Scan
3. Click **INITIATE SCAN**

What you will see:
- Phase 7 activates after the port scan
- Any accepted default credential appears as a CRITICAL finding
- Shows the exact credential pair that worked
- Patch guidance included (e.g. "Set requirepass in redis.conf; bind to 127.0.0.1")

---

### Demo 7 — False positive suppression

1. Run any scan that produces findings
2. Go to the Vulnerabilities tab
3. Find a finding you want to accept as a known risk
4. Click the **Suppress** button on that finding
5. The finding fades to 35% opacity (acknowledged state)
6. Run the same scan again — that finding is silently skipped

The suppression key is written to `.scan_suppress.json` on disk.

---

### Demo 8 — Continuous monitoring (CLI)

```bash
python network_scanner.py \
  --target 192.168.1.0/24 \
  --ports 22,80,443,3306,3389 \
  --monitor \
  --interval 300

# Example output every 5 minutes:
# [MONITOR] Scheduled scan starting at 2025-01-15T14:00:00
# [MONITOR] 2 NEW findings since last run:
# [VULN]    [CRITICAL] 192.168.1.42:23 — Telnet transmits data in cleartext
# [MONITOR] Risk score increased by 10 points
# [MONITOR] Next scan scheduled: 2025-01-15T14:05:00
```

Only NEW findings are reported each cycle. Ctrl+C stops the daemon.

---

### Demo 9 — Segmentation verification (CLI)

```bash
python network_scanner.py \
  --target 10.0.1.0/24 \
  --segments 10.0.1.0/24,10.0.2.0/24

# Example output:
# [WARN] Segmentation violation: 10.0.1.0/24 -> 10.0.2.5:22 (SSH)
# [WARN] Segmentation violation: 10.0.1.0/24 -> 10.0.2.5:3306 (MySQL)
# Segmentation checks: 420 probes, 2 violation(s)
```

---

## 7. All 13 Modules Explained

**Module 1 — Host Discovery**
Sweeps a target IP or CIDR for live hosts. Uses ICMP ping, falls back to TCP
probes on ports 80, 443, 22, 445 for hosts with ICMP blocked. Runs concurrently
— a /24 sweep takes roughly 5 seconds.

**Module 2 — Port Scanner**
TCP connect scan with banner grabbing. Records port, state, service name, raw
banner, and extracts a structured version string (e.g. Apache/2.4.49) via regex.

**Module 3 — Vulnerability Checker**
Two detection strategies run on every open port:
1. CVE database matching — versions are looked up in VULN_SIGNATURES (Apache/2.4.49 maps to CVE-2021-41773 CRITICAL)
2. Port risk assessment — structurally dangerous services flagged regardless of version (Telnet port 23 is always CRITICAL)
Each finding carries a confidence score (1.0 = version-exact, 0.7 = partial) and
a suppression mechanism to accept known risks.

**Module 4 — SSL/TLS Auditor**
Tests certificate validity (expiry, self-signed), deprecated protocol support
(SSLv2, SSLv3, TLSv1.0, TLSv1.1), and weak cipher suites (RC4, DES, 3DES, NULL,
EXPORT, MD5).

**Module 5 — DNS Enumerator**
Queries all standard record types, attempts AXFR zone transfer (CRITICAL if it
succeeds), brute-forces 30 common subdomain names concurrently, and checks for
SPF and DMARC records.

**Module 6 — HTTP Security Scanner**
Static analysis: audits 7 security headers (HSTS, CSP, X-Frame-Options, etc.),
CORS policy, cookie Secure/HttpOnly flags, server version disclosure.
Dynamic analysis: probes 24 sensitive paths (.env, .git/HEAD, phpinfo.php, /admin/, etc.)

**Module 7 — Risk Scorer**
Aggregates all findings with CVSS-weighted scoring:
score += severity_weight x confidence_weight
Four bands: LOW (0), MEDIUM (1-19), HIGH (20-49), CRITICAL (50+).

**Module 8 — Report Generator**
Six output formats: JSON, HTML, SIEM CEF, Snort rules, Ansible playbook, and
a prioritized remediation workflow document.

**Module 9 — Behavioral Analyzer**
Detects signs of malicious activity: suspicious port combinations (IRC ports,
Metasploit port 4444, backdoor port 31337, Cobalt Strike ports), non-standard
services (evasion indicator), excessive open ports (>20, possible pivot), banner
anomalies (version spoofing).

**Module 10 — Continuous Monitor**
Wraps the scanner in a daemon. Diffs each run against a baseline file and reports
only new findings, resolved issues, new ports, and risk score delta. First run on
startup, then on schedule.

**Module 11 — Compliance Checker**
Maps findings to specific control IDs across PCI-DSS (1.1.6, 1.2.1, 2.1, 4.1,
4.2.1, 6.3.3, 6.4.1, 6.5.4, 8.3.6), NIST SP 800-53 (CM-7, SC-7, SC-8, SC-23,
SI-2, RA-5, IA-5), and ISO 27001 (A.9, A.10, A.12, A.13, A.14, A.18).

**Module 12 — Authenticated Scanner**
Tests FTP for anonymous login and 5 common credential pairs via raw socket.
Tests Redis for unauthenticated PING response. Tests HTTP endpoints for default
Basic Auth credentials against 401 challenges.

**Module 13 — Segmentation Verifier**
Takes a comma-separated list of CIDRs and probes 8 sensitive ports
(22, 23, 3389, 445, 3306, 5432, 6379, 27017) across segment boundaries.
Any reachability is a HIGH segmentation violation with a specific firewall rule
recommendation.

---

## 8. UI Features Guide

### Sidebar

| Control | Description |
|---|---|
| Target | IP, hostname, or CIDR |
| Port Range | 21,22,443 or 1-1024 |
| Threads | 1-500, default 100 |
| Port Scan | Core discovery module |
| SSL/TLS | Certificate and cipher audit |
| DNS Enum | Subdomain and record scan |
| HTTP Audit | Header and path audit |
| Auth Scan | Default credential testing |
| Compliance | PCI-DSS / NIST / ISO 27001 / All |
| Segments | CIDRs for segmentation check |

### Result tabs

| Tab | Contents |
|---|---|
| Overview | Risk score banner + top findings summary |
| Vulnerabilities | All findings with CVE, severity, confidence %, patch guidance, suppress button |
| Ports | Per-host port table with service, version, banner |
| Behavioral | Anomaly findings (suspicious ports, evasion, excessive exposure) |
| Compliance | Control-by-control PASS/FAIL with violation details |
| DNS | Record types, subdomains, SPF/DMARC status |
| HTTP | Security header checklist, sensitive paths found |
| Segmentation | Inter-VLAN violation findings |

### Suppress button
Each vulnerability has a Suppress button. Clicking it writes the finding's key
to `.scan_suppress.json` and fades the finding visually. Suppressed findings are
silently skipped on future scans.

### Past scans
The sidebar lists the 20 most recent scans. Click any to reload it fully —
all tabs repopulate and export buttons reactivate.

---

## 9. CLI Reference

| Flag | Default | Description |
|---|---|---|
| --target | required | IP, hostname, or CIDR |
| --ports | common set | 22,80,443 or 1-1024 |
| --threads | 150 | Concurrent scan threads |
| --ssl | off | SSL/TLS audit |
| --dns | off | DNS enumeration |
| --web | off | HTTP security scan |
| --auth | off | Default credential testing |
| --full | off | All modules + all outputs |
| --compliance | none | pci_dss / nist / iso27001 / all |
| --output | off | Save JSON + HTML + remediation reports |
| --siem | off | Export CEF file |
| --ids | off | Generate Snort rule file |
| --patch-report | off | Generate Ansible playbook |
| --monitor | off | Continuous monitoring daemon |
| --interval | 3600 | Monitor interval in seconds |
| --segments | none | 10.0.1.0/24,10.0.2.0/24 |
| --suppress-file | .scan_suppress.json | Path to suppression list |
| --verbose | off | Debug-level output |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Risk level is LOW |
| 1 | Risk level is MEDIUM, HIGH, or CRITICAL |
| 130 | Interrupted with Ctrl+C |

Use exit code 1 to block CI/CD deployments:
```bash
python network_scanner.py --target 10.0.0.1 --full
if [ $? -ne 0 ]; then
    echo "Security issues found — blocking deployment"
    exit 1
fi
```

---

## 10. Export Formats

### JSON
Full structured scan result. Every finding carries host, port, service, severity,
CVE, description, patch guidance, confidence score, and category. Compatible with
SIEM ingest, Jira import, and custom processing.

### HTML
Self-contained dark-themed report. Includes executive summary with metadata grid,
risk score banner, full vulnerability table, compliance results, and raw scan data.
Open in any browser — no server required.

### SIEM CEF (Common Event Format)
One line per finding. Works with Splunk, Microsoft Sentinel, IBM QRadar, ArcSight.
Each line contains src IP, port, app, message, patch guidance, and confidence score.

### Snort Rules
Load directly into Snort 3 or Suricata. Rules cover:
- Inbound connections to high-risk ports
- Vulnerable banner signatures
- CVE-specific payload patterns

### Ansible Playbook
One task per CRITICAL/HIGH finding. Tagged by CVE ID and severity. Run with
`ansible-playbook scan_remediate.yml -i inventory.ini --check` for a dry run first.

### Remediation Workflow
Four-track prioritized action plan:
- Track 1: CRITICAL — 24-hour SLA
- Track 2: HIGH — 7-day SLA
- Track 3: MEDIUM — 30-day SLA
- Track 4: LOW — next cycle
Each item includes host, CVE, description, action, owner field, and status checkbox.

---

## 11. Optional Tools and Integrations

These are not required to run NetScan but extend its capabilities significantly.

### Network scanning

| Tool | Install | Purpose |
|---|---|---|
| nmap | `apt install nmap` or brew install nmap | SYN scan, OS fingerprinting, NSE scripts |
| masscan | `apt install masscan` | Extremely fast port scanner for large ranges |
| python-nmap | `pip install python-nmap` | Python wrapper for nmap |

```bash
# Install nmap on Ubuntu/Debian
sudo apt install nmap

# Install on macOS
brew install nmap

# Python wrapper
pip install python-nmap
```

### SSL/TLS deeper analysis

| Tool | Install | Purpose |
|---|---|---|
| testssl.sh | `apt install testssl` | Comprehensive TLS testing: BEAST, POODLE, Heartbleed, CRIME |
| sslyze | `pip install sslyze` | Python-native TLS analyzer |
| openssl | pre-installed | Manual cipher testing from CLI |

```bash
# Comprehensive TLS test
testssl.sh https://192.168.1.1

# Python-native
pip install sslyze
python -m sslyze 192.168.1.1:443
```

### Vulnerability database feeds (keep CVEs current)

| Source | URL |
|---|---|
| NVD (NIST) | https://nvd.nist.gov/vuln/data-feeds — JSON feeds, updated daily |
| CVE List | https://cve.mitre.org/data/downloads |
| OSV | https://osv.dev — Open Source Vulnerabilities API |

Extend VULN_SIGNATURES in network_scanner.py with fresh data from NVD:
```python
import requests
r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20")
for item in r.json()["vulnerabilities"]:
    cve_id = item["cve"]["id"]
    desc   = item["cve"]["descriptions"][0]["value"]
    # Add entry to VULN_SIGNATURES
```

### SIEM platforms

| Platform | How to ingest CEF output |
|---|---|
| Splunk | Settings > Data Inputs > Files and Directories > point to .cef file |
| Microsoft Sentinel | Upload via Log Analytics workspace custom logs |
| IBM QRadar | CEF natively supported via Log Source Management |
| Elastic SIEM | JSON export via Filebeat into Elasticsearch |

### IDS integration

| Tool | Install | How to use |
|---|---|---|
| Snort 3 | snort.org | Copy .rules file to /etc/snort/rules/local.rules |
| Suricata | `apt install suricata` | Snort-compatible rules work directly |

```bash
# Test rules with Snort
snort -T -c /etc/snort/snort.conf -R scan_snort.rules

# Reload Suricata rules
suricatasc -c reload-rules
```

### Patch management

| Tool | Install | How to use |
|---|---|---|
| Ansible | `pip install ansible` | `ansible-playbook scan_remediate.yml -i hosts.ini` |
| Ansible AWX | github.com/ansible/awx | Import and schedule automated runs |

```bash
pip install ansible

# Dry run first
ansible-playbook scan_20250115_remediate.yml \
  -i inventory.ini \
  --tags critical \
  --check
```

### SSH-based authenticated scanning (deeper than Module 12)

```bash
pip install paramiko netmiko
```

With paramiko you can extend Module 12 to SSH into hosts and check installed
package versions against the CVE database, running service configurations, and
kernel patch status.

### Web application scanning (complement to Module 6)

| Tool | Install | Purpose |
|---|---|---|
| OWASP ZAP | zaproxy.org | Full web app vulnerability scanner |
| nikto | `apt install nikto` | Web server vulnerability scanner |
| wfuzz | `pip install wfuzz` | Web fuzzer |

```bash
# Run nikto against targets found by NetScan
nikto -h 192.168.1.1 -port 80,8080,8443
```

### Container and cloud scanning

| Tool | Purpose |
|---|---|
| Trivy (`apt install trivy`) | Container image and Kubernetes CVE scanning |
| AWS Inspector | Native AWS vulnerability assessment |
| Prowler (`pip install prowler`) | AWS / GCP / Azure misconfiguration audit |

```bash
# Scan a Docker image found during port scan
trivy image nginx:1.16.1

# Scan Kubernetes cluster
trivy k8s --report summary cluster
```

### Ticketing integration

NetScan JSON output maps directly to Jira / ServiceNow ticket fields.
Each vulnerability has host, port, service, severity, CVE, description, and patch
fields that correspond to standard ticket properties.

```bash
# Create Jira ticket from a finding (example)
curl -X POST https://your-org.atlassian.net/rest/api/3/issue \
  -H "Authorization: Basic $JIRA_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"fields":{"project":{"key":"SEC"},"summary":"[CRITICAL] CVE-2021-41773 on 192.168.1.1","issuetype":{"name":"Bug"},"priority":{"name":"Highest"}}}'
```

---

## 12. Troubleshooting

**No hosts found**
```bash
# Test ICMP manually
ping -c 1 192.168.1.1

# NetScan falls back to TCP probes automatically if ICMP is blocked
# Reduce threads if rate-limiting is suspected
python network_scanner.py --target 192.168.1.1 --threads 10
```

**DNS module returns nothing**
```bash
python3 -c "import dns.resolver; print(dns.resolver.resolve('google.com','A'))"
pip install --upgrade dnspython
```

**SSL audit errors**
```bash
pip install --upgrade cryptography
python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"
# Needs OpenSSL 1.1+ or LibreSSL 3+
```

**HTTP scanner no results**
```bash
pip install --upgrade requests
python3 -c "import requests; print(requests.get('http://httpbin.org/get').status_code)"
```

**ICMP permission error on Linux**
```bash
# Option 1: run with sudo (not for production)
sudo python network_scanner.py --target 192.168.1.0/24

# Option 2: grant NET_RAW capability (safer)
sudo setcap cap_net_raw+ep $(which python3)
```

**Flask port already in use**
```bash
lsof -i :5000
python app.py --port 5001
```

---

## 13. Architecture Overview

```
netscan_full/
├── app.py                     Flask backend
│   ├── POST /api/scan/start   spawns background thread per scan
│   ├── GET  /api/scan/stream  SSE stream (real-time events to browser)
│   ├── GET  /api/report/...   on-demand report generation and download
│   └── GET  /api/scans        scan history (last 20)
│
├── network_scanner.py         13-module scanner engine (2,372 lines)
│   ├── Module 1:  HostDiscovery
│   ├── Module 2:  PortScanner
│   ├── Module 3:  VulnerabilityChecker   CVE DB + confidence scoring
│   ├── Module 4:  SSLAuditor
│   ├── Module 5:  DNSEnumerator
│   ├── Module 6:  HTTPScanner
│   ├── Module 7:  RiskScorer
│   ├── Module 8:  ReportGenerator        6 output formats
│   ├── Module 9:  BehavioralAnalyzer
│   ├── Module 10: ContinuousMonitor
│   ├── Module 11: ComplianceChecker      PCI-DSS, NIST, ISO 27001
│   ├── Module 12: AuthenticatedScanner
│   ├── Module 13: SegmentationVerifier
│   └── Orchestrator: NetworkSecurityScanner
│
├── templates/
│   └── index.html             single-page UI (HTML/CSS/JS, no framework needed)
│
├── requirements.txt
├── README.md
├── .scan_suppress.json        created on first suppress action
└── .scan_baseline.json        created on first --monitor run
```

### Data flow

```
Browser
  |
  +-- POST /api/scan/start
  |     Flask spawns background thread: _run_scan()
  |     Each scanner module pushes events to queue.Queue
  |
  +-- GET /api/scan/stream/<id>   (Server-Sent Events)
  |     Events stream to browser in real time
  |     Browser updates tabs as data arrives
  |
  +-- GET /api/report/<id>/<format>   (on demand)
        ReportGenerator writes to tmp
        Flask sends file to browser for download
```

---

*NetScan v3.0 — Full implementation of the Network Security Scanner project abstract.*
