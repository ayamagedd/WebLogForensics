<div align="center">

<img src="https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white" />
<img src="https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white" />
<img src="https://img.shields.io/badge/Security-Forensics-red?style=for-the-badge&logo=shield&logoColor=white" />
<img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" />

<br /><br />

# 🔍 Web Server Log Forensics Analyzer

### Detect. Classify. Report.

*A Python + Streamlit tool for analyzing Apache/Nginx access logs and identifying malicious activity, attack patterns, and threat actors.*

<br />

[✨ Features](#-features) · [🚨 Detections](#-attack-detections) · [🚀 Getting Started](#-getting-started) · [📸 Screenshots](#-screenshots) · [📄 Reports](#-report-output)

</div>

---

## 📌 Overview

**Web Server Log Forensics Analyzer** is a security tool built with Python and Streamlit that allows analysts to upload raw Apache or Nginx access logs and instantly receive a full forensic analysis. The tool automatically detects common web attacks, identifies threat actors, classifies severity levels, and generates a downloadable forensics report — all through a clean web interface.

> Built as part of a **Web & Security course**, demonstrating real-world log forensics, attack pattern recognition, and threat classification techniques.

---

## ✨ Features

- 📂 **Upload any Apache/Nginx access log** — up to 200MB
- 🔎 **Automatic attack detection** across 8 attack categories
- 🚨 **Threat actor classification** with severity levels (HIGH / MEDIUM)
- 📊 **Visual dashboards** — top IPs, HTTP status code distribution
- 📄 **Downloadable forensics report** (.txt)
- 📊 **GoAccess HTML dashboard** integration
- ⚙️ **Configurable thresholds** (e.g. brute force sensitivity)
- 🧠 **Indicators of Compromise (IOCs)** extraction
- 💡 **Actionable security recommendations** in every report

---

## 🚨 Attack Detections

| Attack Type | Description |
|------------|-------------|
| 💉 **SQL Injection** | Detects UNION, SELECT, DROP, sleep(), benchmark() and other SQLi payloads in URLs |
| 🖥️ **XSS** | Identifies `<script>`, `onerror`, `document.cookie`, `eval()` and encoded variants |
| 🔐 **Brute Force** | Flags IPs with repeated POST requests to `/login`, `/wp-login`, `/admin` |
| 🐚 **Webshell Hunting** | Detects probes for known webshells: `c99.php`, `r57.php`, `b374k`, `wso.php` |
| 📁 **Sensitive File Access** | Catches attempts to access `.env`, `.aws/credentials`, `wp-config.php`, `backup.sql` |
| 🔍 **Directory Scanning** | Identifies IPs generating excessive 404 errors (automated scanning behavior) |
| 🎭 **URL Evasion** | Detects heavy URL encoding used to bypass WAF/IDS rules |
| 🤖 **Suspicious User Agents** | Flags known attack tools: `sqlmap`, `nikto`, `masscan`, `zgrab`, `nmap` |

---

## 🚀 Getting Started

### Prerequisites

- Python 3.8+
- pip
- GoAccess (optional, for HTML dashboard generation)

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/ayamagedd/log-forensics-analyzer.git
cd log-forensics-analyzer

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
streamlit run log_forensics.py
```

### Dependencies

```txt
streamlit
pandas
```

> Install GoAccess separately for the HTML dashboard feature:
> ```bash
> sudo apt install goaccess   # Linux
> brew install goaccess        # macOS
> ```

---

## 🖥️ Usage

1. Open the app in your browser (`http://localhost:8501`)
2. Set your **Brute Force Threshold** in the sidebar (default: 20 requests)
3. Click **Upload** and select your Apache/Nginx `.log` file
4. The tool automatically analyzes and displays:
   - Overview metrics (total requests, unique IPs, threats found)
   - Detection results per attack category
   - Flagged threat actors table with severity
   - IP address and status code charts
   - Full forensics report
5. Download the `.txt` report or GoAccess HTML dashboard

---

## 📸 Screenshots

### Upload Interface
![Upload Interface](https://github.com/user-attachments/assets/75cfeb6b-e938-448c-a299-1373dfba91ef)

### Overview Dashboard
![Overview Dashboard](https://github.com/user-attachments/assets/abf58d5d-ed19-4f60-a0e9-981c221c2830)

### Flagged Threat Actors
![Threat Actors](https://github.com/user-attachments/assets/c30450bb-f0a4-468d-b590-a78123884a17)

### Full Forensics Report
![Forensics Report](https://github.com/user-attachments/assets/03342381-3287-4ee1-a91d-573eb0d5d00e)


---

## 📄 Report Output

Every analysis generates a structured forensics report containing:

```
======================================================================
WEB SERVER LOG FORENSICS REPORT
======================================================================
Generated: 2026-05-24 ...

GENERAL STATISTICS
- Total Requests
- Unique IPs
- 404 Errors

DETECTION RESULTS
- SQL Injection Attempts
- XSS Attempts
- Brute Force IPs
- Scanning IPs
- Sensitive File Access
- Webshell Probes
- Evasion Attempts

THREAT ACTORS
- IP | Severity | Threat Type

INDICATORS OF COMPROMISE (IOCs)
- Malicious IPs with threat classification
- Sensitive paths confirmed to exist

RECOMMENDATIONS
- Actionable firewall, WAF, and server hardening steps
======================================================================
```

---

## 🗂️ Project Structure

```
log-forensics-analyzer/
├── log_forensics.py        # Main Streamlit application
├── requirements.txt        # Python dependencies
├── README.md               # Project documentation
├── screenshots/            # UI screenshots
└── sample_logs/            # Sample log files for testing (optional)
```

---

## 🔒 Security Patterns Reference

### SQL Injection Keywords Detected
`union` · `select` · `insert` · `drop` · `exec` · `1=1` · `--` · `sleep()` · `benchmark()` · `xp_cmdshell` · `information_schema`

### XSS Patterns Detected
`<script>` · `javascript:` · `onerror` · `onload` · `alert()` · `%3cscript` · `document.cookie` · `eval()`

### Webshells Detected
`c99.php` · `r57.php` · `shell.php` · `b374k` · `wso.php` · `zwso.php` · `filemanager.php` · `backdoor`

### Suspicious Agents Detected
`sqlmap` · `nikto` · `masscan` · `nmap` · `zgrab` · `curl` · `python-requests` · `go-http-client`

---

## 👨‍💻 Author

**Aya Magedd**
- GitHub: [@ayamagedd](https://github.com/ayamagedd)

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

---

<div align="center">

Made with 🐍 Python · Built for the Web & Security Course

⭐ Star this repo if you found it useful!

</div>
