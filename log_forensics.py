#!/usr/bin/env python3

"""
Web Server Log Forensics Analyzer + GoAccess Integration
Run with:
streamlit run log_forensics.py
"""

import re
import os
import tempfile
import subprocess
from collections import defaultdict, Counter
from datetime import datetime

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components


# =========================================================
# ATTACK PATTERNS
# =========================================================

SQLI_PATTERNS = [
    "union", "select", "insert", "drop", "exec",
    "1=1", "or 1", "--", "sleep(", "benchmark(",
    "xp_cmdshell", "information_schema"
]

XSS_PATTERNS = [
    "script", "javascript", "onerror", "onload",
    "alert(", "%3cscript", "document.cookie", "eval("
]

WEBSHELL_PATTERNS = [
    "wp_filemanager", "c99.php", "r57.php",
    "shell.php", "cmd.php", "webshell",
    "backdoor", "zwso.php", "class-t.api",
    "filemanager.php", "b374k", "wso.php"
]

SENSITIVE_FILES = [
    ".env", ".env.local", ".env.production",
    ".aws/credentials", ".git/config",
    "wp-config.php", "credentials.json",
    "backup.sql", "database.sql",
    ".htpasswd", ".docker/config.json",
    "phpinfo.php", "info.php"
]

BRUTEFORCE_PATHS = [
    "/login",
    "/wp-login",
    "/admin",
    "/wp-admin",
    "/signin"
]

SUSPICIOUS_AGENTS = [
    "curl",
    "go-http-client",
    "python-requests",
    "masscan",
    "nikto",
    "sqlmap",
    "securityscanner",
    "zgrab",
    "nmap"
]


# =========================================================
# LOG REGEX
# =========================================================

LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<url>\S+) \S+" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)")?'
)


# =========================================================
# PARSE LOGS
# =========================================================

def parse_log(filepath):

    entries = []
    failed = 0

    with open(filepath, "r", errors="replace") as f:

        for line in f:

            m = LOG_PATTERN.match(line.strip())

            if m:
                entries.append(m.groupdict())
            else:
                failed += 1

    return entries, failed


# =========================================================
# BASIC STATS
# =========================================================

def get_basic_stats(entries):

    ips = Counter(e["ip"] for e in entries)
    statuses = Counter(e["status"] for e in entries)
    urls = Counter(e["url"] for e in entries)
    agents = Counter((e.get("agent") or "-") for e in entries)

    return {
        "total": len(entries),
        "unique_ips": len(ips),
        "top_ips": ips.most_common(20),
        "statuses": statuses,
        "top_urls": urls.most_common(20),
        "top_agents": agents.most_common(10),
        "not_found": statuses.get("404", 0)
    }


# =========================================================
# SQLI DETECTION
# =========================================================

def detect_sqli(entries):

    hits = []

    for e in entries:

        url = e["url"].lower()

        for p in SQLI_PATTERNS:

            if p in url:
                hits.append(e)
                break

    return hits


# =========================================================
# XSS DETECTION
# =========================================================

def detect_xss(entries):

    hits = []

    for e in entries:

        url = e["url"].lower()
        agent = (e.get("agent") or "").lower()

        for p in XSS_PATTERNS:

            if p in url or p in agent:
                hits.append(e)
                break

    return hits


# =========================================================
# WEBSHELL DETECTION
# =========================================================

def detect_webshells(entries):

    hits = []

    for e in entries:

        url = e["url"].lower()

        for p in WEBSHELL_PATTERNS:

            if p in url:
                hits.append(e)
                break

    return hits


# =========================================================
# SENSITIVE FILE ACCESS
# =========================================================

def detect_sensitive(entries):

    hits = []

    for e in entries:

        url = e["url"].lower()

        for p in SENSITIVE_FILES:

            if p in url:
                hits.append(e)
                break

    return hits


# =========================================================
# BRUTE FORCE DETECTION
# =========================================================

def detect_bruteforce(entries, threshold=20):

    brute = defaultdict(list)

    for e in entries:

        if e["method"] == "POST":

            for path in BRUTEFORCE_PATHS:

                if e["url"].startswith(path):
                    brute[e["ip"]].append(e)

    return {
        ip: reqs
        for ip, reqs in brute.items()
        if len(reqs) >= threshold
    }


# =========================================================
# SCANNING DETECTION
# =========================================================

def detect_scanning(entries, threshold=10):

    scans = defaultdict(list)

    for e in entries:

        if e["status"] == "404":
            scans[e["ip"]].append(e)

    return {
        ip: reqs
        for ip, reqs in scans.items()
        if len(reqs) >= threshold
    }


# =========================================================
# USER AGENT DETECTION
# =========================================================

def detect_agents(entries):

    hits = []

    for e in entries:

        agent = (e.get("agent") or "").lower()

        for p in SUSPICIOUS_AGENTS:

            if p in agent:
                hits.append(e)
                break

    return hits


# =========================================================
# URL EVASION
# =========================================================

def detect_evasion(entries):

    hits = []

    for e in entries:

        if e["url"].count("%") >= 4:
            hits.append(e)

    return hits


# =========================================================
# THREAT CLASSIFICATION
# =========================================================

def classify_threats(stats, scanning, sensitive, webshells):

    threats = []

    for ip, count in stats["top_ips"]:

        if count > 200:

            threats.append({
                "ip": ip,
                "requests": count,
                "type": "Automated Traffic",
                "severity": "HIGH"
            })

    for ip, reqs in scanning.items():

        threats.append({
            "ip": ip,
            "requests": len(reqs),
            "type": "Directory Scanning",
            "severity": "MEDIUM"
        })

    for e in webshells:

        threats.append({
            "ip": e["ip"],
            "requests": 1,
            "type": "Webshell Hunting",
            "severity": "HIGH"
        })

    for e in sensitive:

        threats.append({
            "ip": e["ip"],
            "requests": 1,
            "type": "Sensitive File Access",
            "severity": "HIGH"
        })

    return threats


# =========================================================
# REPORT GENERATION
# =========================================================

def generate_report(stats, sqli, xss, brute,
                    scanning, sensitive,
                    webshells, evasion,
                    threats):

    lines = []

    w = lines.append

    w("=" * 70)
    w("WEB SERVER LOG FORENSICS REPORT")
    w("=" * 70)

    w(f"Generated: {datetime.now()}")
    w("")

    w("GENERAL STATISTICS")
    w("-" * 40)

    w(f"Total Requests: {stats['total']}")
    w(f"Unique IPs: {stats['unique_ips']}")
    w(f"404 Errors: {stats['not_found']}")
    w("")

    w("DETECTION RESULTS")
    w("-" * 40)

    w(f"SQL Injection Attempts: {len(sqli)}")
    w(f"XSS Attempts: {len(xss)}")
    w(f"Brute Force IPs: {len(brute)}")
    w(f"Scanning IPs: {len(scanning)}")
    w(f"Sensitive File Access: {len(sensitive)}")
    w(f"Webshell Probes: {len(webshells)}")
    w(f"Evasion Attempts: {len(evasion)}")
    w("")

    w("THREAT ACTORS")
    w("-" * 40)

    for t in threats:

        w(f"{t['ip']} | {t['severity']} | {t['type']}")

    w("")
    w("=" * 70)

    return "\n".join(lines)


# =========================================================
# GOACCESS INTEGRATION
# =========================================================

def generate_goaccess_report(logfile):

    output_html = "goaccess_report.html"

    command = [
        "goaccess",
        logfile,
        "--log-format=COMBINED",
        "-o",
        output_html
    ]

    subprocess.run(command)

    return output_html


# =========================================================
# STREAMLIT UI
# =========================================================

st.set_page_config(
    page_title="Web Forensics Analyzer",
    page_icon="🔍",
    layout="wide"
)

st.title("🔍 Web Server Log Forensics Analyzer")

st.markdown("""
Upload Apache/Nginx access logs to:
- Detect attacks
- Identify malicious IPs
- Generate forensic reports
- Generate GoAccess dashboards
""")

with st.sidebar:

    st.header("⚙️ Settings")

    brute_threshold = st.slider(
        "Brute Force Threshold",
        1,
        100,
        20
    )


uploaded_file = st.file_uploader(
    "📂 Upload Access Log",
    type=None
)


# =========================================================
# ANALYSIS
# =========================================================

if uploaded_file is not None:

    if st.button("🚀 Run Analysis"):

        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=".log"
        ) as tmp:

            tmp.write(uploaded_file.read())
            tmp_path = tmp.name

        st.info("Parsing logs...")

        entries, failed = parse_log(tmp_path)

        if not entries:

            st.error("No valid log entries found.")

        else:

            stats = get_basic_stats(entries)

            sqli = detect_sqli(entries)
            xss = detect_xss(entries)
            brute = detect_bruteforce(entries, brute_threshold)
            scanning = detect_scanning(entries)
            sensitive = detect_sensitive(entries)
            webshells = detect_webshells(entries)
            evasion = detect_evasion(entries)
            agents = detect_agents(entries)

            threats = classify_threats(
                stats,
                scanning,
                sensitive,
                webshells
            )

            # =================================================
            # METRICS
            # =================================================

            st.success("Analysis Complete")

            c1, c2, c3, c4 = st.columns(4)

            c1.metric("Total Requests", stats["total"])
            c2.metric("Unique IPs", stats["unique_ips"])
            c3.metric("Threats", len(threats))
            c4.metric("404 Errors", stats["not_found"])

            st.divider()

            # =================================================
            # DETECTION METRICS
            # =================================================

            a1, a2, a3, a4 = st.columns(4)

            a1.metric("SQLi", len(sqli))
            a2.metric("XSS", len(xss))
            a3.metric("Webshells", len(webshells))
            a4.metric("Sensitive Files", len(sensitive))

            b1, b2, b3, b4 = st.columns(4)

            b1.metric("Brute Force", len(brute))
            b2.metric("Scanning", len(scanning))
            b3.metric("Evasion", len(evasion))
            b4.metric("Suspicious Agents", len(agents))

            st.divider()

            # =================================================
            # THREAT TABLE
            # =================================================

            if threats:

                st.subheader("🚨 Threat Actors")

                df = pd.DataFrame(threats)

                st.dataframe(df, use_container_width=True)

            # =================================================
            # CHARTS
            # =================================================

            st.subheader("📊 Top IP Addresses")

            ip_df = pd.DataFrame(
                stats["top_ips"],
                columns=["IP", "Requests"]
            )

            st.bar_chart(ip_df.set_index("IP"))

            st.subheader("📊 HTTP Status Codes")

            status_df = pd.DataFrame(
                stats["statuses"].items(),
                columns=["Status", "Count"]
            )

            st.bar_chart(status_df.set_index("Status"))

            # =================================================
            # FORENSICS REPORT
            # =================================================

            st.subheader("📄 Full Forensics Report")

            report = generate_report(
                stats,
                sqli,
                xss,
                brute,
                scanning,
                sensitive,
                webshells,
                evasion,
                threats
            )

            st.text_area(
                "Report",
                report,
                height=500
            )

            st.download_button(
                label="📥 Download TXT Report",
                data=report,
                file_name="forensics_report.txt",
                mime="text/plain"
            )

            # =================================================
            # GOACCESS
            # =================================================

            st.subheader("📊 GoAccess Dashboard")

            with st.spinner("Generating GoAccess dashboard..."):

                goaccess_file = generate_goaccess_report(tmp_path)

            with open(goaccess_file, "r", encoding="utf-8") as f:

                html = f.read()

            components.html(
                html,
                height=900,
                scrolling=True
            )

            with open(goaccess_file, "rb") as f:

                st.download_button(
                    label="📥 Download GoAccess HTML Dashboard",
                    data=f,
                    file_name="goaccess_dashboard.html",
                    mime="text/html"
                )

            os.unlink(tmp_path)

else:

    st.info("Upload an Apache/Nginx access log to begin.")