"""
AI-Powered Security Log Analyzer
----------------------------------
Uses an LLM (Claude/OpenAI compatible API) to analyze raw system/network logs
and flag suspicious activity in natural language — mimicking how a SOC Analyst
would triage logs, but assisted by AI reasoning instead of hand-coded rules.

Author: Shaina Ismail Shaikh
"""

import os
import json
import re
from datetime import datetime

# ---------------------------------------------------------------------------
# STEP 1: Lightweight rule-based pre-filter
# (Reduces noise before sending logs to the AI — mirrors real SOC workflows
#  where analysts triage high-volume logs before deep investigation.)
# ---------------------------------------------------------------------------

SUSPICIOUS_PATTERNS = [
    r"Failed password",
    r"authentication failure",
    r"Invalid user",
    r"root login",
    r"multiple login attempts",
    r"port scan",
    r"unauthorized",
    r"DROP TABLE",
    r"\.\./",              # directory traversal
    r"SELECT .* FROM",     # possible SQL injection
]

def pre_filter_logs(log_lines):
    """Flag log lines that match common suspicious patterns."""
    flagged = []
    for line in log_lines:
        for pattern in SUSPICIOUS_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                flagged.append(line.strip())
                break
    return flagged


# ---------------------------------------------------------------------------
# STEP 2: AI-based analysis
# Sends flagged log lines to an LLM and asks it to reason about severity,
# likely attack type, and recommended action — just like a Tier-1/2 SOC
# analyst would document in an incident report.
# ---------------------------------------------------------------------------

def analyze_with_ai(flagged_logs, client):
    """
    Send flagged logs to an LLM for deeper analysis.
    `client` should be an initialized Anthropic or OpenAI client.
    """
    if not flagged_logs:
        return "No suspicious log entries detected by the pre-filter."

    log_block = "\n".join(flagged_logs)

    prompt = f"""You are a Cyber Security Analyst assisting a SOC team.
Analyze the following flagged log entries. For each entry, provide:
1. Likely threat type (e.g., brute force, SQLi, directory traversal, unauthorized access)
2. Severity (Low / Medium / High / Critical)
3. Recommended action

Logs:
{log_block}

Respond in a clear, structured report format.
"""

    # Example using Anthropic's Claude API — swap for OpenAI if preferred
    response = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=1000,
        messages=[{"role": "user", "content": prompt}],
    )
    return response.content[0].text


# ---------------------------------------------------------------------------
# STEP 3: Report generation
# ---------------------------------------------------------------------------

def generate_report(flagged_logs, ai_analysis, output_path="incident_report.txt"):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(output_path, "w") as f:
        f.write(f"AI SECURITY LOG ANALYSIS REPORT\nGenerated: {timestamp}\n")
        f.write("=" * 50 + "\n\n")
        f.write(f"Flagged entries: {len(flagged_logs)}\n\n")
        f.write("AI Analysis:\n")
        f.write(ai_analysis)
    print(f"[+] Report saved to {output_path}")


# ---------------------------------------------------------------------------
# MAIN
# ---------------------------------------------------------------------------

def main(log_file_path):
    print(f"[*] Reading log file: {log_file_path}")
    with open(log_file_path, "r") as f:
        log_lines = f.readlines()

    print(f"[*] Total log lines: {len(log_lines)}")

    flagged = pre_filter_logs(log_lines)
    print(f"[*] Flagged {len(flagged)} suspicious entries via rule-based pre-filter")

    # NOTE: To run AI analysis, initialize your client and uncomment below.
    # from anthropic import Anthropic
    # client = Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
    # ai_result = analyze_with_ai(flagged, client)

    # For offline/demo use without an API key:
    ai_result = (
        "[DEMO MODE — no API key configured]\n"
        "To enable real AI analysis, set ANTHROPIC_API_KEY and uncomment "
        "the analyze_with_ai() call in main().\n\n"
        "Flagged entries preview:\n" + "\n".join(flagged[:5])
    )

    generate_report(flagged, ai_result)


if __name__ == "__main__":
    main("sample_logs.txt")



Jul 1 10:02:15 server sshd[1023]: Failed password for invalid user admin from 192.168.1.50 port 51422
Jul 1 10:02:17 server sshd[1023]: Failed password for invalid user admin from 192.168.1.50 port 51423
Jul 1 10:02:19 server sshd[1023]: Failed password for invalid user root from 192.168.1.50 port 51424
Jul 1 10:05:44 server sshd[1044]: Accepted password for shaina from 192.168.1.10 port 51500
Jul 1 10:12:03 webserver apache: GET /login.php?user=admin' OR '1'='1 HTTP/1.1
Jul 1 10:14:22 webserver apache: GET /../../etc/passwd HTTP/1.1
Jul 1 10:20:01 firewall: port scan detected from 45.33.32.156 targeting ports 20-1024
Jul 1 10:25:10 server sshd[1090]: authentication failure for user guest from 203.0.113.45
Jul 1 10:30:00 webserver apache: GET /index.html HTTP/1.1 200 OK
Jul 1 10:31:15 database mysql: unauthorized access attempt on schema 'users'
Jul 1 10:33:40 database mysql: DROP TABLE users; -- attempted by connection 203.0.113.45

