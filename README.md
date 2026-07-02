# 🤖 AI-Powered Security Log Analyzer

An AI-assisted tool that analyzes raw system, web, and database logs to detect suspicious activity — combining a rule-based pre-filter with LLM (AI) reasoning to explain threats in plain language, just like a SOC Analyst incident report.

## 📌 Overview
Traditional log monitoring relies on rigid rules or trained ML classifiers. This project instead uses an **AI language model** to reason about flagged log entries — identifying likely attack type, severity, and recommended response — similar to how a human security analyst would triage an incident.

This mirrors real-world SOC (Security Operations Center) workflows: high-volume logs are first filtered for known suspicious patterns, then the flagged subset is analyzed in depth.

## ⚙️ How It Works
1. **Rule-based pre-filter** — scans raw logs for known suspicious patterns (failed logins, SQL injection attempts, directory traversal, port scans, unauthorized access)
2. **AI analysis** — flagged entries are sent to an LLM (Claude API) which reasons about:
   - Likely threat type (brute force, SQLi, traversal, etc.)
   - Severity (Low / Medium / High / Critical)
   - Recommended action
3. **Report generation** — outputs a structured incident report (`incident_report.txt`)

## 🛠️ Tech Stack
- **Language:** Python 3
- **AI:** Anthropic Claude API (swappable with OpenAI or any LLM API)
- **Core Libraries:** `re`, `datetime`, `anthropic` (or `openai`)

## 🚀 How to Run

```bash
git clone https://github.com/Shainashaikh/ai-log-analyzer.git
cd ai-log-analyzer
pip install anthropic
```

Set your API key (optional — demo mode works without one):
```bash
export ANTHROPIC_API_KEY="your-key-here"
```

Run the analyzer on the included sample logs:
```bash
python ai_log_analyzer.py
```

Output is saved to `incident_report.txt`.

## 📋 Sample Input (`sample_logs.txt`)
Includes simulated log entries covering:
- SSH brute-force attempts
- SQL injection attempts
- Directory traversal
- Port scanning
- Unauthorized database access

## 📄 Sample Output
```
AI SECURITY LOG ANALYSIS REPORT
Generated: 2026-07-02 10:45:00
==================================================

Flagged entries: 7

AI Analysis:
1. SSH Failed Login Attempts (x3) — Threat: Brute Force — Severity: Medium
   Recommendation: Block source IP after threshold, enable rate limiting.

2. SQL Injection Attempt on /login.php — Threat: SQLi — Severity: High
   Recommendation: Sanitize inputs, deploy WAF rule.

3. Directory Traversal Attempt (/etc/passwd) — Threat: Path Traversal — Severity: High
   Recommendation: Patch input validation, restrict file access.
...
```

## 🎯 What I Learned
- How SOC analysts triage and prioritize log data
- Applying AI/LLM reasoning to real-world security use cases (beyond classic ML classification)
- Structuring findings into an actionable incident report
- Recognizing common attack signatures in raw logs (brute force, SQLi, traversal, port scans)

## 🔮 Future Improvements
- Real-time log streaming (via syslog/Filebeat integration)
- Web dashboard for visualizing flagged incidents
- Slack/email alerting for Critical severity findings

## 👩‍💻 Author
**Shaina Ismail Shaikh**
Computer Science & Engineering Graduate | Cyber Security Enthusiast
📧 shaina17shaikh@gmail.com
🔗 [LinkedIn](https://www.linkedin.com/in/shaina-shaikh-026866225)
