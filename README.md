# Log Analyzer

A terminal-based Python tool that parses web server access logs, detects suspicious activity, and generates a structured security report. Simulates a basic SOC (Security Operations Center) log analysis workflow.

---

## Features

- **Suspicious Activity Detection** — Flags IPs with repeated 401 Unauthorized responses as possible brute-force attackers
- **Top 5 IP Report** — Lists the most active IP addresses with color-coded threat indicators
- **Error Code Summary** — Counts occurrences of 400, 401, 404, 500, 502, 503 status codes
- **Color-coded Terminal Output** — Red for threats, yellow for warnings, green for safe activity
- **Log Generator** — Includes a realistic log file generator with configurable line count and a built-in suspicious IP for testing

---

## Files

| File | Description |
|------|-------------|
| `log_analyzer.py` | Main analysis tool — reads `access.log` and generates a report |
| `log_generator.py` | Generates a realistic fake `access.log` for testing |

---

## How to Run

**1. Generate a test log file**
```bash
python log_generator.py
```
Enter the number of log lines to generate (e.g. 500). This creates `access.log` in the same directory.

**2. Run the analyzer**
```bash
python log_analyzer.py
```

---

## Sample Output

```
=== LOG ANALYSIS REPORT ===

Total Requests: 500
Unique IPs: 448
Successful Attempts: 271

Top 5 IPs:
185.220.101.45: 47 Attempts [Possible Brute Attack]
73.214.88.12: 3 Attempts
192.168.1.44: 2 Attempts
...

==== [!] SUSPICIOUS ACTIVITY DETECTED =====
Total Possible Brute Attack IPs: 1
Total Suspicious IPs: 12
Possible Brute Attacker IP(s): 185.220.101.45

Error Summary:
 [400] Bad Request: 24
 [401] Unauthorized: 98
 [404] Not Found: 51
 [500] Server Error: 23
 [502] Bad Gateway: 14
 [503] Service Unavailable: 11
```

---

## Detection Logic

| Category | Condition |
|----------|-----------|
| **Brute Attack** | IP has 2+ total requests AND 2+ failed `401` responses |
| **Suspicious** | IP has at least 1 failed `401` response |

---

## Log Format

The analyzer parses standard Apache/Nginx Combined Log Format:

```
IP - - [DD/Mon/YYYY HH:MM:SS] "METHOD /endpoint HTTP/1.1" STATUS SIZE
```

Example:
```
185.220.101.45 - - [20/May/2026 14:23:03] "POST /login HTTP/1.1" 401 128
```

---

## Security Note

This tool is intended for **educational and demonstration purposes**. Key management and detection thresholds are simplified. In production environments, tools like Splunk, Elastic SIEM, or Microsoft Sentinel handle log analysis at scale.

---

## Tech Stack

- Python 3
- `re` — Regular expressions for log parsing
- `datetime` — Timestamp generation
- `random` — Realistic log simulation