# SOC Automation – Log Parser

A Python-based SOC automation project that parses Linux SSH authentication logs, analyzes login activity, and detects suspicious patterns such as repeated failed login attempts.

## Project Overview

This tool analyzes SSH authentication logs (`auth.log`) to identify failed and successful login attempts. It extracts relevant information, validates IP addresses, calculates login statistics, and generates alerts based on configurable thresholds and time windows.

The project demonstrates basic log analysis and detection techniques used in Security Operations Centers (SOC).

## Features

- Parses Linux SSH authentication logs.
- Extracts timestamps, usernames, IP addresses, ports, and login status.
- Validates IPv4 and IPv6 addresses using Python's `ipaddress` module.
- Counts failed and successful login attempts.
- Tracks failed login attempts by source IP and username.
- Detects repeated failed login attempts using a configurable threshold.
- Detects possible brute-force activity within a configurable five-minute window.
- Exports analysis results into JSON and CSV reports.

## Project Structure

```text
Log_Parser/
│
├── log_parser.py
│
├── sample_logs/
│   └── auth.log
│
├── output/
│   ├── analysis_report.json
│   └── parsed_events.csv
│
├── screenshots/
│   ├── 01-project-structure.png
│   ├── 02-log-parser-execution.png
│   ├── 03-json-analysis-report.png
│   ├── 04-csv-parsed-events.png
│   └── 05-detection-alerts.png
│
└── README.md
```

## Technologies Used

- Python 3
- Regular Expressions (`re`)
- `datetime`
- `collections`
- `ipaddress`
- JSON
- CSV
- `pathlib`

## Detection Logic

### 1. Failed Login Threshold Detection

The tool counts failed login attempts by source IP address.

If an IP address generates three or more failed login attempts, the tool generates an alert.

### 2. Time-Based Brute-Force Detection

The tool examines failed login timestamps within a configurable five-minute sliding window.

If three or more failed attempts originate from the same IP within that window, a possible brute-force activity alert is generated.

These alerts indicate suspicious activity requiring further investigation; they do not independently confirm an attack.

## Sample Analysis Results

| Metric | Result |
|---|---:|
| Total Events | 6 |
| Failed Logins | 4 |
| Successful Logins | 2 |
| Failed Attempts from 192.168.1.50 | 3 |
| Failed Attempts from 192.168.1.75 | 1 |
| Threshold Alerts | 1 |
| Time-Based Alerts | 1 |

## Output Reports

The tool generates two reports inside the `output/` directory:

**1. analysis_report.json**

Contains:
- Total event counts
- Failed and successful login statistics
- Failed attempts by IP and username
- Threshold-based alerts
- Time-based brute-force alerts

**2. parsed_events.csv**

Contains structured authentication events with:
- Timestamp
- Login status
- Username
- Source IP address
- Port

## How to Run

### Prerequisites

- Python 3 installed
- No external Python packages required

### Steps

1. Clone the repository or download the project.
2. Open the project directory in a terminal.
3. Place your SSH authentication log file inside `sample_logs/` and name it `auth.log`.
4. Run:

```bash
python log_parser.py
```

5. Check the generated reports inside the `output/` directory.

## Limitations

This project is designed as a foundational log-analysis and SOC automation exercise. It has the following limitations:

- **Limited log format support:** Currently focuses on specific Linux SSH password authentication log patterns.
- **Timestamp handling:** Sample log timestamps do not include a year, so the parser assigns the current year. It does not implement year-rollover or timezone-aware handling.
- **Detection scope:** Uses fixed thresholds and time windows. It does not use behavioral baselines or adaptive detection.
- **No real-time monitoring:** Processes existing log files rather than continuously monitoring incoming events.
- **No external threat intelligence:** Does not query threat intelligence platforms or check whether an IP is known to be malicious.
- **No alert integration:** Does not forward alerts to a SIEM, email system, or incident management platform.
- **IPv6 and IP validation:** The IP validation function supports IPv4 and IPv6, but the current log extraction and detection logic has not been comprehensively tested against all IPv6 log formats.
- **No confirmed attack attribution:** Repeated failed logins may have legitimate explanations and require further investigation.

## Future Improvements

- Add real-time log monitoring.
- Support additional Linux authentication log formats.
- Improve timestamp and timezone handling.
- Integrate threat intelligence feeds for IOC enrichment.
- Add configurable detection rules.
- Integrate with SIEM platforms such as Wazuh or Splunk.
- Generate more detailed investigation reports.

## Learning Objectives

Through this project, I practiced:

- Python-based log parsing and analysis.
- Regular expression pattern matching.
- IP address validation.
- Event aggregation and statistical analysis.
- Threshold-based detection.
- Time-window-based suspicious activity detection.
- Structured JSON and CSV report generation.

