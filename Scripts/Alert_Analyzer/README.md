# Alert Analyzer

A Python-based SOC automation tool that analyzes security alerts using predefined rules and conditions to classify events, assess severity, and prioritize potentially suspicious activity.

## Features

- **Alert Classification:** Categorizes alerts based on predefined detection rules.
- **Severity Assessment:** Assigns severity levels (High, Medium, Low, Informational).
- **Alert Prioritization:** Assigns priority levels to help identify alerts requiring attention.
- **False-Positive Analysis:** Flags alerts for manual review based on predefined conditions.
- **Input Validation:** Checks alert records for missing fields and invalid values.
- **Error Handling:** Handles missing files and invalid JSON input.
- **JSON Reporting:** Saves analyzed alert results in a structured JSON file.

## Project Structure

```text
Alert_Analyzer/
│
├── alert_analyzer.py
├── sample_alerts.json
├── analyzed_alerts.json
└── evidence/
```

## Technologies Used

- Python
- JSON
- OS module

## How It Works

1. Reads security alerts from `sample_alerts.json`.
2. Validates the input data.
3. Evaluates alerts using predefined detection rules.
4. Assigns severity and priority levels.
5. Flags potentially benign or suspicious activity for review.
6. Saves the analysis results to `analyzed_alerts.json`.

## How to Run

**1. Clone the repository**

```bash
git clone https://github.com/eshanasharma351-oss/SOC-Automation.git
```

**2. Navigate to the project directory**

```bash
cd SOC-Automation/Alert_Analyzer
```

**3. Run the script**

```bash
python alert_analyzer.py
```

## Sample Detection Rules

| Failed Login Attempts | Severity | Priority |
|---|---|---|
| 10 or more | High | Critical |
| 5–9 | Medium | High |
| 1–4 | Low | Medium |
| 0 | Informational | Low |

## Output

The analyzer generates `analyzed_alerts.json`, containing the original alert information along with:

- Severity
- Status
- Priority
- Detection reason
- False-positive review flag

## Key Concepts

- SOC Alert Triage
- Rule-Based Detection
- Security Event Analysis
- Alert Prioritization
- False-Positive Analysis
- Python File Handling
- JSON Processing
- Input Validation and Error Handling

## Limitations

- Uses synthetic sample alerts for demonstration.
- Detection is based on predefined rules and thresholds.
- False positives are flagged for manual review and are not automatically confirmed.
- Does not currently integrate with a SIEM platform or real-time log sources.

