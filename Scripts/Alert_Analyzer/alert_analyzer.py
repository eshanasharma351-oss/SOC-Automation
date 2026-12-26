
import json
import os

# ==========================================
# FILE PATHS
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

INPUT_FILE = os.path.join(BASE_DIR, "sample_alerts.json")
OUTPUT_FILE = os.path.join(BASE_DIR, "analyzed_alerts.json")


# ==========================================
# REQUIRED ALERT FIELDS
# ==========================================

REQUIRED_FIELDS = [
    "alert_id",
    "event_id",
    "event_type",
    "source_ip",
    "failed_attempts"
]


# ==========================================
# ALERT VALIDATION
# ==========================================

def validate_alert(alert):

    if not isinstance(alert, dict):
        return False, "Alert must be a JSON object."

    for field in REQUIRED_FIELDS:
        if field not in alert:
            return False, f"Missing required field: {field}"

    if (
        not isinstance(alert["failed_attempts"], int)
        or isinstance(alert["failed_attempts"], bool)
        or alert["failed_attempts"] < 0
    ):
        return False, "Invalid failed_attempts value."

    if not isinstance(alert["source_ip"], str) or not alert["source_ip"].strip():
        return False, "Invalid source IP."

    return True, "Valid alert."


# ==========================================
# ALERT CLASSIFICATION
# ==========================================

def analyze_alert(alert):

    failed_attempts = alert["failed_attempts"]

    if failed_attempts >= 10:
        severity = "HIGH"
        status = "Suspicious"
        reason = "Multiple failed login attempts detected."

    elif failed_attempts >= 5:
        severity = "MEDIUM"
        status = "Suspicious"
        reason = "Repeated failed login attempts detected."

    elif failed_attempts > 0:
        severity = "LOW"
        status = "Needs Review"
        reason = "A small number of failed login attempts detected."

    else:
        severity = "INFORMATIONAL"
        status = "Normal"
        reason = "No failed login attempts detected."

    return severity, status, reason


# ==========================================
# ALERT PRIORITIZATION
# ==========================================

def assign_priority(severity):

    if severity == "HIGH":
        return "CRITICAL"

    elif severity == "MEDIUM":
        return "HIGH"

    elif severity == "LOW":
        return "MEDIUM"

    else:
        return "LOW"


# ==========================================
# FALSE-POSITIVE ANALYSIS
# ==========================================

def check_false_positive(alert):

    failed_attempts = alert["failed_attempts"]

    if failed_attempts == 0:
        return "No suspicious indicator"

    elif failed_attempts < 5:
        return "Potential false positive - manual review required"

    else:
        return "Suspicious activity - investigation required"


# ==========================================
# MAIN PROGRAM
# ==========================================

def main():

    print("========== ALERT ANALYZER ==========")

    # Load input alerts
    try:
        with open(INPUT_FILE, "r", encoding="utf-8") as file:
            alerts = json.load(file)

    except FileNotFoundError:
        print("Error: Input file not found.")
        return

    except json.JSONDecodeError:
        print("Error: Invalid JSON format.")
        return

    # Validate input structure
    if not isinstance(alerts, list):
        print("Error: Input JSON must contain a list of alerts.")
        return

    analyzed_alerts = []
    invalid_alerts = []

    # Process each alert
    for alert in alerts:

        is_valid, message = validate_alert(alert)

        if not is_valid:
            print(f"Skipping alert: {message}")

            invalid_alerts.append({
                "alert": alert,
                "error": message
            })

            continue

        severity, status, reason = analyze_alert(alert)
        priority = assign_priority(severity)
        fp_analysis = check_false_positive(alert)

        result = {
            "alert_id": alert["alert_id"],
            "event_id": alert["event_id"],
            "event_type": alert["event_type"],
            "source_ip": alert["source_ip"],
            "failed_attempts": alert["failed_attempts"],
            "severity": severity,
            "status": status,
            "priority": priority,
            "reason": reason,
            "false_positive_analysis": fp_analysis
        }

        analyzed_alerts.append(result)

        # Display alert analysis
        print(f"\nAlert ID: {alert['alert_id']}")
        print(f"Event: {alert['event_type']}")
        print(f"Source IP: {alert['source_ip']}")
        print(f"Severity: {severity}")
        print(f"Status: {status}")
        print(f"Priority: {priority}")
        print(f"Reason: {reason}")
        print(f"False Positive Analysis: {fp_analysis}")

    # Save analyzed alerts
    try:
        with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
            json.dump(analyzed_alerts, file, indent=4)

    except OSError as error:
        print(f"Error saving results: {error}")
        return

    # Final summary
    print("\n========== ANALYSIS COMPLETE ==========")
    print(f"Total alerts received: {len(alerts)}")
    print(f"Successfully analyzed: {len(analyzed_alerts)}")
    print(f"Invalid alerts: {len(invalid_alerts)}")
    print(f"Results saved to: {OUTPUT_FILE}")


# ==========================================
# PROGRAM ENTRY POINT
# ==========================================

if __name__ == "__main__":
    main()
