
import re
import json
import csv
import ipaddress

from pathlib import Path
from datetime import datetime
from collections import Counter, defaultdict


# ---------------- CONFIGURATION ----------------

BASE_DIR = Path(__file__).resolve().parent

LOG_FILE = BASE_DIR / "sample_logs" / "auth.log"
OUTPUT_DIR = BASE_DIR / "output"

FAILED_LOGIN_THRESHOLD = 3
TIME_WINDOW_MINUTES = 5

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


# ---------------- IP VALIDATION ----------------

def validate_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


# ---------------- READ LOG FILE ----------------

def read_logs():
    if not LOG_FILE.exists():
        raise FileNotFoundError(
            f"Log file not found: {LOG_FILE}"
        )

    with open(LOG_FILE, "r", encoding="utf-8") as file:
        return file.readlines()


# ---------------- TIMESTAMP PARSING ----------------

def parse_timestamp(timestamp):
    """
    Parse syslog timestamps that do not contain a year.
    Uses the current year for this sample project.
    """

    current_year = datetime.now().year
    timestamp_with_year = f"{timestamp} {current_year}"

    return datetime.strptime(
        timestamp_with_year,
        "%b %d %H:%M:%S %Y"
    )


# ---------------- PARSE LOG ENTRIES ----------------

def parse_logs(log_lines):

    events = []

    pattern = re.compile(
    r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*?"
    r"sshd\[\d+\]: "
    r"(Failed password|Accepted password) "
    r"for (?:invalid user |user )?(\S+) "
    r"from ([0-9a-fA-F:.]+) port (\d+)"
)
    for line in log_lines:

        match = pattern.search(line)

        if not match:
            continue

        timestamp, status, username, ip, port = match.groups()

        if not validate_ip(ip):
            continue

        try:
            parsed_time = parse_timestamp(timestamp)
        except ValueError:
            continue

        event = {
            "timestamp": parsed_time.isoformat(),
            "status": status,
            "username": username,
            "ip_address": ip,
            "port": int(port)
        }

        events.append(event)

    return events


# ---------------- ANALYZE EVENTS ----------------

def analyze_events(events):

    failed_events = [
        event for event in events
        if event["status"] == "Failed password"
    ]

    successful_events = [
        event for event in events
        if event["status"] == "Accepted password"
    ]

    failed_by_ip = Counter(
        event["ip_address"] for event in failed_events
    )

    failed_by_username = Counter(
        event["username"] for event in failed_events
    )

    alerts = []

    for ip, count in failed_by_ip.items():

        if count >= FAILED_LOGIN_THRESHOLD:

            alerts.append({
                "ip_address": ip,
                "failed_attempts": count,
                "alert": "Multiple failed login attempts"
            })

    return {
        "total_events": len(events),
        "failed_logins": len(failed_events),
        "successful_logins": len(successful_events),
        "failed_attempts_by_ip": dict(failed_by_ip),
        "failed_attempts_by_username": dict(failed_by_username),
        "threshold_alerts": alerts
    }


# ---------------- BRUTE-FORCE DETECTION ----------------

def detect_brute_force(events):

    failed_events = [
        event for event in events
        if event["status"] == "Failed password"
    ]

    events_by_ip = defaultdict(list)

    for event in failed_events:

        timestamp = datetime.fromisoformat(
            event["timestamp"]
        )

        events_by_ip[event["ip_address"]].append(timestamp)

    alerts = []

    window = TIME_WINDOW_MINUTES * 60

    for ip, timestamps in events_by_ip.items():

        timestamps.sort()

        for start in range(len(timestamps)):

            count = 0

            for end in range(start, len(timestamps)):

                time_difference = (
                    timestamps[end] - timestamps[start]
                ).total_seconds()

                if time_difference <= window:
                    count += 1
                else:
                    break

            if count >= FAILED_LOGIN_THRESHOLD:

                alerts.append({
                    "ip_address": ip,
                    "failed_attempts": count,
                    "time_window": f"{TIME_WINDOW_MINUTES} minutes",
                    "alert": "Possible brute-force activity"
                })

                break

    return alerts


# ---------------- SAVE JSON REPORT ----------------

def save_json_report(report):

    output_file = OUTPUT_DIR / "analysis_report.json"

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print(f"\nJSON report saved: {output_file}")


# ---------------- SAVE CSV REPORT ----------------

def save_csv_report(events):

    output_file = OUTPUT_DIR / "parsed_events.csv"

    if not events:
        print("\nNo events available for CSV export.")
        return

    fieldnames = events[0].keys()

    with open(output_file, "w", newline="", encoding="utf-8") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(events)

    print(f"CSV report saved: {output_file}")


# ---------------- MAIN FUNCTION ----------------

def main():

    print("=" * 50)
    print("        SOC AUTOMATION - LOG PARSER")
    print("=" * 50)

    try:
        log_lines = read_logs()
    except FileNotFoundError as error:
        print(f"\nError: {error}")
        return

    events = parse_logs(log_lines)

    if not events:
        print("\nNo valid SSH authentication events found.")
        return

    report = analyze_events(events)

    brute_force_alerts = detect_brute_force(events)

    report["brute_force_alerts"] = brute_force_alerts

    print("\n---------- ANALYSIS RESULTS ----------")

    print(f"Total Events: {report['total_events']}")
    print(f"Failed Logins: {report['failed_logins']}")
    print(f"Successful Logins: {report['successful_logins']}")

    print("\nFailed Attempts by IP:")

    for ip, count in report["failed_attempts_by_ip"].items():
        print(f"{ip}: {count}")

    print("\nFailed Attempts by Username:")

    for username, count in report["failed_attempts_by_username"].items():
        print(f"{username}: {count}")

    print("\nThreshold Alerts:")

    if report["threshold_alerts"]:
        for alert in report["threshold_alerts"]:
            print(alert)
    else:
        print("No threshold alerts detected.")

    print("\nTime-Based Brute-Force Alerts:")

    if brute_force_alerts:
        for alert in brute_force_alerts:
            print(alert)
    else:
        print("No time-based brute-force activity detected.")

    save_json_report(report)
    save_csv_report(events)

    print("\nAnalysis completed successfully.")


if __name__ == "__main__":
    main()
