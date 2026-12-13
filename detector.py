import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# Settings you can change in one place
THRESHOLD = 5
WINDOW = timedelta(minutes=2)


def parse_log(lines):
    """Week 2 format: 2026-01-01 10:00:00,10.0.0.5,admin,FAILED"""
    events = []
    for number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            ts, ip, user, status = line.split(",")
            time = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            print(f"Warning: skipped bad line {number}")
            continue
        events.append({"time": time, "ip": ip, "user": user, "status": status})
    return sorted(events, key=lambda e: e["time"])


def parse_auth_log(lines):
    """Linux auth.log format: Dec  7 10:15:01 server sshd[1234]: Failed password for admin from 10.0.0.5 port 22 ssh2"""
    events = []
    year = datetime.now().year
    for number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        try:
            time = datetime.strptime(
                f"{year} {parts[0]} {parts[1]} {parts[2]}", "%Y %b %d %H:%M:%S"
            )
            status = "FAILED" if parts[5] == "Failed" else "SUCCESS"
            user = parts[parts.index("for") + 1]
            ip = parts[parts.index("from") + 1]
        except (ValueError, IndexError):
            print(f"Warning: skipped bad line {number}")
            continue
        events.append({"time": time, "ip": ip, "user": user, "status": status})
    return sorted(events, key=lambda e: e["time"])


def top_failed_ips(events, n=5):
    counts = Counter(e["ip"] for e in events if e["status"] == "FAILED")
    return counts.most_common(n)


def find_suspicious_ips(events, threshold=THRESHOLD, window=WINDOW):
    times = defaultdict(list)
    flagged = set()
    for e in events:
        if e["status"] != "FAILED":
            continue
        t = times[e["ip"]]
        t.append(e["time"])
        while t and e["time"] - t[0] > window:
            t.pop(0)
        if len(t) >= threshold:
            flagged.add(e["ip"])
    return flagged


def find_alerts(events, threshold=THRESHOLD, window=WINDOW):
    times = defaultdict(list)
    alerts = {}
    for e in events:
        if e["status"] != "FAILED":
            continue
        t = times[e["ip"]]
        t.append(e["time"])
        while t and e["time"] - t[0] > window:
            t.pop(0)
        if len(t) >= threshold:
            if e["ip"] not in alerts:
                alerts[e["ip"]] = {
                    "time": str(e["time"]),
                    "ip": e["ip"],
                    "user": e["user"],
                    "count": len(t),
                    "rule": "Brute force",
                }
            else:
                alerts[e["ip"]]["count"] = max(alerts[e["ip"]]["count"], len(t))
    return list(alerts.values())


def save_alerts(alerts):
    fields = ["time", "ip", "user", "count", "rule"]
    with open("alerts.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)
    with open("alerts.json", "w") as f:
        json.dump(alerts, f, indent=2)


def print_table(alerts):
    if not alerts:
        print("No alerts found.")
        return
    print()
    print(f"{'TIME':<20} {'IP':<16} {'USER':<10} {'COUNT':<6} RULE")
    print("-" * 65)
    for a in alerts:
        print(f"{a['time']:<20} {a['ip']:<16} {a['user']:<10} {a['count']:<6} {a['rule']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="LogSentry: failed login detector")
    parser.add_argument("file", help="path to the log file")
    parser.add_argument(
        "--format",
        choices=["csv", "auth"],
        default="csv",
        help="log format: csv (Week 2) or auth (Linux auth.log)",
    )
    args = parser.parse_args()

    try:
        with open(args.file) as f:
            lines = f.readlines()
    except FileNotFoundError:
        print("Error: file not found. Check the file name.")
        sys.exit(1)

    if len(lines) == 0:
        print("Error: the file is empty.")
        sys.exit(1)

    if args.format == "auth":
        events = parse_auth_log(lines)
    else:
        events = parse_log(lines)

    print("Top 5 IPs:", top_failed_ips(events))
    print("Flagged:", find_suspicious_ips(events))

    alerts = find_alerts(events)
    save_alerts(alerts)
    print_table(alerts)
    print(f"\nSaved {len(alerts)} alert(s) to alerts.csv and alerts.json")