from collections import Counter, defaultdict
from datetime import datetime, timedelta

# Settings you can change in one place
THRESHOLD = 5
WINDOW = timedelta(minutes=2)

def parse_log(lines):
    events = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        ts, ip, user, status = line.split(",")
        events.append({
            "time": datetime.strptime(ts, "%Y-%m-%d %H:%M:%S"),
            "ip": ip,
            "user": user,
            "status": status,
        })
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

if __name__ == "__main__":
    with open("sample.log") as f:
        events = parse_log(f)
    print("Top 5 IPs:", top_failed_ips(events))
    print("Flagged:", find_suspicious_ips(events))