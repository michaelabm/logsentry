import re

pattern = re.compile(
    r'^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) '
    r'user=(?P<user>\w+) '
    r'ip=(?P<ip>\d+\.\d+\.\d+\.\d+) '
    r'status=(?P<status>SUCCESS|FAILED)$'
)

entries = []
bad_lines = 0
total = 0

with open("sample_auth.log") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        total += 1
        match = pattern.match(line)
        if match:
            entries.append(match.groupdict())
        else:
            bad_lines += 1

success = sum(1 for e in entries if e["status"] == "SUCCESS")
failed = sum(1 for e in entries if e["status"] == "FAILED")

print("Total lines:", total)
print("Successful logins:", success)
print("Failed logins:", failed)
print("Skipped bad lines:", bad_lines)