# LogSentry: Failed Login Detector

Scanning or attacking systems you do not own is illegal. This project uses only made-up sample logs.

Detects possible brute-force attacks by flagging IPs with too many failed logins in a short time.

## What it does

- Supports two log formats: a simple CSV format and Linux `auth.log` style lines
- Lets you pick the format with the `--format` option
- Counts failed logins per IP and prints the top 5
- Flags any IP with 5 or more failures within 2 minutes
- Exports alerts to `alerts.csv` and `alerts.json` (time, IP, user, count, rule name)
- Prints a summary table in the terminal
- Shows clear messages for missing files, empty files and unreadable lines

## Log formats

**csv** (`sample.log`):
```
2026-12-02 10:00:00,10.0.0.5,bob,FAILED
```

**auth** (`week3_auth.log`):
```
Dec  7 10:15:01 server sshd[1234]: Failed password for admin from 10.0.0.5 port 22 ssh2
```

## How to run

```
python detector.py --format csv sample.log
python detector.py --format auth week3_auth.log
```

## Example output

```
TIME                 IP               USER       COUNT  RULE
-----------------------------------------------------------------
2026-12-02 10:00:40  10.0.0.5         bob        6      Brute force

Saved 1 alert(s) to alerts.csv and alerts.json
```

## Error handling

- Missing file: prints `Error: file not found. Check the file name.`
- Empty file: prints `Error: the file is empty.`
- Bad lines: skipped with a warning

## Settings

Change `THRESHOLD` and `WINDOW` at the top of `detector.py`.

## How to test

```
pip install pytest
pytest
```

## Tests cover

- A burst of failures is flagged
- 5 failures spread over an hour are not flagged
- Fewer failures than the threshold are not flagged
- A custom threshold works
- The auth.log parser reads a failed login correctly

## Privacy

All usernames and IP addresses in this repo are fake.