# LogSentry: Failed Login Detector

Scanning or attacking systems you do not own is illegal. This project uses only made-up sample logs.

Detects possible brute-force attacks by flagging IPs with too many failed logins in a short time. It has a command-line tool and a Streamlit dashboard.

## Features

- Supports two log formats: a simple CSV format and Linux `auth.log` style lines
- Lets you pick the format with the `--format` option
- Counts failed logins per IP and prints the top 5
- Flags any IP with 5 or more failures within 2 minutes
- Exports alerts to `alerts.csv` and `alerts.json`
- Prints a summary table in the terminal
- Shows clear messages for missing files, empty files and unreadable lines
- Streamlit dashboard with summary numbers, a failed-logins chart and a flagged IPs table
- Incident summary with timeline and recommendations (see `INCIDENT.md`)

## Setup

```
pip install streamlit pandas pytest
```

## Run the dashboard

```
streamlit run app.py
```

Then choose the log format (`csv` or `auth`) and upload a sample log (`sample.log` or `week3_auth.log`).

## Run the command-line tool

```
python detector.py --format csv sample.log
python detector.py --format auth week3_auth.log
```

## Log formats

**csv** (`sample.log`):
```
2026-12-02 10:00:01,10.0.0.5,alice,FAILED
```

**auth** (`week3_auth.log`):
```
Dec  7 10:15:01 server sshd[1234]: Failed password for admin from 10.0.0.5 port 22 ssh2
```

## Screenshots

![Dashboard with csv log](c:\Users\welcome\Pictures\Saved Pictures\1.1.png)

![Dashboard with auth log](c:\Users\welcome\Pictures\Saved Pictures\2.2.png)

## Incident summary

See [INCIDENT.md](INCIDENT.md) for what happened in the sample log, a timeline, and defensive recommendations such as account lockout and rate limiting.

## Settings

Change `THRESHOLD` and `WINDOW` at the top of `detector.py`.

## Tests

```
pytest
```

Tests cover:

- A burst of failures is flagged
- 5 failures spread over an hour are not flagged
- Fewer failures than the threshold are not flagged
- A custom threshold works
- The auth.log parser reads a failed login correctly

## Ethical note

This tool is for learning and defence only. All usernames and IP addresses in this repo are fake. Only analyse logs from systems you own or have permission to test.