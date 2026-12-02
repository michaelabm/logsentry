# LogSentry
Scanning or attacking systems you do not own is illegal.
This project uses only made-up sample logs.
# LogSentry: Failed Login Detector (Week 2)

Detects possible brute-force attacks by flagging IPs with too many failed logins in a short time.

## What it does
- Reads a login log and converts timestamps to `datetime`
- Counts failed logins per IP and prints the top 5
- Flags any IP with 5 or more failures within 2 minutes

## Settings
Change `THRESHOLD` and `WINDOW` at the top of `detector.py`.

## How to run
```
python detector.py
```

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
