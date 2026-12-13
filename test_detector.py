from detector import parse_log, find_suspicious_ips
from detector import parse_log, find_suspicious_ips, parse_auth_log

def test_burst_is_flagged():
    lines = [f"2026-12-02 10:00:{s:02d},1.1.1.1,bob,FAILED" for s in range(0, 50, 10)]
    assert "1.1.1.1" in find_suspicious_ips(parse_log(lines))

def test_spread_over_hour_not_flagged():
    lines = [f"2026-12-02 10:{m:02d}:00,2.2.2.2,bob,FAILED" for m in range(0, 50, 10)]
    assert "2.2.2.2" not in find_suspicious_ips(parse_log(lines))

def test_below_threshold_not_flagged():
    lines = [f"2026-12-02 10:00:{s:02d},3.3.3.3,bob,FAILED" for s in range(0, 40, 10)]
    assert not find_suspicious_ips(parse_log(lines))

def test_custom_threshold():
    lines = [f"2026-12-02 10:00:{s:02d},4.4.4.4,bob,FAILED" for s in range(0, 30, 10)]
    assert "4.4.4.4" in find_suspicious_ips(parse_log(lines), threshold=3)

    from detector import parse_auth_log

def test_parse_auth_log():
    lines = ["Dec  7 10:15:01 server sshd[1234]: Failed password for admin from 10.0.0.5 port 22 ssh2"]
    events = parse_auth_log(lines)
    assert events[0]["ip"] == "10.0.0.5"
    assert events[0]["user"] == "admin"
    assert events[0]["status"] == "FAILED"