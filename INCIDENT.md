# Incident Summary

## What happened
On 2026-12-02, IP 10.0.0.5 made 6 failed login attempts in 49 seconds (10:00:01 to 10:00:50). The attempts targeted two accounts, alice and bob. This looks like a brute-force attack, where someone tries many logins quickly to guess a password. LogSentry flagged the IP once it reached 5 failures within 2 minutes.

## Timeline
- 10:00:01: First failed login from 10.0.0.5 (account: alice)
- 10:00:30: Attacker switches to a second account (bob)
- 10:00:40: Alert triggered, the 5th failure within 2 minutes
- 10:00:50: Last failed login from 10.0.0.5 (6 failures in total)
- 10:05:00: Successful login by carol from 10.0.0.9 (a different IP, not linked to the attack)
- 10:30:00: One failed login by dave from 10.0.0.7 (below the alert threshold)

## Impact
- Accounts targeted: alice and bob
- Did the attacker get in? No. There are no successful logins from 10.0.0.5.
- Overall: 7 of the 8 login events were failures.
- This is a made-up sample log, so no real data was affected.

## Recommendations
1. Account lockout: lock an account for 15 minutes after 5 failed logins.
2. Rate limiting: slow down or block an IP that makes many login attempts per minute.
3. Block the IP: add 10.0.0.5 to a blocklist and tell the security team.
4. Multi-factor authentication: require a second step, so a guessed password is not enough.
5. Watch for account switching: alert when one IP fails against several different usernames.