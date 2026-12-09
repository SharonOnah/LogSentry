# LogSentry

LogSentry is a beginner Python project that reads authentication logs and flags suspicious login activity. It is built in weekly stages as part of a remote cybersecurity internship.

## Legal and ethical note

Scanning or attacking systems you do not own, or do not have written permission to test, is illegal. This project only uses generated sample logs with made-up usernames and private IP addresses (192.168.1.x). Only run it on logs you own or are authorised to analyse.

## Repo structure

| Folder | What it contains |
|--------|------------------|
| `logsentry week 1` | A log parser. It reads each line with a regular expression, extracts the timestamp, username, IP address and status, prints a summary, and skips malformed lines without crashing. |
| `logsentry week 2` | Detection on top of the parser. It counts failed logins per IP, flags brute force (5+ failures within 2 minutes) and password spraying (5+ different usernames), and includes pytest tests. |

Each folder has its own README with details and usage instructions.

## Quick start

1. Open the folder for the week you want.
2. Run `python logsentry.py`
3. For Week 2 tests, run `pip install pytest` and then `python -m pytest`

## Log format

```
YYYY-MM-DD HH:MM:SS | user=<name> | ip=<ipv4> | status=SUCCESS|FAILED
```
