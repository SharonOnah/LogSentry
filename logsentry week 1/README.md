# LogSentry: Brute-force Login Detector (Week 1)

A beginner Python tool that reads an authentication log, extracts the
timestamp, username, IP address and status from each line, and prints a summary.

## Legal and ethical note
Scanning or attacking systems you do not own or have written permission to test
is illegal. This project uses only generated sample logs with made-up users and
private IP addresses (192.168.1.x).

## Usage
```
python logsentry.py                 # uses sample_auth.log
python logsentry.py path/to/file.log
```

## Log format
`YYYY-MM-DD HH:MM:SS | user=<name> | ip=<ipv4> | status=SUCCESS|FAILED`

## How it works
- A regular expression with named groups pulls out each field.
- Each valid line is stored as a dictionary in a list.
- Lines that don't match are counted and skipped, so the script never crashes.
- The file is opened with `with open(...)` so it closes automatically.
