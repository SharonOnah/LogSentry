# LogSentry Week 2: Detecting Repeated Failed Logins

This week extends LogSentry (Week 1 parsed authentication logs) so it can flag IP addresses that look like they are guessing passwords.

## Legal and ethical note

Scanning or attacking systems you do not own, or do not have written permission to test, is illegal. This project only works on generated sample logs with made-up usernames and private IP addresses (192.168.1.x). Only run LogSentry on logs you own or are authorised to analyse.

## What was added

- Failed logins are counted per IP, and the top 5 are printed.
- **Brute force rule:** an IP is flagged if it has 5 or more failed logins within 2 minutes.
- **Password spraying rule (stretch goal):** an IP is flagged if it fails against 5 or more different usernames.
- Timestamps are converted to `datetime` objects and events are sorted by time before the windows are checked.
- The threshold and time window can be changed in one place, at the top of `logsentry.py`.
- `pytest` tests check cases that should and should not be flagged.

## Settings

```python
FAILURE_THRESHOLD = 5      # failures needed to flag an IP
WINDOW_SECONDS = 120       # time window for those failures
SPRAY_USER_THRESHOLD = 5   # different usernames needed to flag spraying
```

## How the detection works

For each IP, the failed login times are collected in order. A time window of `WINDOW_SECONDS` slides along that list, and the IP is flagged if the window ever holds `FAILURE_THRESHOLD` failures. This is why 5 failures in 90 seconds is flagged but 5 failures spread over an hour is not.

For password spraying, a set of the different usernames each IP has failed against is kept, and the IP is flagged when the set reaches `SPRAY_USER_THRESHOLD`.

## Sample log

`sample_auth.log` now includes:

- a fast burst of failures from one IP (should be flagged)
- an IP with 5 failures spread over an hour (should not be flagged)
- one IP failing against 6 different usernames (password spraying)
- 3 malformed lines (counted and skipped)

## Usage

```
python logsentry.py                  # uses sample_auth.log
python logsentry.py path/to/file.log
```

Run the tests (install pytest first with `pip install pytest`):

```
python -m pytest
```

## Sample output

```
Top 5 IPs by failed logins:
  192.168.1.200: 14
  192.168.1.150: 6
  192.168.1.180: 6
  192.168.1.99: 5
  192.168.1.77: 4

Possible brute force (5+ failures within 120s):
  FLAGGED 192.168.1.200
  FLAGGED 192.168.1.150
  FLAGGED 192.168.1.180

Possible password spraying (5+ different usernames):
  FLAGGED 192.168.1.180 (6 different usernames)
```

Note that 192.168.1.99 (5 failures spread over an hour) is correctly not flagged.

## Limitations

- Fixed thresholds can miss slow attacks and can flag busy but legitimate IPs, so they need tuning for real environments.
- It analyses a finished file and does not watch a log in real time.
