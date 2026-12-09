"""LogSentry: parse an authentication log and flag suspicious login activity.

Only run this on logs you own or have written permission to analyse.
"""
import argparse
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# ---- Settings you can change in one place ----
FAILURE_THRESHOLD = 5     # this many failures...
WINDOW_SECONDS = 120      # ...inside this many seconds gets an IP flagged
SPRAY_USER_THRESHOLD = 5  # one IP failing against this many different users
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
# ----------------------------------------------

LINE_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \| "
    r"user=(?P<user>\S+) \| "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) \| "
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def parse_log(path):
    """Week 1: return (records, malformed_count) for the log file at `path`."""
    records = []
    malformed = 0
    with open(path, "r") as f:
        for line in f:
            match = LINE_PATTERN.match(line.strip())
            if match:
                records.append(match.groupdict())
            else:
                malformed += 1
    return records, malformed


def failed_events(records):
    """Keep only failed logins, turn timestamps into datetime objects, sort by time."""
    events = []
    for r in records:
        if r["status"] == "FAILED":
            when = datetime.strptime(r["timestamp"], TIME_FORMAT)
            events.append((when, r["user"], r["ip"]))
    events.sort()
    return events


def count_failures_per_ip(records):
    """Return a Counter of failed logins per IP address."""
    return Counter(r["ip"] for r in records if r["status"] == "FAILED")


def find_bruteforce_ips(records, threshold=FAILURE_THRESHOLD, window_seconds=WINDOW_SECONDS):
    """Return {ip: time it was first flagged} for IPs with `threshold` failures
    inside any `window_seconds` window."""
    window = timedelta(seconds=window_seconds)
    times_by_ip = defaultdict(list)
    for when, _user, ip in failed_events(records):
        times_by_ip[ip].append(when)

    flagged = {}
    for ip, times in times_by_ip.items():
        start = 0
        for end in range(len(times)):
            while times[end] - times[start] > window:
                start += 1
            if end - start + 1 >= threshold:
                flagged[ip] = times[end]
                break
    return flagged


def find_spraying_ips(records, user_threshold=SPRAY_USER_THRESHOLD):
    """Stretch goal: IPs that fail against many different usernames."""
    users_by_ip = defaultdict(set)
    for _when, user, ip in failed_events(records):
        users_by_ip[ip].add(user)
    return {ip: len(users) for ip, users in users_by_ip.items() if len(users) >= user_threshold}


def main():
    parser = argparse.ArgumentParser(description="Detect repeated failed logins.")
    parser.add_argument("logfile", nargs="?", default="sample_auth.log",
                        help="path to the log file (default: sample_auth.log)")
    args = parser.parse_args()

    records, malformed = parse_log(args.logfile)
    print(f"Read {len(records)} valid lines ({malformed} malformed skipped)\n")

    print("Top 5 IPs by failed logins:")
    for ip, count in count_failures_per_ip(records).most_common(5):
        print(f"  {ip}: {count}")

    print(f"\nPossible brute force ({FAILURE_THRESHOLD}+ failures within {WINDOW_SECONDS}s):")
    flagged = find_bruteforce_ips(records)
    if flagged:
        for ip, when in flagged.items():
            print(f"  FLAGGED {ip} (threshold reached at {when})")
    else:
        print("  none")

    print(f"\nPossible password spraying ({SPRAY_USER_THRESHOLD}+ different usernames):")
    spraying = find_spraying_ips(records)
    if spraying:
        for ip, n in spraying.items():
            print(f"  FLAGGED {ip} ({n} different usernames)")
    else:
        print("  none")


if __name__ == "__main__":
    main()
