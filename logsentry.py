"""LogSentry: parse an authentication log into structured records.

Only run this on logs you own or have written permission to analyse.
"""
import argparse
import re

LINE_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \| "
    r"user=(?P<user>\S+) \| "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) \| "
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def parse_log(path):
    """Return (records, malformed_count) for the log file at `path`."""
    records = []
    malformed = 0
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            match = LINE_PATTERN.match(line)
            if match:
                records.append(match.groupdict())
            else:
                malformed += 1
    return records, malformed


def print_summary(records, malformed):
    successes = sum(1 for r in records if r["status"] == "SUCCESS")
    failures = sum(1 for r in records if r["status"] == "FAILED")
    print("=== LogSentry Summary ===")
    print(f"Total lines read:     {len(records) + malformed}")
    print(f"Valid lines parsed:   {len(records)}")
    print(f"Successful logins:    {successes}")
    print(f"Failed logins:        {failures}")
    print(f"Malformed (skipped):  {malformed}")


def main():
    parser = argparse.ArgumentParser(description="Parse an authentication log.")
    parser.add_argument("logfile", nargs="?", default="sample_auth.log",
                        help="path to the log file (default: sample_auth.log)")
    args = parser.parse_args()

    records, malformed = parse_log(args.logfile)
    for r in records:
        print(r)
    print()
    print_summary(records, malformed)


if __name__ == "__main__":
    main()
