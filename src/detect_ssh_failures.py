#!/usr/bin/env python3
"""Count repeated SSH password failures in a local authentication log."""

import argparse
import re
from collections import Counter
from pathlib import Path

FAILED = re.compile(r"Failed password for (?:invalid user )?\S+ from (\S+)")


def detect(lines, threshold):
    """Return source counts and addresses at or above the configured threshold."""
    counts = Counter()
    for line in lines:
        match = FAILED.search(line)
        if match:
            counts[match.group(1)] += 1
    alerts = {address: count for address, count in counts.items() if count >= threshold}
    return counts, alerts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", type=Path, help="path to an authorized auth.log/secure copy")
    parser.add_argument("--threshold", type=int, default=5, help="minimum failures per source (default: 5)")
    args = parser.parse_args()
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    if not args.logfile.is_file():
        parser.error(f"not a readable file: {args.logfile}")
    with args.logfile.open(encoding="utf-8", errors="replace") as handle:
        counts, alerts = detect(handle, args.threshold)
    if not alerts:
        print(f"No source reached the threshold of {args.threshold} failed attempts.")
    else:
        for address, count in sorted(alerts.items(), key=lambda item: (-item[1], item[0])):
            print(f"ALERT: {address} recorded {count} failed attempts (threshold: {args.threshold}).")


if __name__ == "__main__":
    main()
