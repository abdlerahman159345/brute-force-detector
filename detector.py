#!/usr/bin/env python3
"""
brute force detector

reads an ssh auth log and flags IPs that keep failing to log in inside a
short time window. one or two failed attempts is a typo, twenty in five
minutes is someone guessing passwords.

usage:
    python3 detector.py auth.log
    python3 detector.py auth.log --threshold 5 --window 10
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

# normal auth.log lines look like:
# Nov 27 03:12:01 web sshd[1187]: Failed password for invalid user admin from 203.0.113.44 port 51022 ssh2
# Nov 27 03:12:09 web sshd[1189]: Accepted password for deploy from 192.168.1.20 port 51030 ssh2
FAILED_RE = re.compile(
    r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Failed password for "
    r"(?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED_RE = re.compile(
    r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Accepted password for "
    r"(\S+) from (\d+\.\d+\.\d+\.\d+)"
)

MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
          "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}


def parse_time(text, year):
    # auth.log has no year in it, so we just assume one
    month_name, day, clock = text.split()
    hour, minute, second = clock.split(":")
    return datetime(year, MONTHS[month_name], int(day),
                    int(hour), int(minute), int(second))


def parse_line(line, year):
    """return a dict for login lines, None for everything else"""
    m = FAILED_RE.search(line)
    if m:
        ts, user, ip = m.groups()
        return {"kind": "failed", "time": parse_time(ts, year),
                "user": user, "ip": ip}
    m = ACCEPTED_RE.search(line)
    if m:
        ts, user, ip = m.groups()
        return {"kind": "accepted", "time": parse_time(ts, year),
                "user": user, "ip": ip}
    return None


def read_log(path, year):
    events = []
    with open(path, errors="replace") as f:
        for line in f:
            ev = parse_line(line, year)
            if ev:
                events.append(ev)
    return events


def worst_burst(times, window):
    """biggest number of failures that fit in one sliding window"""
    times = sorted(times)
    best = 0
    j = 0
    for i in range(len(times)):
        while j < len(times) and times[j] - times[i] <= window:
            j += 1
        best = max(best, j - i)
    return best


def detect(events, threshold, window_minutes):
    """flag every IP with `threshold`+ failures inside `window_minutes`"""
    window = timedelta(minutes=window_minutes)

    failed_by_ip = defaultdict(list)
    users_by_ip = defaultdict(set)
    accepted_ips = set()
    for ev in events:
        if ev["kind"] == "failed":
            failed_by_ip[ev["ip"]].append(ev["time"])
            users_by_ip[ev["ip"]].add(ev["user"])
        else:
            accepted_ips.add(ev["ip"])

    alerts = []
    for ip, times in failed_by_ip.items():
        burst = worst_burst(times, window)
        if burst >= threshold:
            alerts.append({
                "ip": ip,
                "attempts": len(times),
                "burst": burst,
                "users": sorted(users_by_ip[ip]),
                "first": min(times),
                "last": max(times),
                "got_in": ip in accepted_ips,
            })
    # noisiest first
    alerts.sort(key=lambda a: a["burst"], reverse=True)
    return alerts


def fmt_time(dt):
    return dt.strftime("%b %d %H:%M:%S")


def main():
    parser = argparse.ArgumentParser(
        description="find brute force login attempts in an ssh auth log")
    parser.add_argument("log", help="path to the auth log")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failures needed to flag an IP (default 5)")
    parser.add_argument("--window", type=int, default=10,
                        help="time window in minutes (default 10)")
    parser.add_argument("--year", type=int, default=datetime.now().year,
                        help="auth.log lines carry no year, assumed current one")
    parser.add_argument("--json", action="store_true",
                        help="print the alerts as json")
    args = parser.parse_args()

    try:
        events = read_log(args.log, args.year)
    except OSError as e:
        sys.exit("cant read log: %s" % e)

    failed = [e for e in events if e["kind"] == "failed"]
    alerts = detect(events, args.threshold, args.window)

    if args.json:
        out = []
        for a in alerts:
            a = dict(a)
            a["first"] = fmt_time(a["first"])
            a["last"] = fmt_time(a["last"])
            out.append(a)
        print(json.dumps(out, indent=2))
        return

    print("%d login events, %d failed" % (len(events), len(failed)))
    print("threshold: %d failures within %d minutes" % (args.threshold, args.window))
    print()

    if not alerts:
        print("nothing suspicious, all failures look like typos")
        return

    print("suspicious IPs: %d" % len(alerts))
    for a in alerts:
        print()
        print(a["ip"])
        print("  attempts   : %d failed logins" % a["attempts"])
        print("  worst burst: %d failures in %d min" % (a["burst"], args.window))
        print("  users tried: %s" % ", ".join(a["users"]))
        print("  first seen : %s" % fmt_time(a["first"]))
        print("  last seen  : %s" % fmt_time(a["last"]))
        if a["got_in"]:
            print("  WARNING: this IP also logged in successfully")


if __name__ == "__main__":
    main()
