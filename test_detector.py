import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.abspath(__file__))
DETECTOR = os.path.join(ROOT, "detector.py")

sys.path.insert(0, ROOT)
import detector


def failed(minute, second=0, ip="1.2.3.4", user="root"):
    return {"kind": "failed", "time": datetime(2026, 11, 27, 3, minute, second),
            "user": user, "ip": ip}


class ParseTests(unittest.TestCase):
    def test_failed_line(self):
        line = ("Nov 27 03:12:01 web sshd[1187]: Failed password for "
                "root from 203.0.113.44 port 51022 ssh2")
        ev = detector.parse_line(line, 2026)
        self.assertEqual(ev["kind"], "failed")
        self.assertEqual(ev["user"], "root")
        self.assertEqual(ev["ip"], "203.0.113.44")
        self.assertEqual(ev["time"], datetime(2026, 11, 27, 3, 12, 1))

    def test_invalid_user_line(self):
        line = ("Nov 27 03:12:02 web sshd[1188]: Failed password for "
                "invalid user admin from 198.51.100.9 port 51023 ssh2")
        ev = detector.parse_line(line, 2026)
        self.assertEqual(ev["kind"], "failed")
        self.assertEqual(ev["user"], "admin")
        self.assertEqual(ev["ip"], "198.51.100.9")

    def test_accepted_line(self):
        line = ("Nov 27 03:15:00 web sshd[1190]: Accepted password for "
                "deploy from 192.168.1.20 port 51030 ssh2")
        ev = detector.parse_line(line, 2026)
        self.assertEqual(ev["kind"], "accepted")

    def test_noise_is_ignored(self):
        self.assertIsNone(detector.parse_line("Nov 27 03:12:01 web CRON[99]: pam_unix(cron:session): session opened", 2026))
        self.assertIsNone(detector.parse_line("", 2026))


class DetectTests(unittest.TestCase):
    def test_flags_noisy_ip(self):
        events = [failed(m) for m in range(6)]  # 6 failures in 6 minutes
        alerts = detector.detect(events, threshold=5, window_minutes=10)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["ip"], "1.2.3.4")
        self.assertEqual(alerts[0]["attempts"], 6)

    def test_ignores_slow_guesser(self):
        # 6 failures but 30 minutes apart, should not trip a 10 min window
        events = [{"kind": "failed",
                   "time": datetime(2026, 11, 27, 3, 0, 0) + timedelta(minutes=30 * i),
                   "user": "root", "ip": "1.2.3.4"} for i in range(6)]
        alerts = detector.detect(events, threshold=5, window_minutes=10)
        self.assertEqual(alerts, [])

    def test_ignores_normal_typos(self):
        events = [failed(1), failed(9)]  # 2 failures
        self.assertEqual(detector.detect(events, 5, 10), [])

    def test_successful_login_is_flagged(self):
        events = [failed(m) for m in range(6)]
        events.append({"kind": "accepted", "time": datetime(2026, 11, 27, 3, 8, 0),
                       "user": "root", "ip": "1.2.3.4"})
        alerts = detector.detect(events, 5, 10)
        self.assertTrue(alerts[0]["got_in"])

    def test_users_tried_are_collected(self):
        events = [failed(m, user=u) for m, u in enumerate(["root", "admin", "test", "oracle", "pi"])]
        alerts = detector.detect(events, 5, 10)
        self.assertEqual(alerts[0]["users"], ["admin", "oracle", "pi", "root", "test"])

    def test_worst_burst(self):
        base = datetime(2026, 11, 27, 3, 0, 0)
        times = [base, base + timedelta(minutes=1), base + timedelta(minutes=2),
                 base + timedelta(minutes=30)]
        self.assertEqual(detector.worst_burst(times, timedelta(minutes=10)), 3)


class CliTests(unittest.TestCase):
    def make_log(self, lines):
        fd, path = tempfile.mkstemp(suffix=".log")
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines) + "\n")
        self.addCleanup(os.remove, path)
        return path

    def run_cli(self, *cli_args):
        return subprocess.run([sys.executable, DETECTOR] + list(cli_args),
                              capture_output=True, text=True)

    def test_end_to_end(self):
        lines = [
            "Nov 27 03:0%d:01 web sshd[1%d]: Failed password for root from 203.0.113.44 port 5102%d ssh2" % (i, i, i)
            for i in range(6)
        ]
        lines.append("Nov 27 04:00:00 web sshd[2222]: Accepted password for deploy from 192.168.1.20 port 51030 ssh2")
        log = self.make_log(lines)
        r = self.run_cli(log, "--threshold", "5", "--year", "2026")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("203.0.113.44", r.stdout)
        self.assertIn("suspicious IPs: 1", r.stdout)

    def test_json_output(self):
        lines = [
            "Nov 27 03:0%d:01 web sshd[1%d]: Failed password for root from 203.0.113.44 port 5102%d ssh2" % (i, i, i)
            for i in range(5)
        ]
        log = self.make_log(lines)
        r = self.run_cli(log, "--threshold", "5", "--year", "2026", "--json")
        alerts = json.loads(r.stdout)
        self.assertEqual(alerts[0]["ip"], "203.0.113.44")
        self.assertEqual(alerts[0]["burst"], 5)

    def test_missing_log_errors(self):
        r = self.run_cli("/does/not/exist.log")
        self.assertNotEqual(r.returncode, 0)

    def test_sample_log_in_repo(self):
        sample = os.path.join(ROOT, "sample_auth.log")
        if not os.path.isfile(sample):
            self.skipTest("sample log not there")
        r = self.run_cli(sample, "--threshold", "5", "--year", "2026")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("suspicious IPs", r.stdout)


if __name__ == "__main__":
    unittest.main()
