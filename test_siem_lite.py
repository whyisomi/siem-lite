import tempfile
import unittest
from pathlib import Path

import siem_lite as sl


def ev(tm, ip="203.0.113.1", user="-", action="failed_login", status=None, path="", source="ssh"):
    return sl.Event(tm, source, ip, user, action, status, path)


class TestParse(unittest.TestCase):
    def test_parse_failed_invalid_user(self):
        line = ("Dec 23 13:22:01 srv sshd[123]: Failed password for invalid user admin "
                "from 203.0.113.9 port 51234 ssh2")
        e = sl.parse_line(line, 2026)
        self.assertEqual((e.action, e.user, e.ip), ("failed_login", "admin", "203.0.113.9"))
        self.assertEqual(e.time, "2026-12-23T13:22:01")

    def test_parse_accepted(self):
        line = "Dec 23 13:25:01 srv sshd[123]: Accepted password for ivan from 192.0.2.5 port 40000 ssh2"
        e = sl.parse_line(line, 2026)
        self.assertEqual(e.action, "accepted_login")

    def test_parse_nginx(self):
        line = ('198.51.100.7 - - [23/Dec/2026:13:26:01 +0400] '
                '"GET /admin HTTP/1.1" 403 153 "-" "curl/8.0"')
        e = sl.parse_line(line, 2026)
        self.assertEqual((e.ip, e.status, e.path), ("198.51.100.7", 403, "/admin"))

    def test_unknown_line(self):
        self.assertIsNone(sl.parse_line("random noise", 2026))


class TestDetect(unittest.TestCase):
    def test_brute_force(self):
        events = [ev(f"2026-12-23T13:{i:02d}:00", user="root") for i in range(12)]
        alerts = sl.detect(events, brute_threshold=10, window_minutes=30)
        self.assertTrue(any(a.rule == "brute_force" and a.severity == "critical" for a in alerts))

    def test_no_brute_below_threshold(self):
        events = [ev(f"2026-12-23T13:{i:02d}:00") for i in range(3)]
        self.assertEqual(sl.detect(events, brute_threshold=10, window_minutes=30), [])

    def test_success_after_bruteforce(self):
        fails = [ev(f"2026-12-23T13:0{i}:00", user="ivan") for i in range(6)]
        ok = ev("2026-12-23T13:20:00", user="ivan", action="accepted_login")
        alerts = sl.detect(fails + [ok])
        self.assertTrue(any(a.rule == "success_after_bruteforce" for a in alerts))

    def test_http_scanning(self):
        events = [ev(f"2026-12-23T14:{i:02d}:00", ip="198.51.100.9", action="http_request",
                     status=404, path=f"/p{i}", source="nginx") for i in range(35)]
        alerts = sl.detect(events)
        self.assertTrue(any(a.rule == "http_scanning" for a in alerts))


class TestIntegration(unittest.TestCase):
    def test_analyse_file(self):
        lines = []
        for i in range(15):
            lines.append(f"Dec 23 13:{i:02d}:05 srv sshd[1]: Failed password for root "
                         f"from 203.0.113.66 port 4000{i} ssh2")
        lines.append("garbage line")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "auth.log")
            p.write_text("\n".join(lines), encoding="utf-8")
            events, alerts, stats = sl.analyse([p], 2026)
        self.assertEqual(stats["failed_logins"], 15)
        self.assertEqual(stats["skipped_lines"], 1)
        self.assertTrue(any(a.rule == "brute_force" for a in alerts))


if __name__ == "__main__":
    unittest.main()
