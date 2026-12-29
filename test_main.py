import tempfile
import unittest
from pathlib import Path

import main


class TestReadAndParseLogs(unittest.TestCase):
    def test_read_logs_returns_each_line(self):
        with tempfile.TemporaryDirectory() as directory:
            log_file = Path(directory) / "events.log"
            log_file.write_text(
                "10:30 alice 192.168.1.10 SUCCESS\n"
                "10:31 bob 192.168.1.11 FAILED\n",
                encoding="utf-8",
            )

            lines = main.read_logs(log_file)

        self.assertEqual(
            lines,
            [
                "10:30 alice 192.168.1.10 SUCCESS\n",
                "10:31 bob 192.168.1.11 FAILED\n",
            ],
        )

    def test_parse_log_line_returns_event_fields(self):
        event = main.parse_log_line(
            "10:30 alice 192.168.1.10 SUCCESS\n"
        )

        self.assertEqual(
            event,
            {
                "time": "10:30",
                "username": "alice",
                "ip": "192.168.1.10",
                "status": "SUCCESS",
            },
        )

    def test_load_events_converts_every_line(self):
        with tempfile.TemporaryDirectory() as directory:
            log_file = Path(directory) / "events.log"
            log_file.write_text(
                "10:30 alice 192.168.1.10 SUCCESS\n"
                "10:31 bob 192.168.1.11 FAILED\n",
                encoding="utf-8",
            )

            events = main.load_events(log_file)

        self.assertEqual(events, [
            {
                "time": "10:30",
                "username": "alice",
                "ip": "192.168.1.10",
                "status": "SUCCESS",
            },
            {
                "time": "10:31",
                "username": "bob",
                "ip": "192.168.1.11",
                "status": "FAILED",
            },
        ])


class TestLoginAnalysis(unittest.TestCase):
    def setUp(self):
        self.events = [
            {"time": "10:30", "username": "alice", "ip": "10.0.0.1", "status": "SUCCESS"},
            {"time": "10:31", "username": "bob", "ip": "10.0.0.2", "status": "FAILED"},
            {"time": "10:32", "username": "bob", "ip": "10.0.0.2", "status": "FAILED"},
            {"time": "10:33", "username": "alice", "ip": "10.0.0.1", "status": "FAILED"},
            {"time": "10:34", "username": "carol", "ip": "10.0.0.3", "status": "SUCCESS"},
        ]

    def test_count_failed_attempts(self):
        self.assertEqual(main.count_failed_attempts(self.events), 3)

    def test_count_failed_attempts_empty_list(self):
        self.assertEqual(main.count_failed_attempts([]), 0)

    def test_count_successful_attempts(self):
        self.assertEqual(main.count_successful_attempts(self.events), 2)

    def test_detect_suspicious_ips_uses_default_threshold(self):
        suspicious = main.detect_suspicious_ips(self.events)

        self.assertEqual(suspicious, {})

    def test_detect_suspicious_ips_respects_custom_threshold(self):
        suspicious = main.detect_suspicious_ips(self.events, threshold=2)

        self.assertEqual(suspicious, {"10.0.0.2": 2})

    def test_detect_suspicious_ips_with_no_failures(self):
        success_events = [
            event for event in self.events if event["status"] == "SUCCESS"
        ]

        self.assertEqual(main.detect_suspicious_ips(success_events), {})


class TestGenerateReport(unittest.TestCase):
    def setUp(self):
        self.events = [
            {"time": "10:30", "username": "alice", "ip": "10.0.0.1", "status": "SUCCESS"},
            {"time": "10:31", "username": "bob", "ip": "10.0.0.2", "status": "FAILED"},
            {"time": "10:32", "username": "bob", "ip": "10.0.0.2", "status": "FAILED"},
            {"time": "10:33", "username": "bob", "ip": "10.0.0.2", "status": "FAILED"},
        ]

    def test_generate_report_with_suspicious_ips(self):
        report = main.generate_report(
            self.events,
            {"10.0.0.2": 3},
        )

        self.assertIn("===== MINI SOC SECURITY REPORT =====", report)
        self.assertIn("total login attempts: 4", report)
        self.assertIn("Sucessful attempts: 1", report)
        self.assertIn("failed attempts: 3", report)
        self.assertIn("10.0.0.2 - 3 failed attempts", report)

    def test_generate_report_with_no_suspicious_ips(self):
        success_events = [
            event for event in self.events if event["status"] == "SUCCESS"
        ]
        report = main.generate_report(success_events, {})

        self.assertIn("No suspicious IP addresses detected.", report)
        self.assertIn("total login attempts: 1", report)


class TestSampleLogIntegration(unittest.TestCase):
    def test_sample_data_counts_and_suspicious_ips(self):
        events = main.load_events(
            Path(__file__).resolve().parent / "sample_logs.txt"
        )

        self.assertEqual(main.count_successful_attempts(events), 3)
        self.assertEqual(main.count_failed_attempts(events), 8)
        self.assertEqual(
            main.detect_suspicious_ips(events),
            {
                "192.168.1.22": 3,
                "192.168.1.15": 3,
            },
        )


if __name__ == "__main__":
    unittest.main()