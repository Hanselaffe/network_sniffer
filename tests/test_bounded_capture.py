from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from app import create_app
from sniffer.packet_analyzer import PacketMetadata, analyze_packet
from sniffer.packet_sniffer import capture_packets, validate_capture_request


class PacketAnalyzerTests(unittest.TestCase):
    def test_ipv4_metadata_only(self) -> None:
        packet = SimpleNamespace(
            highest_layer="TCP",
            ip=SimpleNamespace(src="192.0.2.10", dst="198.51.100.20"),
            length="74",
        )
        self.assertEqual(
            analyze_packet(packet),
            PacketMetadata("TCP", "192.0.2.10", "198.51.100.20", 74),
        )

    def test_non_ip_packet_has_no_addresses(self) -> None:
        packet = SimpleNamespace(highest_layer="ARP", length="60")
        result = analyze_packet(packet)
        self.assertIsNone(result.source_ip)
        self.assertIsNone(result.destination_ip)


class CaptureTests(unittest.TestCase):
    def test_bounds(self) -> None:
        self.assertEqual(validate_capture_request("eth0", 10, 15), ("eth0", 10, 15))
        for count in (0, 201):
            with self.assertRaises(ValueError):
                validate_capture_request("eth0", count, 15)
        with self.assertRaises(ValueError):
            validate_capture_request("eth0", 10, 61)

    @patch("sniffer.packet_sniffer.pyshark.LiveCapture")
    def test_capture_returns_metadata_and_closes(self, live_capture) -> None:
        packet = SimpleNamespace(
            highest_layer="UDP",
            ip=SimpleNamespace(src="192.0.2.1", dst="198.51.100.1"),
            length="90",
        )
        capture = MagicMock()
        capture.__iter__.return_value = iter([packet])
        live_capture.return_value = capture

        result = capture_packets("eth0", 1, timeout=5)

        self.assertEqual(result, [PacketMetadata("UDP", "192.0.2.1", "198.51.100.1", 90)])
        capture.sniff.assert_called_once_with(packet_count=1, timeout=5)
        capture.close.assert_called_once()
        kwargs = live_capture.call_args.kwargs
        self.assertFalse(kwargs["include_raw"])
        self.assertEqual(kwargs["display_filter"], "ip or ipv6")


class FlaskTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app()
        self.app.testing = True
        self.client = self.app.test_client()

    def test_capture_requires_authorization(self) -> None:
        response = self.client.post(
            "/sniff",
            data={"interface": "eth0", "packet_count": "1", "timeout": "5"},
        )
        self.assertEqual(response.status_code, 400)

    def test_index_has_security_headers(self) -> None:
        response = self.client.get("/")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")


if __name__ == "__main__":
    unittest.main()
