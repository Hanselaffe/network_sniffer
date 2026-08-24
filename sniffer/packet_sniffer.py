"""Bounded, authorized packet metadata capture."""

from __future__ import annotations

import re
from collections.abc import Callable

import pyshark
from pyshark.capture.capture import TSharkCrashException
from pyshark.capture.live_capture import UnknownInterfaceException
from pyshark.tshark.tshark import TSharkNotFoundException, TSharkVersionException

from .packet_analyzer import PacketMetadata, analyze_packet

_MAX_PACKETS = 200
_MAX_TIMEOUT_SECONDS = 60
_INTERFACE_PATTERN = re.compile(r"^[^\x00-\x1f\x7f]{1,128}$")

_CAPTURE_BACKEND_EXCEPTIONS = (
    TSharkNotFoundException,
    TSharkVersionException,
    TSharkCrashException,
    UnknownInterfaceException,
    OSError,
)


class CaptureError(RuntimeError):
    """Normalized capture-backend failure safe to expose at the app boundary."""


def validate_capture_request(interface: str, packet_count: int, timeout: int) -> tuple[str, int, int]:
    normalized_interface = interface.strip()
    if not normalized_interface or not _INTERFACE_PATTERN.fullmatch(normalized_interface):
        raise ValueError("interface must be 1-128 printable characters")
    if not isinstance(packet_count, int) or isinstance(packet_count, bool) or not 1 <= packet_count <= _MAX_PACKETS:
        raise ValueError(f"packet_count must be between 1 and {_MAX_PACKETS}")
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= _MAX_TIMEOUT_SECONDS:
        raise ValueError(f"timeout must be between 1 and {_MAX_TIMEOUT_SECONDS} seconds")
    return normalized_interface, packet_count, timeout


def capture_packets(interface: str, packet_count: int, *, timeout: int = 15) -> list[PacketMetadata]:
    """Capture a bounded number of IP packets and return metadata only."""
    normalized_interface, packet_count, timeout = validate_capture_request(interface, packet_count, timeout)
    capture = None
    try:
        capture = pyshark.LiveCapture(
            interface=normalized_interface,
            display_filter="ip or ipv6",
            use_json=True,
            include_raw=False,
        )
        capture.sniff(packet_count=packet_count, timeout=timeout)
        return [analyze_packet(packet) for packet in capture]
    except _CAPTURE_BACKEND_EXCEPTIONS as exc:
        raise CaptureError(
            "TShark/Wireshark capture backend is unavailable, incompatible, "
            "or the selected interface cannot be opened."
        ) from exc
    finally:
        if capture is not None:
            try:
                capture.close()
            except Exception:
                pass


def start_sniffing(
    interface: str,
    packet_count: int,
    callback: Callable[[PacketMetadata], None],
    *,
    timeout: int = 15,
) -> None:
    """Compatibility API that supplies minimized metadata, not raw packet objects."""
    for metadata in capture_packets(interface, packet_count, timeout=timeout):
        callback(metadata)
