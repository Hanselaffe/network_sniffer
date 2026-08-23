"""Minimal packet metadata extraction.

No raw payload bytes are returned or persisted by this module.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PacketMetadata:
    protocol: str
    source_ip: str | None
    destination_ip: str | None
    length_bytes: int | None


def _layer_value(packet, layer_name: str, field: str) -> str | None:
    try:
        layer = getattr(packet, layer_name)
        value = getattr(layer, field)
    except AttributeError:
        return None
    return str(value)


def analyze_packet(packet) -> PacketMetadata:
    protocol = str(getattr(packet, "highest_layer", "UNKNOWN"))
    source = _layer_value(packet, "ip", "src") or _layer_value(packet, "ipv6", "src")
    destination = _layer_value(packet, "ip", "dst") or _layer_value(packet, "ipv6", "dst")

    raw_length = getattr(packet, "length", None)
    try:
        length = int(raw_length) if raw_length is not None else None
    except (TypeError, ValueError):
        length = None

    return PacketMetadata(
        protocol=protocol,
        source_ip=source,
        destination_ip=destination,
        length_bytes=length,
    )
