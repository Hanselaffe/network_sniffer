"""Backward-compatible import for the historical misspelled module name."""

from .packet_analyzer import PacketMetadata, analyze_packet

__all__ = ["PacketMetadata", "analyze_packet"]
