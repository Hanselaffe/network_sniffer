# network_sniffer — Bounded Metadata Capture

This repository contains a small local Flask/PyShark network diagnostic tool. The 2026 maintenance refresh keeps the defensive capture use case while putting hard limits around it.

## Safety and privacy boundaries

- the web UI binds only to `127.0.0.1` and Flask debug mode is disabled;
- a capture requires an explicit authorization confirmation;
- packet count is limited to `1..200`;
- capture timeout is limited to `1..60` seconds;
- capture is filtered to IPv4/IPv6 traffic;
- the application returns only protocol, source IP, destination IP and packet length;
- raw payload data is not returned or persisted by the application;
- no PCAP files are written;
- packet objects are converted to minimized metadata before being returned to the web layer.

Use this only on interfaces and networks you own or are explicitly authorized to monitor.

## Requirements

- Python 3.10+
- TShark/Wireshark installed and available to PyShark
- OS capture permissions appropriate for the selected interface

```bash
python -m pip install -r requirements.txt
```

The Python dependencies are:

- Flask 3.1.3
- PyShark 0.6

## Run

```bash
python run.py
```

Open `http://127.0.0.1:5000/`.

## Tests

```bash
python -m unittest discover -s tests -v
```

The capture tests mock `pyshark.LiveCapture`; running the unit suite does not start a real packet capture.

## Compatibility

The historical misspelled module `sniffer/paket_analyzer.py` remains as a compatibility import. New code should use `sniffer/packet_analyzer.py`.
