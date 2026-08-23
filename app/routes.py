from __future__ import annotations

from flask import Blueprint, render_template, request

from sniffer.packet_sniffer import capture_packets

main = Blueprint("main", __name__)


@main.route("/")
def index():
    return render_template("index.html")


@main.route("/sniff", methods=["POST"])
def sniff():
    if request.form.get("authorized") != "yes":
        return render_template("index.html", error="Confirm that you are authorized to capture traffic on this interface."), 400

    interface = request.form.get("interface", "")
    try:
        packet_count = int(request.form.get("packet_count", "50"))
        timeout = int(request.form.get("timeout", "15"))
        results = capture_packets(interface, packet_count, timeout=timeout)
    except (RuntimeError, ValueError) as exc:
        return render_template("index.html", error=str(exc)), 400
    except Exception as exc:
        return render_template("index.html", error=f"Capture failed: {exc}"), 500

    return render_template("results.html", results=results)
