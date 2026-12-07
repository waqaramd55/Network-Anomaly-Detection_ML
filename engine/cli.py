"""
Command-line interface for the detection engine.

    python -m engine.cli interfaces                       list capturable network interfaces
    python -m engine.cli pcap  FILE [--all] [--csv OUT]   analyse a capture file
    python -m engine.cli live  --iface "Wi-Fi" [--seconds 60] [--idle 30]
                                                          watch live traffic (run as Administrator)

Common options: --model behaviour|full, --threshold X (autoencoder alarm threshold)
"""
from __future__ import annotations

import argparse
import csv
import ctypes
import os
import sys
import time
from datetime import datetime

from .correlator import FlowCorrelator
from .detector import Detector
from .flow import IDLE_TIMEOUT
from .pipeline import Pipeline
from .sniffer import LiveCapture, list_interfaces, read_pcap

# ---------------------------------------------------------------- terminal colours (ANSI)
if os.name == "nt":
    os.system("")                       # enables ANSI escape codes in the Windows console
RESET, DIM, BOLD = "\033[0m", "\033[2m", "\033[1m"
SEV_COLOUR = {"none": DIM, "low": "\033[36m", "medium": "\033[33m", "high": "\033[31m", "critical": "\033[1;41;97m"}


def _hms(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def _endpoint(ip, port) -> str:
    if ip is None:
        return "*"
    ip = f"[{ip}]" if ":" in ip else ip
    return f"{ip}:{port}" if port is not None else ip


def print_flow(e: dict) -> None:
    v = e["verdict"]
    c = SEV_COLOUR[v["severity"]]
    pk = e["packets_fwd"] + e["packets_bwd"]
    print(f"{c}{_hms(e['end'])}  {e['protocol']:<3} {_endpoint(e['src_ip'], e['src_port']):>28} -> "
          f"{_endpoint(e['dst_ip'], e['dst_port']):<28} {pk:>5} pkts {e['payload_bytes']:>9,} B  "
          f"{v['label']:<16}{RESET}")


def print_alert(a: dict) -> None:
    c = SEV_COLOUR[a["severity"]]
    print(f"{c}{BOLD}ALERT [{a['severity'].upper()}] {a['label']}{RESET}{c}  "
          f"{_endpoint(a['src_ip'], a['src_port'])} -> {_endpoint(a['dst_ip'], a['dst_port'])}  "
          f"({a['detector']}): {a['description']}{RESET}")
    for r in a["reasons"][:3]:
        if r["contribution"] is None:
            print(f"      evidence: {r['feature']} = {r['value']}")
        else:
            print(f"      reason:   {r['feature']} = {r['value']:,.1f}  (contribution {r['contribution']:+.2f})")


def print_summary(p: Pipeline, wall_seconds: float) -> None:
    s = p.stats
    span = (s["last_ts"] - s["first_ts"]) if s["first_ts"] else 0.0
    print(f"\n{BOLD}Summary{RESET}")
    print(f"  packets {s['packets']:,} (TCP {s['tcp_packets']:,}, UDP {s['udp_packets']:,}) | "
          f"{s['ip_bytes'] / 1e6:,.2f} MB | traffic span {span:,.1f} s | processed in {wall_seconds:,.1f} s")
    if span > 0:
        print(f"  average throughput {s['ip_bytes'] * 8 / span / 1e6:,.3f} Mbit/s, {s['packets'] / span:,.1f} packets/s")
    print(f"  flows {s['flows']:,}: " + ", ".join(f"{k} {n:,}" for k, n in p.flow_labels.most_common()))
    print(f"  alerts {s['alerts']:,}" + (": " + ", ".join(f"{k} {n:,}" for k, n in p.alert_labels.most_common())
                                       if s["alerts"] else ""))


def build_pipeline(args, on_flow, on_alert, idle: float) -> Pipeline:
    detector = Detector(args.model, threshold=args.threshold)
    print(f"{DIM}model: {args.model} ({len(detector.features)} features) | "
          f"autoencoder threshold {detector.threshold:.4f} | idle timeout {idle:.0f} s{RESET}")
    return Pipeline(detector, FlowCorrelator(), on_flow=on_flow, on_alert=on_alert, idle_timeout=idle)


# ---------------------------------------------------------------- commands
def cmd_interfaces(_args) -> None:
    print(f"{BOLD}{'Name':<45} {'IPv4':<16} MAC{RESET}")
    for i in list_interfaces():
        print(f"{i['name']:<45} {i['ip']:<16} {i['mac']}")


def cmd_pcap(args) -> None:
    rows = []
    on_flow = (lambda e: (print_flow(e) if args.all else None, rows.append(e) if args.csv else None))
    p = build_pipeline(args, on_flow, print_alert, args.idle)
    t0 = time.perf_counter()
    for pkt in read_pcap(args.file):
        p.process(pkt)
    p.finish()
    print_summary(p, time.perf_counter() - t0)
    if args.csv:
        with open(args.csv, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "start", "end", "protocol", "src_ip", "src_port", "dst_ip", "dst_port", "packets_fwd",
                        "packets_bwd", "payload_bytes", "end_reason", "label", "severity", "confidence", "anomaly_score"])
            for e in rows:
                v = e["verdict"]
                w.writerow([e["id"], e["start"], e["end"], e["protocol"], e["src_ip"], e["src_port"], e["dst_ip"],
                            e["dst_port"], e["packets_fwd"], e["packets_bwd"], e["payload_bytes"], e["end_reason"],
                            v["label"], v["severity"], v["confidence"], v["anomaly_score"]])
        print(f"  flows written to {args.csv}")


def is_admin() -> bool:
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def cmd_live(args) -> None:
    if not is_admin():
        print("Live capture needs administrator rights: open PowerShell with 'Run as administrator' and try again.")
        sys.exit(1)
    p = build_pipeline(args, print_flow, print_alert, args.idle)
    cap = LiveCapture(args.iface, p.process)
    print(f"Capturing on '{args.iface}' for {args.seconds} s (Ctrl+C to stop early)...\n")
    t0 = time.perf_counter()
    cap.start()
    try:
        while time.perf_counter() - t0 < args.seconds:
            time.sleep(1)
            p.tick()                    # expire quiet flows even when no packets arrive
    except KeyboardInterrupt:
        pass
    finally:
        cap.stop()
        p.finish()
    print_summary(p, time.perf_counter() - t0)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="python -m engine.cli", description="Network anomaly detection engine")
    ap.add_argument("--model", choices=["behaviour", "full"], default="behaviour",
                    help="behaviour = no port/TCP-window fingerprints (default, for live traffic)")
    ap.add_argument("--threshold", type=float, default=None, help="autoencoder alarm threshold (default: trained value)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("interfaces", help="list network interfaces").set_defaults(func=cmd_interfaces)

    sp = sub.add_parser("pcap", help="analyse a .pcap/.pcapng file")
    sp.add_argument("file")
    sp.add_argument("--all", action="store_true", help="print every flow, not only alerts")
    sp.add_argument("--csv", help="write all flows and verdicts to this CSV file")
    sp.add_argument("--idle", type=float, default=IDLE_TIMEOUT, help="flow idle timeout in seconds")
    sp.set_defaults(func=cmd_pcap)

    sl = sub.add_parser("live", help="capture and classify live traffic (administrator)")
    sl.add_argument("--iface", required=True, help="interface name, see 'interfaces'")
    sl.add_argument("--seconds", type=int, default=60)
    sl.add_argument("--idle", type=float, default=30.0,
                    help="flow idle timeout in seconds (default 30 for faster live output; training used 120)")
    sl.set_defaults(func=cmd_live)

    args = ap.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
