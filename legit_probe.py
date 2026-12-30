#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Standalone RTT/loss probe for Metric 3.
Run inside a legitimate Mininet host namespace, e.g.:
    mininet> h1 python3 /tmp/legit_probe.py --target 10.0.0.9 --mode baseline &
Writes /tmp/legit_probe_<mode>.csv with columns: timestamp,rtt_ms,loss_pct
"""
import argparse
import csv
import os
import re
import subprocess
import time

RTT_RE = re.compile(r"time=([0-9.]+)\s*ms")
LOSS_RE = re.compile(r"([0-9.]+)%\s*packet loss")


def ping_once(target, timeout_s=2):
    cmd = ["ping", "-c", "1", "-W", str(timeout_s), target]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    out = proc.stdout + "\n" + proc.stderr
    rtt_match = RTT_RE.search(out)
    loss_match = LOSS_RE.search(out)
    rtt_ms = float(rtt_match.group(1)) if rtt_match else ""
    loss_pct = (
        float(loss_match.group(1))
        if loss_match
        else (0.0 if proc.returncode == 0 else 100.0)
    )
    return rtt_ms, loss_pct


def main():
    ap = argparse.ArgumentParser(description="Ping RTT/loss probe for SDN4NTN")
    ap.add_argument("--target", required=True, help="Target IP address to ping")
    ap.add_argument(
        "--mode",
        default=os.getenv("SDN_MODE", "baseline"),
        help="baseline|strategy1|strategy2",
    )
    ap.add_argument(
        "--interval",
        type=float,
        default=float(os.getenv("PROBE_INTERVAL", "1.0")),
        help="Seconds between probes",
    )
    ap.add_argument(
        "--out",
        default=None,
        help="Output CSV path (default: /tmp/legit_probe_<mode>.csv)",
    )
    ap.add_argument(
        "--count",
        type=int,
        default=0,
        help="Number of probes (0 = run forever)",
    )
    args = ap.parse_args()

    out_path = args.out or f"/tmp/legit_probe_{args.mode}.csv"
    write_header = not os.path.exists(out_path) or os.path.getsize(out_path) == 0
    with open(out_path, "a", newline="") as f:
        writer = csv.writer(f)
        if write_header:
            writer.writerow(["timestamp", "rtt_ms", "loss_pct"])
            f.flush()

        n = 0
        try:
            while args.count == 0 or n < args.count:
                ts = round(time.time(), 3)
                rtt_ms, loss_pct = ping_once(args.target)
                writer.writerow([ts, rtt_ms, loss_pct])
                f.flush()
                n += 1
                if args.count == 0 or n < args.count:
                    time.sleep(args.interval)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()