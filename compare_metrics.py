# -*- coding: utf-8 -*-
import csv
import os

MODES = ["baseline", "strategy1", "strategy2"]


def load_stats(mode):
    path = f"/tmp/metrics_{mode}.csv"
    if not os.path.exists(path):
        return None
    with open(path, "r", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        return None

    def avg(key):
        vals = [float(r[key]) for r in rows if r.get(key, "") != ""]
        return sum(vals) / len(vals) if vals else 0.0

    def mx(key):
        vals = [float(r[key]) for r in rows if r.get(key, "") != ""]
        return max(vals) if vals else 0.0

    return {
        "samples": len(rows),
        "avg_pkt_in": f"{avg('packet_in_rate_pps'):.2f}",
        "avg_flows": f"{avg('avg_flows_per_switch'):.2f}",
        "max_flows": f"{mx('avg_flows_per_switch'):.2f}",
        "avg_isl_pps": f"{avg('max_isl_pps'):.2f}",
        "max_isl_pps": f"{mx('max_isl_pps'):.2f}",
        "max_isl_util": f"{mx('max_isl_util_pct'):.2f}%",
        "total_drops": str(sum(int(float(r["interval_dropped_pkts"])) for r in rows)),
        "avg_cpu": f"{avg('cpu_pct'):.2f}%",
        "avg_mem": f"{avg('mem_mb'):.2f} MB",
        "avg_hops": f"{avg('avg_actual_hops'):.2f}",
        "hop_stretch": f"{avg('hop_stretch'):.2f}x",
        "mitigations": str(int(float(rows[-1]["mitigations_total"]))),
        "avg_ttd": f"{avg('last_ttd_s'):.3f}s" if any(r.get("last_ttd_s") for r in rows) else "N/A",
        "avg_ttm": f"{avg('last_ttm_s'):.3f}s" if any(r.get("last_ttm_s") for r in rows) else "N/A",
    }


def main():
    stats = {m: load_stats(m) for m in MODES}
    metrics = [
        ("Samples collected", "samples"),
        ("Avg PacketIn rate (msg/s)", "avg_pkt_in"),
        ("Avg flows / switch", "avg_flows"),
        ("Max flows / switch", "max_flows"),
        ("Avg peak ISL PPS", "avg_isl_pps"),
        ("Max peak ISL PPS", "max_isl_pps"),
        ("Max ISL utilization", "max_isl_util"),
        ("Total dropped packets", "total_drops"),
        ("Avg controller CPU", "avg_cpu"),
        ("Avg controller RAM", "avg_mem"),
        ("Avg actual hop count", "avg_hops"),
        ("Avg hop stretch vs Dijkstra", "hop_stretch"),
        ("Reactive drop rules pushed", "mitigations"),
        ("Avg Time-to-Detect (TTD)", "avg_ttd"),
        ("Avg Time-to-Mitigate (TTM)", "avg_ttm"),
    ]

    col_w = 18
    header = f"{'Metric':<30} | {MODES[0]:<{col_w}} | {MODES[1]:<{col_w}} | {MODES[2]:<{col_w}}"
    sep = "-" * len(header)
    print("\n" + sep)
    print("  SDN4NTN DDoS MITIGATION COMPARISON TABLE")
    print(sep)
    print(header)
    print(sep)
    for label, key in metrics:
        vals = [stats[m][key] if stats[m] else "(no CSV)" for m in MODES]
        print(f"{label:<30} | {vals[0]:<{col_w}} | {vals[1]:<{col_w}} | {vals[2]:<{col_w}}")
    print(sep + "\n")


if __name__ == "__main__":
    main()