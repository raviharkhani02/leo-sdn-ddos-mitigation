# -*- coding: utf-8 -*-
import csv
import os

MODES = ["baseline", "strategy1", "strategy2"]


def find_csv(mode):
    """Look for metrics CSV in results/ first, then /tmp/."""
    candidates = [
        f"results/metrics_{mode}.csv",
        f"/tmp/metrics_{mode}.csv",
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return None


def find_probe_csv(mode):
    """Look for probe CSV in results/ first, then /tmp/."""
    typo = mode.replace("strategy", "stretagy")
    candidates = [
        f"results/legit_probe_{mode}.csv",
        f"/tmp/legit_probe_{mode}.csv",
        f"results/legit_probe_{typo}.csv",
        f"/tmp/legit_probe_{typo}.csv",
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return None


def percentile(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    idx = (len(s) - 1) * (p / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(s) - 1)
    frac = idx - lo
    return s[lo] * (1.0 - frac) + s[hi] * frac


def read_probe_stats(mode):
    """Compute P50/P95 RTT and avg loss directly from legit_probe_<mode>.csv."""
    path = find_probe_csv(mode)
    if path is None:
        return None, None, None
    rtts = []
    losses = []
    with open(path, "r", newline="") as f:
        for row in csv.reader(f):
            if len(row) < 3:
                continue
            # Skip header row if present
            if row[0].strip().lower() == "timestamp":
                continue
            if row[1].strip() != "":
                try:
                    rtts.append(float(row[1]))
                except ValueError:
                    pass
            if row[2].strip() != "":
                try:
                    losses.append(float(row[2]))
                except ValueError:
                    pass
    p50 = percentile(rtts, 50)
    p95 = percentile(rtts, 95)
    loss_avg = sum(losses) / len(losses) if losses else None
    return p50, p95, loss_avg


def load_stats(mode):
    path = find_csv(mode)
    if path is None:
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

    def total(key):
        return sum(int(float(r[key])) for r in rows if r.get(key, "") != "")

    def has_col(key):
        return any(r.get(key, "") != "" for r in rows)

    def last_val(key, default=0):
        val = rows[-1].get(key, "")
        return val if val != "" else default

    non_reactive = mode in ("baseline", "strategy1")

    # RTT: use metrics CSV if populated, otherwise read probe CSV directly
    probe_p50, probe_p95, probe_loss = read_probe_stats(mode)
    rtt_p50_str = (
        f"{avg('rtt_ms_p50'):.2f} ms"
        if has_col("rtt_ms_p50")
        else (f"{probe_p50:.2f} ms" if probe_p50 is not None else "N/A")
    )
    rtt_p95_str = (
        f"{avg('rtt_ms_p95'):.2f} ms"
        if has_col("rtt_ms_p95")
        else (f"{probe_p95:.2f} ms" if probe_p95 is not None else "N/A")
    )
    probe_loss_str = f"{probe_loss:.2f}%" if probe_loss is not None else "N/A"

    return {
        "csv_path": path,
        "samples": str(len(rows)),
        "avg_pkt_in": f"{avg('packet_in_rate_pps'):.2f}",
        "avg_flows": f"{avg('avg_flows_per_switch'):.2f}",
        "max_flows": f"{mx('avg_flows_per_switch'):.2f}",
        "avg_isl_pps": f"{avg('max_isl_pps'):.2f}",
        "max_isl_pps": f"{mx('max_isl_pps'):.2f}",
        "max_isl_util": f"{mx('max_isl_util_pct'):.2f}%",
        "total_drops": str(total("interval_dropped_pkts")),
        "avg_cpu": f"{avg('cpu_pct'):.2f}%",
        "avg_mem": f"{avg('mem_mb'):.2f} MB",
        "avg_hops": f"{avg('avg_actual_hops'):.2f}",
        "hop_stretch": f"{avg('hop_stretch'):.2f}x",
        "hop_stretch_p50": f"{avg('hop_stretch_p50'):.2f}x" if has_col("hop_stretch_p50") else "N/A",
        "hop_stretch_p95": f"{avg('hop_stretch_p95'):.2f}x" if has_col("hop_stretch_p95") else "N/A",
        "hop_stretch_p99": f"{avg('hop_stretch_p99'):.2f}x" if has_col("hop_stretch_p99") else "N/A",
        "mitigations": str(int(float(last_val("mitigations_total", 0)))),
        "port_mitigations": str(total("port_level_mitigations")) if has_col("port_level_mitigations") else "0",
        "avg_ttd": "N/A (non-reactive)" if non_reactive else (f"{avg('last_ttd_s'):.3f}s" if has_col("last_ttd_s") else "Not triggered"),
        "avg_ttm_del": "N/A (non-reactive)" if non_reactive else (f"{avg('last_ttm_delivery_s'):.3f}s" if has_col("last_ttm_delivery_s") else "Not triggered"),
        "avg_ttm_tot": "N/A (non-reactive)" if non_reactive else (f"{avg('last_ttm_total_s'):.3f}s" if has_col("last_ttm_total_s") else "Not triggered"),
        # Extended metrics (1-5)
        "legit_tx_pps": f"{avg('legit_tx_pps'):.2f}" if has_col("legit_tx_pps") else "N/A",
        "legit_drops": str(total("legit_dropped_pkts")) if has_col("legit_dropped_pkts") else "N/A",
        "attack_tx_pps": f"{avg('attack_tx_pps'):.2f}" if has_col("attack_tx_pps") else "N/A",
        "attack_drops": str(total("attack_dropped_pkts")) if has_col("attack_dropped_pkts") else "N/A",
        "rtt_p50": rtt_p50_str,
        "rtt_p95": rtt_p95_str,
        "probe_loss": probe_loss_str,
        "fp_count_rate": (
            f"{int(float(last_val('false_positive_count', 0)))} / {float(last_val('false_positive_rate', 0)):.4f}"
            if has_col("false_positive_count")
            else "N/A"
        ),
        "flow_mod_rate": f"{avg('flow_mod_rate_pps'):.2f}" if has_col("flow_mod_rate_pps") else "N/A",
        "group_mod_rate": f"{avg('group_mod_rate_pps'):.2f}" if has_col("group_mod_rate_pps") else "N/A",
        "stats_req_rate": f"{avg('stats_req_rate_pps'):.2f}" if has_col("stats_req_rate_pps") else "N/A",
        "packet_out_rate": f"{avg('packet_out_rate_pps'):.2f}" if has_col("packet_out_rate_pps") else "N/A",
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
        ("Hop stretch P50", "hop_stretch_p50"),
        ("Hop stretch P95", "hop_stretch_p95"),
        ("Hop stretch P99", "hop_stretch_p99"),
        ("Reactive drop rules pushed", "mitigations"),
        ("Port-level mitigation polls", "port_mitigations"),
        ("Avg Time-to-Detect (TTD)", "avg_ttd"),
        ("Avg TTM (delivery only)", "avg_ttm_del"),
        ("Avg TTM (total)", "avg_ttm_tot"),
        # Divider row for extended metrics
        ("--- EXTENDED METRICS ---", None),
        ("Avg Legit TX PPS (pkt/s)", "legit_tx_pps"),
        ("Total Legit Drops (proxy)", "legit_drops"),
        ("Avg Attack TX PPS (pkt/s)", "attack_tx_pps"),
        ("Total Attack Drops (proxy)", "attack_drops"),
        ("Avg RTT P50", "rtt_p50"),
        ("Avg RTT P95", "rtt_p95"),
        ("Probe Avg Packet Loss", "probe_loss"),
        ("False Positives / Rate", "fp_count_rate"),
        ("Avg FlowMod rate (msg/s)", "flow_mod_rate"),
        ("Avg GroupMod rate (msg/s)", "group_mod_rate"),
        ("Avg StatsReq rate (msg/s)", "stats_req_rate"),
        ("Avg PacketOut rate (msg/s)", "packet_out_rate"),
    ]

    col_w = 20
    header = f"{'Metric':<30} | {MODES[0]:<{col_w}} | {MODES[1]:<{col_w}} | {MODES[2]:<{col_w}}"
    sep = "-" * len(header)
    print("\n" + sep)
    print("  SDN4NTN DDoS MITIGATION COMPARISON TABLE")
    print(sep)
    print(header)
    print(sep)
    for label, key in metrics:
        if key is None:
            print(sep)
            print(f"  {label}")
            print(sep)
            continue
        vals = [stats[m][key] if stats[m] else "(no CSV)" for m in MODES]
        print(f"{label:<30} | {vals[0]:<{col_w}} | {vals[1]:<{col_w}} | {vals[2]:<{col_w}}")
    print(sep)
    for m in MODES:
        src = stats[m]["csv_path"] if stats[m] else "(not found)"
        print(f"  {m:<10} CSV : {src}")
    print(sep + "\n")


if __name__ == "__main__":
    main()