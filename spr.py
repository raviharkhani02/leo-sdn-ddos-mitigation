# -*- coding: utf-8 -*-
import atexit
import csv
import heapq
import json
import os
import random
import signal
import time
from collections import deque

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (
    CONFIG_DISPATCHER,
    MAIN_DISPATCHER,
    DEAD_DISPATCHER,
    set_ev_cls,
)
from ryu.lib import hub
from ryu.lib.packet import ethernet, ether_types, packet
from ryu.ofproto import ofproto_v1_3

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

# --- OpenFlow / Rule Constants ---
FLOW_COOKIE, FLOW_PRIORITY = 0x5350, 10
DROP_COOKIE, DROP_PRIORITY = 0x4444, 100
IDLE_TIMEOUT, HARD_TIMEOUT = 60, 600

# --- Strategy 2 tuning ---
# Controller-side block duration (used for _blocked_flows / _blocked_ports dicts)
DROP_HARD_TIMEOUT = int(os.getenv("DROP_HARD_TIMEOUT", "30"))
# Switch-side drop timeout: > DROP_HARD_TIMEOUT so the switch rule never expires
# before the controller's tracking dict entry (S2-6).
SWITCH_DROP_TIMEOUT = DROP_HARD_TIMEOUT + 5

# --- Mode & Mitigation Configuration (via environment variables) ---
SDN_MODE = os.getenv("SDN_MODE", "baseline").strip().lower()
if SDN_MODE not in ("baseline", "strategy1", "strategy2"):
    raise ValueError(
        f"Invalid SDN_MODE='{SDN_MODE}'. Use 'baseline', 'strategy1', or 'strategy2'."
    )

POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "2.0"))
PPS_THRESHOLD = float(os.getenv("PPS_THRESHOLD", "200.0"))         # per-flow packets/sec
PORT_PPS_THRESHOLD = float(os.getenv("PORT_PPS_THRESHOLD", "500.0"))  # aggregate per port
LINK_CAPACITY_BPS = float(os.getenv("LINK_CAPACITY_BPS", str(10 * 1024 * 1024)))
METRICS_CSV = f"/tmp/metrics_{SDN_MODE}.csv"

# --- Control-plane propagation delay (S2-5) ---
# Modeled LEO feeder-link one-way delay applied before every drop rule push.
CONTROL_DELAY = float(os.getenv("CONTROL_DELAY", "0.0"))

# --- Strategy 1 tuning (hop bound, dispersion window, multipath group) ---
HOP_STRETCH_MAX = int(os.getenv("HOP_STRETCH_MAX", "2"))
RAND_BFS_ATTEMPTS = int(os.getenv("RAND_BFS_ATTEMPTS", "30"))
DISPERSION_WINDOW_S = float(os.getenv("DISPERSION_WINDOW_S", "30.0"))
MULTIPATH_K = int(os.getenv("MULTIPATH_K", "3"))
GROUP_ID_BASE = 100

# --- Attack onset/end files (S2-3, S2-7) ---
ATTACK_START_FILE = "/tmp/attack_start_ts"
ATTACK_END_FILE = "/tmp/attack_end_ts"

# --- New Metrics Config (Metrics 1-4) ---
_raw_legit_macs = os.getenv("LEGIT_MACS", "").strip()
LEGIT_MACS = {
    m.strip().lower() for m in _raw_legit_macs.split(",") if m.strip()
}
PROBE_CSV = os.getenv("PROBE_CSV", f"/tmp/legit_probe_{SDN_MODE}.csv")

UINT64_MAX = (1 << 64) - 1


def _safe_delta(curr, prev):
    if curr >= UINT64_MAX or prev >= UINT64_MAX:
        return 0
    return max(0, curr - prev)


def dijkstra(adj, src):
    dist, prev = {src: 0}, {}
    heap = [(0, src)]
    while heap:
        d, u = heapq.heappop(heap)
        if d > dist[u]:
            continue
        for v in adj.get(u, {}):
            nd = d + 1
            if nd < dist.get(v, float("inf")):
                dist[v], prev[v] = nd, u
                heapq.heappush(heap, (nd, v))
    return dist, prev


def path_from_tree(prev, src, dst):
    if src == dst:
        return [src]
    if dst not in prev:
        return None
    path = [dst]
    while path[-1] != src:
        path.append(prev[path[-1]])
    return path[::-1]


def randomized_bfs(adj, src, dst, used_edges=None, max_hops=None):
    """
    BFS with shuffled neighbor order; optionally avoids used_edges for disjoint
    paths and enforces a hop bound.

    Returns a path (list of dpid) or None.
    """
    if src == dst:
        return [src]
    if used_edges is None:
        used_edges = set()

    visited = {src}
    queue = deque([[src]])
    while queue:
        path = queue.popleft()
        u = path[-1]
        if max_hops is not None and len(path) - 1 >= max_hops:
            continue
        neighbors = list(adj.get(u, {}).keys())
        random.shuffle(neighbors)
        for v in neighbors:
            edge = tuple(sorted((u, v)))
            if v in visited or edge in used_edges:
                continue
            new_path = path + [v]
            if v == dst:
                return new_path
            visited.add(v)
            queue.append(new_path)
    return None


def is_multicast(mac):
    return int(mac.split(":")[0], 16) & 1 == 1


class ShortestPathMesh(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mode = SDN_MODE
        self.datapaths, self.adj, self.trunk_ports = {}, {}, {}
        self.hosts, self._trees = {}, {}

        # Strategy 1 state
        self._edge_usage = {}  # symmetric_pair_key -> (edge_set, timestamp)
        self._actual_hops = []
        self._shortest_hops = []
        self._hop_stretch_samples = []
        self._group_ids = {}   # symmetric_pair_key -> group_id
        self._next_group_id = GROUP_ID_BASE

        # Strategy 2 state
        self._prev_port_stats = {}
        self._prev_flow_stats = {}
        self._prev_port_agg = {}   # (dpid, port_no) -> (rx_pkts, ts) for S2-1
        self._blocked_flows = {}   # (dpid, in_port, eth_src, eth_dst) -> expiry
        self._blocked_ports = {}   # (dpid, in_port) -> expiry for S2-1
        self._attack_start_ts = None
        self._ttd_list = []
        self._ttm_delivery_list = []
        self._ttm_total_list = []
        self._mitigation_count = 0

        # Metrics collection state
        self._packet_in_count = 0
        self._last_poll_ts = time.time()
        self._flow_counts = {}
        self._max_isl_pps = 0.0
        self._max_isl_util = 0.0
        self._interval_drops = 0
        self._metrics_rows = []
        self._summary_printed = False

        # --- New Metrics State (Metrics 1, 2, 4, 5) ---
        # Metric 1 & 2: Legit & attack flow/port tracking
        self._legit_flow_pps = {}       # (dpid, in_port, eth_dst) -> latest pps
        self._attack_flow_pps = {}      # (dpid, in_port, eth_dst) -> latest pps
        self._legit_ports = set()       # set of (dpid, port_no) where LEGIT_MACS appeared
        self._port_legit_pkts = {}      # (dpid, port_no) -> cumulative legit pkt count
        self._attack_ports = set()      # set of (dpid, port_no) with non-legit traffic
        self._interval_legit_drops = 0
        self._interval_attack_drops = 0

        # Metric 4: False positive tracking
        self._false_positive_count = 0

        # Metric 5: Control-plane message counters
        self._msg_counts = {
            "flow_mod": 0,
            "group_mod": 0,
            "port_stats_req": 0,
            "flow_stats_req": 0,
            "packet_out": 0,
        }
        self._prev_msg_counts = dict(self._msg_counts)

        self._proc = psutil.Process(os.getpid()) if HAS_PSUTIL else None

        cfg = "/tmp/leo_topology.json"
        if os.path.exists(cfg):
            with open(cfg) as f:
                c = json.load(f)
            self.rows, self.cols = c.get("rows", 4), c.get("cols", 5)
            self.logger.info(
                "Loaded topology from Mininet: %dx%d", self.rows, self.cols
            )
        else:
            self.rows, self.cols = 4, 5
        self._build_topology()

        self._init_csv()
        atexit.register(self._print_summary)
        signal.signal(signal.SIGINT, self._handle_sigint)

        self.logger.info(
            "=== Controller started | MODE=%s | POLL=%.1fs | PPS_THRESHOLD=%.1f "
            "| PORT_PPS_THRESHOLD=%.1f | CONTROL_DELAY=%.3fs "
            "| HOP_STRETCH_MAX=%d | DISPERSION_WINDOW=%.0fs | MULTIPATH_K=%d "
            "| LEGIT_MACS=%d | PROBE_CSV=%s | CSV=%s ===",
            self.mode, POLL_INTERVAL, PPS_THRESHOLD, PORT_PPS_THRESHOLD,
            CONTROL_DELAY, HOP_STRETCH_MAX, DISPERSION_WINDOW_S, MULTIPATH_K,
            len(LEGIT_MACS), PROBE_CSV, METRICS_CSV,
        )

        self.monitor_thread = hub.spawn(self._monitor_loop)

    # ------------------------------------------------------------------
    # Control-plane send wrapper (Metric 5)
    # ------------------------------------------------------------------
    def _send(self, dp, msg, kind):
        if kind in self._msg_counts:
            self._msg_counts[kind] += 1
        dp.send_msg(msg)

    # ------------------------------------------------------------------
    # CSV & Shutdown Summary
    # ------------------------------------------------------------------
    def _init_csv(self):
        self._csv_fields = [
            # Original 19 columns (exact names and order preserved)
            "timestamp",
            "mode",
            "packet_in_rate_pps",
            "avg_flows_per_switch",
            "total_flows",
            "max_isl_pps",
            "max_isl_util_pct",
            "interval_dropped_pkts",
            "cpu_pct",
            "mem_mb",
            "avg_actual_hops",
            "avg_shortest_hops",
            "hop_stretch",
            "hop_stretch_p95",
            "mitigations_total",
            "last_ttd_s",
            "last_ttm_delivery_s",
            "last_ttm_total_s",
            "port_level_mitigations",
            # Appended new columns (Metrics 1-5 + P50/P99 hop stretch)
            "legit_tx_pps",
            "legit_dropped_pkts",
            "attack_tx_pps",
            "attack_dropped_pkts",
            "rtt_ms_p50",
            "rtt_ms_p95",
            "false_positive_rate",
            "false_positive_count",
            "flow_mod_rate_pps",
            "group_mod_rate_pps",
            "stats_req_rate_pps",
            "packet_out_rate_pps",
            "hop_stretch_p50",
            "hop_stretch_p99",
        ]
        with open(METRICS_CSV, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=self._csv_fields)
            writer.writeheader()

    def _append_csv(self, row):
        self._metrics_rows.append(row)
        with open(METRICS_CSV, "a", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=self._csv_fields)
            writer.writerow(row)

    def _handle_sigint(self, signum, frame):
        self._print_summary()
        raise KeyboardInterrupt

    def _print_summary(self):
        if self._summary_printed:
            return
        self._summary_printed = True
        if not self._metrics_rows:
            print(f"\n[{self.mode}] No metrics recorded yet.")
            return

        def avg(key):
            vals = [float(r[key]) for r in self._metrics_rows if r.get(key, "") != ""]
            return sum(vals) / len(vals) if vals else 0.0

        def mx(key):
            vals = [float(r[key]) for r in self._metrics_rows if r.get(key, "") != ""]
            return max(vals) if vals else 0.0

        def has_vals(key):
            return any(r.get(key, "") != "" for r in self._metrics_rows)

        total_drops = sum(int(r["interval_dropped_pkts"]) for r in self._metrics_rows)
        total_legit_drops = sum(int(r["legit_dropped_pkts"]) for r in self._metrics_rows)
        total_attack_drops = sum(int(r["attack_dropped_pkts"]) for r in self._metrics_rows)
        avg_ttd = sum(self._ttd_list) / len(self._ttd_list) if self._ttd_list else 0.0
        avg_ttmd = sum(self._ttm_delivery_list) / len(self._ttm_delivery_list) if self._ttm_delivery_list else 0.0
        avg_ttmt = sum(self._ttm_total_list) / len(self._ttm_total_list) if self._ttm_total_list else 0.0
        fp_rate = self._false_positive_count / max(self._mitigation_count, 1)

        print("\n" + "=" * 62)
        print(f"  SUMMARY REPORT  |  SDN_MODE = {self.mode.upper()}")
        print("=" * 62)
        print(f"  Samples collected       : {len(self._metrics_rows)}")
        print(f"  Avg PacketIn rate       : {avg('packet_in_rate_pps'):.2f} msg/s")
        print(f"  Avg / Max flows/switch  : {avg('avg_flows_per_switch'):.2f} / {mx('avg_flows_per_switch'):.2f}")
        print(f"  Avg / Max ISL PPS       : {avg('max_isl_pps'):.2f} / {mx('max_isl_pps'):.2f} pkt/s")
        print(f"  Avg / Max ISL Util      : {avg('max_isl_util_pct'):.2f}% / {mx('max_isl_util_pct'):.2f}%")
        print(f"  Total dropped packets   : {total_drops}")
        print(f"  Avg CPU / Memory        : {avg('cpu_pct'):.2f}% / {avg('mem_mb'):.2f} MB")
        print(f"  Avg Actual / Short Hops : {avg('avg_actual_hops'):.2f} / {avg('avg_shortest_hops'):.2f} (stretch={avg('hop_stretch'):.2f}x)")
        print(f"  Hop stretch P50/P95/P99 : {avg('hop_stretch_p50'):.2f}x / {avg('hop_stretch_p95'):.2f}x / {avg('hop_stretch_p99'):.2f}x")
        print(f"  Reactive Mitigations    : {self._mitigation_count}")
        print(f"  Port-level mitigations  : {sum(int(r['port_level_mitigations']) for r in self._metrics_rows)}")
        if self._ttd_list:
            print(f"  Avg TTD                 : {avg_ttd:.3f}s")
            print(f"  Avg TTM (delivery only) : {avg_ttmd:.3f}s")
            print(f"  Avg TTM (total)         : {avg_ttmt:.3f}s")
        print("-" * 62)
        print("  EXTENDED METRICS (1-5)")
        print("-" * 62)
        print(f"  Avg Legit TX PPS        : {avg('legit_tx_pps'):.2f} pkt/s")
        print(f"  Total Legit Drops (prx) : {total_legit_drops}")
        print(f"  Avg Attack TX PPS       : {avg('attack_tx_pps'):.2f} pkt/s")
        print(f"  Total Attack Drops (prx): {total_attack_drops}")
        if has_vals("rtt_ms_p50"):
            print(f"  Avg RTT P50 / P95       : {avg('rtt_ms_p50'):.2f} ms / {avg('rtt_ms_p95'):.2f} ms")
        else:
            print(f"  Avg RTT P50 / P95       : N/A (no probe CSV)")
        print(f"  False Positives / Rate  : {self._false_positive_count} / {fp_rate:.4f}")
        print(f"  Avg FlowMod rate        : {avg('flow_mod_rate_pps'):.2f} msg/s (total={self._msg_counts['flow_mod']})")
        print(f"  Avg GroupMod rate       : {avg('group_mod_rate_pps'):.2f} msg/s (total={self._msg_counts['group_mod']})")
        print(f"  Avg StatsReq rate       : {avg('stats_req_rate_pps'):.2f} msg/s (total={self._msg_counts['port_stats_req'] + self._msg_counts['flow_stats_req']})")
        print(f"  Avg PacketOut rate      : {avg('packet_out_rate_pps'):.2f} msg/s (total={self._msg_counts['packet_out']})")
        print(f"  CSV saved to            : {METRICS_CSV}")
        print("=" * 62 + "\n")

    # ------------------------------------------------------------------
    # Topology Builder
    # ------------------------------------------------------------------
    def _build_topology(self):
        next_port = {}
        for r in range(self.rows):
            for c in range(self.cols):
                dpid = r * self.cols + c + 1
                self.adj[dpid], self.trunk_ports[dpid] = {}, set()
                next_port[dpid] = 2
        for r in range(self.rows):
            for c in range(self.cols):
                dpid = r * self.cols + c + 1
                if c + 1 < self.cols:
                    e = r * self.cols + (c + 1) + 1
                    ph, pt = next_port[dpid], next_port[e]
                    next_port[dpid] += 1
                    next_port[e] += 1
                    self.adj[dpid][e] = (ph, pt)
                    self.adj[e][dpid] = (pt, ph)
                    self.trunk_ports[dpid].add(ph)
                    self.trunk_ports[e].add(pt)
                if r + 1 < self.rows:
                    s = (r + 1) * self.cols + c + 1
                    ph, pt = next_port[dpid], next_port[s]
                    next_port[dpid] += 1
                    next_port[s] += 1
                    self.adj[dpid][s] = (ph, pt)
                    self.adj[s][dpid] = (pt, ph)
                    self.trunk_ports[dpid].add(ph)
                    self.trunk_ports[s].add(pt)
        self.logger.info(
            "Topology: %d switches, %d ISLs",
            len(self.adj),
            sum(len(v) for v in self.adj.values()) // 2,
        )

    def _log_path(self, src_mac, dst_mac, path, src_loc, dst_loc, shortest_len=None):
        def sat_name(dpid):
            idx = dpid - 1
            r, c = divmod(idx, self.cols)
            return f"satr{r}c{c}"

        hops = [sat_name(d) for d in path]
        extra = ""
        if shortest_len is not None and shortest_len > 0:
            extra = f" | shortest={shortest_len} stretch={(len(path)-1)/shortest_len:.2f}x"
        self.logger.info(
            "[%s] ROUTE %s -> %s | switches: %s | hops=%d%s | from %s:%d to %s:%d",
            self.mode, src_mac, dst_mac, " -> ".join(hops), len(path) - 1, extra,
            sat_name(src_loc[0]), src_loc[1], sat_name(dst_loc[0]), dst_loc[1],
        )

    # ------------------------------------------------------------------
    # OpenFlow Switch Lifecycle
    # ------------------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _switch_features(self, ev):
        dp = ev.msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        inst = [
            parser.OFPInstructionActions(
                ofp.OFPIT_APPLY_ACTIONS,
                [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)],
            )
        ]
        self._send(
            dp,
            parser.OFPFlowMod(
                datapath=dp, priority=0, match=parser.OFPMatch(), instructions=inst
            ),
            "flow_mod",
        )

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change(self, ev):
        dp = ev.datapath
        if dp.id is None:
            return
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            dpid = dp.id
            self.datapaths.pop(dpid, None)
            self._flow_counts.pop(dpid, None)
            for m, (d, _) in list(self.hosts.items()):
                if d == dpid:
                    del self.hosts[m]
            # Clean up new tracking dicts for disconnected switch
            for k in [k for k in self._legit_flow_pps if k[0] == dpid]:
                del self._legit_flow_pps[k]
            for k in [k for k in self._attack_flow_pps if k[0] == dpid]:
                del self._attack_flow_pps[k]
            self._legit_ports = {p for p in self._legit_ports if p[0] != dpid}
            self._attack_ports = {p for p in self._attack_ports if p[0] != dpid}
            for k in [k for k in self._port_legit_pkts if k[0] == dpid]:
                del self._port_legit_pkts[k]
            for k in [k for k in self._prev_port_stats if k[0] == dpid]:
                del self._prev_port_stats[k]
            for k in [k for k in self._prev_flow_stats if k[0] == dpid]:
                del self._prev_flow_stats[k]
            for k in [k for k in self._prev_port_agg if k[0] == dpid]:
                del self._prev_port_agg[k]
            for k in [k for k in self._blocked_flows if k[0] == dpid]:
                del self._blocked_flows[k]
            for k in [k for k in self._blocked_ports if k[0] == dpid]:
                del self._blocked_ports[k]

    # ------------------------------------------------------------------
    # Routing Helpers (Strategy 1: hop-bounded, windowed, symmetric)
    # ------------------------------------------------------------------
    def _shortest_path(self, src, dst):
        if src not in self._trees:
            self._trees[src] = dijkstra(self.adj, src)
        return path_from_tree(self._trees[src][1], src, dst)

    def _pair_key(self, src_dpid, dst_dpid):
        """Symmetric key so forward/reverse share dispersion state."""
        return tuple(sorted((src_dpid, dst_dpid)))

    def _get_used_edges(self, pair_key, now):
        """Return edge set for this pair, expiring it after DISPERSION_WINDOW_S."""
        entry = self._edge_usage.get(pair_key)
        if entry is None:
            return set()
        edges, ts = entry
        if now - ts > DISPERSION_WINDOW_S:
            self._edge_usage.pop(pair_key, None)
            return set()
        return edges

    def _put_used_edges(self, pair_key, edges, now):
        self._edge_usage[pair_key] = (edges, now)

    def _randomized_paths(self, src_dpid, dst_dpid, shortest, k):
        shortest_len = (len(shortest) - 1) if shortest is not None else None
        max_hops = (shortest_len + HOP_STRETCH_MAX) if shortest_len is not None else None

        pair_key = self._pair_key(src_dpid, dst_dpid)
        now = time.time()
        used = self._get_used_edges(pair_key, now)

        paths = []
        # 1. Try disjoint paths first
        for _ in range(RAND_BFS_ATTEMPTS):
            p = randomized_bfs(
                self.adj, src_dpid, dst_dpid, used_edges=used, max_hops=max_hops
            )
            if p is None:
                break
            if p not in paths:
                paths.append(p)
            for a, b in zip(p, p[1:]):
                used.add(tuple(sorted((a, b))))
            if len(paths) >= k:
                break

        # 2. Fill remaining slots ignoring used_edges (still hop-bounded)
        if len(paths) < k:
            for _ in range(RAND_BFS_ATTEMPTS):
                p = randomized_bfs(
                    self.adj, src_dpid, dst_dpid, used_edges=None, max_hops=max_hops
                )
                if p is None:
                    break
                if p not in paths:
                    paths.append(p)
                if len(paths) >= k:
                    break

        # 3. Fallback to shortest path if hop bound was too tight
        if not paths and shortest is not None:
            paths.append(shortest)

        self._put_used_edges(pair_key, used, now)
        return paths

    def _select_path(self, src_dpid, dst_dpid):
        shortest = self._shortest_path(src_dpid, dst_dpid)
        if self.mode != "strategy1":
            return [shortest], shortest
        paths = self._randomized_paths(src_dpid, dst_dpid, shortest, MULTIPATH_K)
        return paths, shortest

    # ------------------------------------------------------------------
    # Group Table Helper (OFPGT_SELECT per-flow multipath)
    # ------------------------------------------------------------------
    def _ensure_group(self, dp, group_id, out_ports, is_new=True):
        """
        Create (OFPGC_ADD) or update (OFPGC_MODIFY) a SELECT group with one
        bucket per distinct first-hop out_port.
        """
        ofp, parser = dp.ofproto, dp.ofproto_parser
        buckets = [
            parser.OFPBucket(weight=1, actions=[parser.OFPActionOutput(p)])
            for p in out_ports
        ]
        cmd = ofp.OFPGC_ADD if is_new else ofp.OFPGC_MODIFY
        self._send(
            dp,
            parser.OFPGroupMod(
                datapath=dp,
                command=cmd,
                type_=ofp.OFPGT_SELECT,
                group_id=group_id,
                buckets=buckets,
            ),
            "group_mod",
        )

    def _alloc_group_id(self):
        gid = self._next_group_id
        self._next_group_id += 1
        return gid

    # ------------------------------------------------------------------
    # Packet-In Handling
    # ------------------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in(self, ev):
        self._packet_in_count += 1
        msg = ev.msg
        dp = msg.datapath
        dpid = dp.id
        in_port = msg.match["in_port"]
        eth = packet.Packet(msg.data).get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        src, dst = eth.src, eth.dst

        from_host = in_port not in self.trunk_ports.get(dpid, ())
        if from_host:
            self._learn_host(src, dpid, in_port)

        if is_multicast(dst):
            for _, dp2 in self.datapaths.items():
                self._packet_out(dp2, [1], msg.data)
            return

        if dst not in self.hosts:
            return

        dst_loc = self.hosts[dst]
        src_loc = self.hosts.get(src)
        if src_loc is not None:
            # Install forward path only (symmetric routing for all modes)
            self._install_path(src, dst, src_loc, dst_loc)

        dst_dp = self.datapaths.get(dst_loc[0])
        if dst_dp is not None:
            self._packet_out(dst_dp, [dst_loc[1]], msg.data)

    def _learn_host(self, mac, dpid, port):
        if is_multicast(mac):
            return
        if mac.lower() in LEGIT_MACS:
            self._legit_ports.add((dpid, port))
        if self.hosts.get(mac) == (dpid, port):
            return
        self.hosts[mac] = (dpid, port)
        self.logger.info("Host %s at %d:%d", mac, dpid, port)

    def _install_path(self, src_mac, dst_mac, src_loc, dst_loc):
        paths, shortest = self._select_path(src_loc[0], dst_loc[0])
        if not paths or paths[0] is None:
            return

        shortest_len = (len(shortest) - 1) if shortest is not None else (len(paths[0]) - 1)
        primary = paths[0]
        actual_len = len(primary) - 1
        self._actual_hops.append(actual_len)
        self._shortest_hops.append(shortest_len)
        stretch = (actual_len / shortest_len) if shortest_len > 0 else 1.0
        self._hop_stretch_samples.append(stretch)

        self._log_path(src_mac, dst_mac, primary, src_loc, dst_loc, shortest_len)

        if self.mode == "strategy1" and len(paths) > 1:
            self._install_multipath(src_mac, dst_mac, src_loc, dst_loc, paths)
        else:
            self._install_single_path(src_mac, dst_mac, src_loc, dst_loc, primary)

    def _install_single_path(self, src_mac, dst_mac, src_loc, dst_loc, path):
        in_port = src_loc[1]
        hops = []
        for a, b in zip(path, path[1:]):
            out_port, next_in = self.adj[a][b]
            hops.append((a, in_port, out_port))
            in_port = next_in
        hops.append((path[-1], in_port, dst_loc[1]))

        for dpid, pin, pout in reversed(hops):
            dp = self.datapaths.get(dpid)
            if dp is None:
                return
            parser = dp.ofproto_parser
            match = parser.OFPMatch(in_port=pin, eth_src=src_mac, eth_dst=dst_mac)
            inst = [
                parser.OFPInstructionActions(
                    dp.ofproto.OFPIT_APPLY_ACTIONS, [parser.OFPActionOutput(pout)]
                )
            ]
            self._send(
                dp,
                parser.OFPFlowMod(
                    datapath=dp, cookie=FLOW_COOKIE, priority=FLOW_PRIORITY,
                    idle_timeout=IDLE_TIMEOUT, hard_timeout=HARD_TIMEOUT,
                    match=match, instructions=inst,
                ),
                "flow_mod",
            )

    def _install_multipath(self, src_mac, dst_mac, src_loc, dst_loc, paths):
        hop_lists = []
        for path in paths:
            in_port = src_loc[1]
            hops = []
            for a, b in zip(path, path[1:]):
                out_port, next_in = self.adj[a][b]
                hops.append((a, in_port, out_port))
                in_port = next_in
            hops.append((path[-1], in_port, dst_loc[1]))
            hop_lists.append(hops)

        src_dpid = src_loc[0]
        src_dp = self.datapaths.get(src_dpid)
        if src_dp is None:
            return

        # Deduplicate first-hop out ports while preserving order
        first_hop_ports = list(dict.fromkeys(hops[0][2] for hops in hop_lists if hops))
        if not first_hop_ports:
            return

        # If all candidate paths leave via the same first port, use single path
        if len(first_hop_ports) == 1:
            self._install_single_path(src_mac, dst_mac, src_loc, dst_loc, paths[0])
            return

        # Use OFPGC_ADD the first time and OFPGC_MODIFY on subsequent updates
        pair_key = self._pair_key(src_loc[0], dst_loc[0])
        gid = self._group_ids.get(pair_key)
        is_new = gid is None
        if is_new:
            gid = self._alloc_group_id()
            self._group_ids[pair_key] = gid

        self._ensure_group(src_dp, gid, first_hop_ports, is_new=is_new)

        sp = src_dp.ofproto_parser
        src_match = sp.OFPMatch(in_port=src_loc[1], eth_src=src_mac, eth_dst=dst_mac)
        src_inst = [
            sp.OFPInstructionActions(
                src_dp.ofproto.OFPIT_APPLY_ACTIONS, [sp.OFPActionGroup(gid)]
            )
        ]
        self._send(
            src_dp,
            sp.OFPFlowMod(
                datapath=src_dp, cookie=FLOW_COOKIE, priority=FLOW_PRIORITY,
                idle_timeout=IDLE_TIMEOUT, hard_timeout=HARD_TIMEOUT,
                match=src_match, instructions=src_inst,
            ),
            "flow_mod",
        )

        # Downstream switches: install per-path segment entries
        seen = set()
        for hops in hop_lists:
            for dpid, pin, pout in hops[1:]:
                key = (dpid, pin, src_mac, dst_mac, pout)
                if key in seen:
                    continue
                seen.add(key)
                dp = self.datapaths.get(dpid)
                if dp is None:
                    continue
                parser = dp.ofproto_parser
                match = parser.OFPMatch(in_port=pin, eth_src=src_mac, eth_dst=dst_mac)
                inst = [
                    parser.OFPInstructionActions(
                        dp.ofproto.OFPIT_APPLY_ACTIONS, [parser.OFPActionOutput(pout)]
                    )
                ]
                self._send(
                    dp,
                    parser.OFPFlowMod(
                        datapath=dp, cookie=FLOW_COOKIE, priority=FLOW_PRIORITY,
                        idle_timeout=IDLE_TIMEOUT, hard_timeout=HARD_TIMEOUT,
                        match=match, instructions=inst,
                    ),
                    "flow_mod",
                )

    # ------------------------------------------------------------------
    # Strategy 2: Mitigation with fixes S2-1..S2-7 + Metric 4 (FP rate)
    # ------------------------------------------------------------------
    def _read_attack_start_ts(self):
        """S2-3: read honest attack onset timestamp from attack script."""
        try:
            with open(ATTACK_START_FILE) as f:
                return float(f.read().strip())
        except (FileNotFoundError, ValueError):
            return None

    def _apply_control_delay(self):
        """S2-5: model LEO feeder-link one-way delay before rule push."""
        if CONTROL_DELAY > 0:
            hub.sleep(CONTROL_DELAY)

    def _install_drop_rule(self, dp, in_port, eth_src, eth_dst, detect_ts,
                           port_level=False):
        """
        Push a high-priority temporary drop rule at the ingress switch.
        port_level=True drops all traffic from in_port (S2-1 fallback for
        MAC-spoofing attacks). port_level=False matches (in_port, eth_src,
        eth_dst) precisely.
        """
        parser = dp.ofproto_parser
        match_kwargs = {"in_port": in_port}
        if not port_level:
            if eth_src:
                match_kwargs["eth_src"] = eth_src
            if eth_dst:
                match_kwargs["eth_dst"] = eth_dst
        match = parser.OFPMatch(**match_kwargs)

        # Metric 4: False positive detection
        if not port_level:
            if eth_src and eth_src.lower() in LEGIT_MACS:
                self._false_positive_count += 1
        else:
            if self._port_legit_pkts.get((dp.id, in_port), 0) > 0:
                self._false_positive_count += 1

        # S2-5: model LEO propagation delay before the rule reaches the switch
        self._apply_control_delay()

        self._send(
            dp,
            parser.OFPFlowMod(
                datapath=dp, cookie=DROP_COOKIE, priority=DROP_PRIORITY,
                idle_timeout=0, hard_timeout=SWITCH_DROP_TIMEOUT,
                match=match, instructions=[],
            ),
            "flow_mod",
        )
        now = time.time()
        if port_level:
            self._blocked_ports[(dp.id, in_port)] = now + DROP_HARD_TIMEOUT
        else:
            self._blocked_flows[(dp.id, in_port, eth_src, eth_dst)] = now + DROP_HARD_TIMEOUT

        self._mitigation_count += 1

        # S2-4: separate delivery and total TTM
        onset = self._attack_start_ts or detect_ts
        ttm_delivery = now - detect_ts
        ttm_total = now - onset
        self._ttm_delivery_list.append(ttm_delivery)
        self._ttm_total_list.append(ttm_total)

        self.logger.warning(
            "[strategy2] MITIGATED (%s)! Drop rule pushed to dpid=%d port=%d "
            "src=%s dst=%s (switch_timeout=%ds, TTM_delivery=%.3fs, TTM_total=%.3fs)",
            "port-level" if port_level else "flow-level",
            dp.id, in_port, eth_src, eth_dst, SWITCH_DROP_TIMEOUT,
            ttm_delivery, ttm_total,
        )

    def _packet_out(self, dp, ports, data):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        actions = [parser.OFPActionOutput(p) for p in ports]
        self._send(
            dp,
            parser.OFPPacketOut(
                datapath=dp, buffer_id=ofp.OFP_NO_BUFFER,
                in_port=ofp.OFPP_CONTROLLER, actions=actions, data=data,
            ),
            "packet_out",
        )

    # ------------------------------------------------------------------
    # Metric 3 helper: Read RTT percentiles from external probe CSV
    # ------------------------------------------------------------------
    def _read_probe_rtt_percentiles(self, window_start, window_end):
        """
        Read rtt_ms samples from PROBE_CSV that fall within
        [window_start, window_end]. Returns (p50, p95) as floats or ("", "").
        """
        if not os.path.exists(PROBE_CSV):
            return "", ""
        samples = []
        try:
            with open(PROBE_CSV, "r", newline="") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    ts_raw = row.get("timestamp", "")
                    rtt_raw = row.get("rtt_ms", "")
                    if not ts_raw or not rtt_raw:
                        continue
                    try:
                        ts = float(ts_raw)
                        rtt = float(rtt_raw)
                    except ValueError:
                        continue
                    if window_start <= ts <= window_end:
                        samples.append(rtt)
        except OSError:
            return "", ""
        if not samples:
            return "", ""
        return (
            round(self._percentile(samples, 50), 3),
            round(self._percentile(samples, 95), 3),
        )

    # ------------------------------------------------------------------
    # Background Monitoring
    # ------------------------------------------------------------------
    def _monitor_loop(self):
        while True:
            hub.sleep(POLL_INTERVAL)
            now = time.time()
            window_start = self._last_poll_ts
            dt = max(now - window_start, 0.001)

            # S2-7: reset attack_start_ts if attack-end file exists
            if self.mode == "strategy2" and os.path.exists(ATTACK_END_FILE):
                try:
                    with open(ATTACK_END_FILE) as f:
                        end_ts = float(f.read().strip())
                    if self._attack_start_ts is not None and end_ts > self._attack_start_ts:
                        self._attack_start_ts = None
                    os.remove(ATTACK_END_FILE)
                except (ValueError, OSError):
                    pass

            for dp in list(self.datapaths.values()):
                parser = dp.ofproto_parser
                ofp = dp.ofproto
                self._send(dp, parser.OFPPortStatsRequest(dp, 0, ofp.OFPP_ANY), "port_stats_req")
                self._send(dp, parser.OFPFlowStatsRequest(dp), "flow_stats_req")

            pkt_in_rate = self._packet_in_count / dt
            self._packet_in_count = 0
            self._last_poll_ts = now

            total_flows = sum(self._flow_counts.values())
            num_sw = max(len(self.datapaths), 1)
            avg_flows = total_flows / num_sw

            cpu_pct = self._proc.cpu_percent(interval=None) if self._proc else 0.0
            mem_mb = (self._proc.memory_info().rss / (1024 * 1024)) if self._proc else 0.0

            avg_act = sum(self._actual_hops) / len(self._actual_hops) if self._actual_hops else 0.0
            avg_sht = sum(self._shortest_hops) / len(self._shortest_hops) if self._shortest_hops else 0.0
            stretch = (avg_act / avg_sht) if avg_sht > 0 else 1.0
            p50 = self._percentile(self._hop_stretch_samples, 50)
            p95 = self._percentile(self._hop_stretch_samples, 95)
            p99 = self._percentile(self._hop_stretch_samples, 99)

            port_level_count = len(self._blocked_ports)

            # Metric 1 & 2 sums
            legit_tx_pps = sum(self._legit_flow_pps.values())
            attack_tx_pps = sum(self._attack_flow_pps.values())

            # Metric 3 RTT percentiles from probe CSV
            rtt_p50, rtt_p95 = self._read_probe_rtt_percentiles(window_start, now)

            # Metric 4 False positive rate
            fp_rate = self._false_positive_count / max(self._mitigation_count, 1)

            # Metric 5 Control-plane message rates
            d_flow_mod = self._msg_counts["flow_mod"] - self._prev_msg_counts["flow_mod"]
            d_group_mod = self._msg_counts["group_mod"] - self._prev_msg_counts["group_mod"]
            d_stats_req = (
                (self._msg_counts["port_stats_req"] - self._prev_msg_counts["port_stats_req"])
                + (self._msg_counts["flow_stats_req"] - self._prev_msg_counts["flow_stats_req"])
            )
            d_packet_out = self._msg_counts["packet_out"] - self._prev_msg_counts["packet_out"]
            self._prev_msg_counts = dict(self._msg_counts)

            row = {
                # Original columns
                "timestamp": round(now, 2),
                "mode": self.mode,
                "packet_in_rate_pps": round(pkt_in_rate, 2),
                "avg_flows_per_switch": round(avg_flows, 2),
                "total_flows": total_flows,
                "max_isl_pps": round(self._max_isl_pps, 2),
                "max_isl_util_pct": round(self._max_isl_util, 2),
                "interval_dropped_pkts": self._interval_drops,
                "cpu_pct": round(cpu_pct, 2),
                "mem_mb": round(mem_mb, 2),
                "avg_actual_hops": round(avg_act, 2),
                "avg_shortest_hops": round(avg_sht, 2),
                "hop_stretch": round(stretch, 2),
                "hop_stretch_p95": round(p95, 2),
                "mitigations_total": self._mitigation_count,
                "last_ttd_s": round(self._ttd_list[-1], 3) if self._ttd_list else "",
                "last_ttm_delivery_s": round(self._ttm_delivery_list[-1], 3) if self._ttm_delivery_list else "",
                "last_ttm_total_s": round(self._ttm_total_list[-1], 3) if self._ttm_total_list else "",
                "port_level_mitigations": port_level_count,
                # Appended new columns
                "legit_tx_pps": round(legit_tx_pps, 2),
                "legit_dropped_pkts": self._interval_legit_drops,
                "attack_tx_pps": round(attack_tx_pps, 2),
                "attack_dropped_pkts": self._interval_attack_drops,
                "rtt_ms_p50": rtt_p50,
                "rtt_ms_p95": rtt_p95,
                "false_positive_rate": round(fp_rate, 4),
                "false_positive_count": self._false_positive_count,
                "flow_mod_rate_pps": round(d_flow_mod / dt, 2),
                "group_mod_rate_pps": round(d_group_mod / dt, 2),
                "stats_req_rate_pps": round(d_stats_req / dt, 2),
                "packet_out_rate_pps": round(d_packet_out / dt, 2),
                "hop_stretch_p50": round(p50, 2),
                "hop_stretch_p99": round(p99, 2),
            }
            self._append_csv(row)

            self._max_isl_pps = 0.0
            self._max_isl_util = 0.0
            self._interval_drops = 0
            self._interval_legit_drops = 0
            self._interval_attack_drops = 0

    @staticmethod
    def _percentile(samples, pct):
        if not samples:
            return 1.0
        s = sorted(samples)
        k = max(0, min(len(s) - 1, int(round((pct / 100.0) * (len(s) - 1)))))
        return s[k]

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats_reply(self, ev):
        dpid = ev.msg.datapath.id
        now = time.time()
        trunks = self.trunk_ports.get(dpid, set())
        ofp = ev.msg.datapath.ofproto

        for stat in ev.msg.body:
            port_no = stat.port_no
            if port_no == ofp.OFPP_LOCAL:
                continue
            key = (dpid, port_no)
            prev = self._prev_port_stats.get(key)
            curr = (
                stat.rx_packets, stat.tx_packets, stat.rx_bytes, stat.tx_bytes,
                stat.rx_dropped, stat.tx_dropped, now,
            )
            self._prev_port_stats[key] = curr
            if prev is None:
                continue
            dt = max(now - prev[6], 0.001)
            d_pkts = _safe_delta(stat.rx_packets, prev[0]) + _safe_delta(stat.tx_packets, prev[1])
            d_bytes = _safe_delta(stat.rx_bytes, prev[2]) + _safe_delta(stat.tx_bytes, prev[3])
            d_drops = _safe_delta(stat.rx_dropped, prev[4]) + _safe_delta(stat.tx_dropped, prev[5])
            pps = d_pkts / dt
            util_pct = min(100.0, ((d_bytes * 8.0) / dt) / LINK_CAPACITY_BPS * 100.0)

            self._interval_drops += d_drops
            # Attribute drops to legit/attack port proxies (Metrics 1 & 2)
            if key in self._legit_ports:
                self._interval_legit_drops += d_drops
            if key in self._attack_ports:
                self._interval_attack_drops += d_drops

            if port_no in trunks:
                if pps > self._max_isl_pps:
                    self._max_isl_pps = pps
                if util_pct > self._max_isl_util:
                    self._max_isl_util = util_pct

            # S2-1: aggregate ingress pps per host-facing port (safe UINT64_MAX delta)
            if self.mode == "strategy2" and port_no not in trunks:
                pkey = (dpid, port_no)
                pprev = self._prev_port_agg.get(pkey)
                self._prev_port_agg[pkey] = (stat.rx_packets, now)
                if pprev is not None:
                    dtp = max(now - pprev[1], 0.001)
                    agg_pps = _safe_delta(stat.rx_packets, pprev[0]) / dtp
                    if agg_pps >= PORT_PPS_THRESHOLD and pkey not in self._blocked_ports:
                        dp = self.datapaths.get(dpid)
                        if dp is not None:
                            detect_ts = now
                            if self._attack_start_ts is None:
                                fts = self._read_attack_start_ts()
                                self._attack_start_ts = fts if fts is not None else now
                            ttd = now - self._attack_start_ts
                            self._ttd_list.append(ttd)
                            self.logger.warning(
                                "[strategy2] PORT-LEVEL ANOMALY at dpid=%d port=%d "
                                "(%.1f pkt/s >= %.1f, TTD=%.3fs)",
                                dpid, port_no, agg_pps, PORT_PPS_THRESHOLD, ttd,
                            )
                            self._install_drop_rule(
                                dp, port_no, None, None, detect_ts, port_level=True
                            )

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply(self, ev):
        dp = ev.msg.datapath
        dpid = dp.id
        now = time.time()
        self._flow_counts[dpid] = len(ev.msg.body)

        # Clean expired controller-side entries (strategy2)
        if self.mode == "strategy2":
            for k, exp in list(self._blocked_flows.items()):
                if now >= exp:
                    del self._blocked_flows[k]
            for k, exp in list(self._blocked_ports.items()):
                if now >= exp:
                    del self._blocked_ports[k]

        trunks = self.trunk_ports.get(dpid, set())
        for stat in ev.msg.body:
            if stat.priority != FLOW_PRIORITY:
                continue
            in_port = stat.match.get("in_port")
            eth_src = stat.match.get("eth_src")
            eth_dst = stat.match.get("eth_dst")
            if in_port is None:
                continue

            key = (dpid, in_port, eth_src, eth_dst)
            prev = self._prev_flow_stats.get(key)
            self._prev_flow_stats[key] = (stat.packet_count, now)
            if prev is None:
                continue
            dt = max(now - prev[1], 0.001)
            d_pkts = _safe_delta(stat.packet_count, prev[0])
            pps = d_pkts / dt

            src_lower = eth_src.lower() if eth_src else ""
            is_legit = bool(LEGIT_MACS) and src_lower in LEGIT_MACS
            flow_key = (dpid, in_port, eth_dst)
            port_key = (dpid, in_port)

            # Metric 1: Legitimate flow tracking across switches
            if is_legit:
                self._legit_flow_pps[flow_key] = pps
                self._legit_ports.add(port_key)
                self._port_legit_pkts[port_key] = (
                    self._port_legit_pkts.get(port_key, 0) + d_pkts
                )
            elif in_port not in trunks:
                # Metric 2: Non-legit traffic on host-facing ports
                if self.mode == "strategy2" or pps >= PPS_THRESHOLD:
                    self._attack_flow_pps[flow_key] = pps
                    self._attack_ports.add(port_key)

            # Existing Strategy 2 reactive detection (unchanged)
            if self.mode != "strategy2" or in_port in trunks:
                continue

            if pps >= PPS_THRESHOLD and key not in self._blocked_flows:
                if self._attack_start_ts is None:
                    fts = self._read_attack_start_ts()
                    self._attack_start_ts = fts if fts is not None else prev[1]
                ttd = now - self._attack_start_ts
                self._ttd_list.append(ttd)
                self.logger.warning(
                    "[strategy2] FLOW-LEVEL ANOMALY at dpid=%d port=%d src=%s dst=%s "
                    "(%.1f pkt/s >= %.1f, TTD=%.3fs)",
                    dpid, in_port, eth_src, eth_dst, pps, PPS_THRESHOLD, ttd,
                )
                self._install_drop_rule(
                    dp, in_port, eth_src, eth_dst, now, port_level=False
                )