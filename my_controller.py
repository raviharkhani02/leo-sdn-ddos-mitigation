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
DROP_HARD_TIMEOUT = 30

# --- Mode & Mitigation Configuration (via environment variables) ---
SDN_MODE = os.getenv("SDN_MODE", "baseline").strip().lower()
if SDN_MODE not in ("baseline", "strategy1", "strategy2"):
    raise ValueError(
        f"Invalid SDN_MODE='{SDN_MODE}'. Use 'baseline', 'strategy1', or 'strategy2'."
    )

POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "2.0"))
PPS_THRESHOLD = float(os.getenv("PPS_THRESHOLD", "200.0"))  # packets/sec per flow/port
LINK_CAPACITY_BPS = float(os.getenv("LINK_CAPACITY_BPS", str(10 * 1024 * 1024)))  # 10 Mbps default
METRICS_CSV = f"/tmp/metrics_{SDN_MODE}.csv"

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


def randomized_bfs(adj, src, dst, used_edges=None):
    """BFS with shuffled neighbor order; optionally avoids used_edges for disjoint paths."""
    if src == dst:
        return [src]
    if used_edges is None:
        used_edges = set()

    visited = {src}
    queue = deque([[src]])
    while queue:
        path = queue.popleft()
        u = path[-1]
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

        # Strategy 1 state: track used edges per (src_dpid, dst_dpid) for disjoint dispersion
        self._edge_usage = {}
        self._actual_hops = []
        self._shortest_hops = []

        # Strategy 2 state: reactive DDoS detection & mitigation
        self._prev_port_stats = {}  # (dpid, port_no) -> (rx_pkts, tx_pkts, rx_bytes, tx_bytes, rx_drop, tx_drop, ts)
        self._prev_flow_stats = {}  # (dpid, in_port, eth_src, eth_dst) -> (pkt_count, ts)
        self._blocked_flows = {}    # (dpid, in_port, eth_src, eth_dst) -> unblock_time
        self._attack_start_ts = None
        self._ttd_list = []         # Time-to-Detect (seconds)
        self._ttm_list = []         # Time-to-Mitigate (seconds)
        self._mitigation_count = 0

        # Metrics collection state
        self._packet_in_count = 0
        self._last_poll_ts = time.time()
        self._flow_counts = {}      # dpid -> active flow entry count
        self._max_isl_pps = 0.0
        self._max_isl_util = 0.0
        self._interval_drops = 0
        self._metrics_rows = []
        self._summary_printed = False

        # Process monitor
        self._proc = psutil.Process(os.getpid()) if HAS_PSUTIL else None

        # Load topology dimensions from Mininet config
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

        # Prepare CSV file
        self._init_csv()
        atexit.register(self._print_summary)
        signal.signal(signal.SIGINT, self._handle_sigint)

        self.logger.info(
            "=== Controller started | MODE=%s | POLL=%.1fs | PPS_THRESHOLD=%.1f | CSV=%s ===",
            self.mode, POLL_INTERVAL, PPS_THRESHOLD, METRICS_CSV,
        )

        # Start background stats polling thread
        self.monitor_thread = hub.spawn(self._monitor_loop)

    # ------------------------------------------------------------------
    # CSV & Shutdown Summary
    # ------------------------------------------------------------------
    def _init_csv(self):
        self._csv_fields = [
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
            "mitigations_total",
            "last_ttd_s",
            "last_ttm_s",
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
            vals = [float(r[key]) for r in self._metrics_rows if r[key] != ""]
            return sum(vals) / len(vals) if vals else 0.0

        def mx(key):
            vals = [float(r[key]) for r in self._metrics_rows if r[key] != ""]
            return max(vals) if vals else 0.0

        total_drops = sum(int(r["interval_dropped_pkts"]) for r in self._metrics_rows)
        avg_ttd = sum(self._ttd_list) / len(self._ttd_list) if self._ttd_list else 0.0
        avg_ttm = sum(self._ttm_list) / len(self._ttm_list) if self._ttm_list else 0.0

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
        print(f"  Reactive Mitigations    : {self._mitigation_count}")
        if self._ttd_list:
            print(f"  Avg TTD / TTM           : {avg_ttd:.3f}s / {avg_ttm:.3f}s")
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
            self.mode,
            src_mac, dst_mac,
            " -> ".join(hops),
            len(path) - 1,
            extra,
            sat_name(src_loc[0]), src_loc[1],
            sat_name(dst_loc[0]), dst_loc[1],
        )

    # ------------------------------------------------------------------
    # OpenFlow Switch Lifecycle
    # ------------------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _switch_features(self, ev):
        dp, ofp, parser = (
            ev.msg.datapath,
            ev.msg.datapath.ofproto,
            ev.msg.datapath.ofproto_parser,
        )
        # Table-miss: send to controller, DO NOT flood
        inst = [
            parser.OFPInstructionActions(
                ofp.OFPIT_APPLY_ACTIONS,
                [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)],
            )
        ]
        dp.send_msg(
            parser.OFPFlowMod(
                datapath=dp,
                priority=0,
                match=parser.OFPMatch(),
                instructions=inst,
            )
        )

    @set_ev_cls(
        ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER]
    )
    def _state_change(self, ev):
        dp = ev.datapath
        if dp.id is None:
            return
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)
            self._flow_counts.pop(dp.id, None)
            for m, (d, _) in list(self.hosts.items()):
                if d == dp.id:
                    del self.hosts[m]

    # ------------------------------------------------------------------
    # Routing Helpers
    # ------------------------------------------------------------------
    def _shortest_path(self, src, dst):
        if src not in self._trees:
            self._trees[src] = dijkstra(self.adj, src)
        return path_from_tree(self._trees[src][1], src, dst)

    def _select_path(self, src_dpid, dst_dpid):
        shortest = self._shortest_path(src_dpid, dst_dpid)
        if self.mode != "strategy1":
            return shortest, shortest

        # Strategy 1: Randomized BFS trying to avoid previously used edges (disjoint dispersion)
        pair_key = (src_dpid, dst_dpid)
        used = self._edge_usage.setdefault(pair_key, set())
        path = randomized_bfs(self.adj, src_dpid, dst_dpid, used_edges=used)
        if path is None:
            # All disjoint paths exhausted; reset and pick a fresh randomized BFS path
            used.clear()
            path = randomized_bfs(self.adj, src_dpid, dst_dpid, used_edges=None)
        if path is not None:
            for a, b in zip(path, path[1:]):
                used.add(tuple(sorted((a, b))))
        return path, shortest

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

        # Broadcast / multicast: deliver ONLY to host ports, one per switch
        if is_multicast(dst):
            for _, dp2 in self.datapaths.items():
                self._packet_out(dp2, [1], msg.data)
            return

        # Unknown unicast: drop (we'll learn the MAC via ARP reply)
        if dst not in self.hosts:
            return

        dst_loc = self.hosts[dst]
        src_loc = self.hosts.get(src)
        if src_loc is not None:
            self._install_path(src, dst, src_loc, dst_loc)
            self._install_path(dst, src, dst_loc, src_loc)

        dst_dp = self.datapaths.get(dst_loc[0])
        if dst_dp is not None:
            self._packet_out(dst_dp, [dst_loc[1]], msg.data)

    def _learn_host(self, mac, dpid, port):
        if is_multicast(mac):
            return
        if self.hosts.get(mac) == (dpid, port):
            return
        self.hosts[mac] = (dpid, port)
        self.logger.info("Host %s at %d:%d", mac, dpid, port)

    def _install_path(self, src_mac, dst_mac, src_loc, dst_loc):
        path, shortest = self._select_path(src_loc[0], dst_loc[0])
        if path is None:
            return

        actual_len = len(path) - 1
        shortest_len = (len(shortest) - 1) if shortest is not None else actual_len
        self._actual_hops.append(actual_len)
        self._shortest_hops.append(shortest_len)

        self._log_path(src_mac, dst_mac, path, src_loc, dst_loc, shortest_len)
        hops = []
        in_port = src_loc[1]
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
            match = parser.OFPMatch(
                in_port=pin, eth_src=src_mac, eth_dst=dst_mac
            )
            actions = [parser.OFPActionOutput(pout)]
            inst = [
                parser.OFPInstructionActions(
                    dp.ofproto.OFPIT_APPLY_ACTIONS, actions
                )
            ]
            dp.send_msg(
                parser.OFPFlowMod(
                    datapath=dp,
                    cookie=FLOW_COOKIE,
                    priority=FLOW_PRIORITY,
                    idle_timeout=IDLE_TIMEOUT,
                    hard_timeout=HARD_TIMEOUT,
                    match=match,
                    instructions=inst,
                )
            )

    def _install_drop_rule(self, dp, in_port, eth_src, eth_dst, detect_ts):
        """Strategy 2: Push high-priority temporary drop rule at ingress satellite switch."""
        parser = dp.ofproto_parser
        match_kwargs = {"in_port": in_port}
        if eth_src:
            match_kwargs["eth_src"] = eth_src
        if eth_dst:
            match_kwargs["eth_dst"] = eth_dst

        match = parser.OFPMatch(**match_kwargs)
        # Empty instructions = DROP
        dp.send_msg(
            parser.OFPFlowMod(
                datapath=dp,
                cookie=DROP_COOKIE,
                priority=DROP_PRIORITY,
                idle_timeout=0,
                hard_timeout=DROP_HARD_TIMEOUT,
                match=match,
                instructions=[],
            )
        )
        now = time.time()
        self._blocked_flows[(dp.id, in_port, eth_src, eth_dst)] = now + DROP_HARD_TIMEOUT
        self._mitigation_count += 1

        ttm = now - (self._attack_start_ts or detect_ts)
        self._ttm_list.append(ttm)
        self.logger.warning(
            "[strategy2] MITIGATED! Drop rule pushed to dpid=%d port=%d src=%s dst=%s "
            "(hard_timeout=%ds, TTM=%.3fs)",
            dp.id, in_port, eth_src, eth_dst, DROP_HARD_TIMEOUT, ttm,
        )

    def _packet_out(self, dp, ports, data):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        actions = [parser.OFPActionOutput(p) for p in ports]
        dp.send_msg(
            parser.OFPPacketOut(
                datapath=dp,
                buffer_id=ofp.OFP_NO_BUFFER,
                in_port=ofp.OFPP_CONTROLLER,
                actions=actions,
                data=data,
            )
        )

    # ------------------------------------------------------------------
    # Background Monitoring & Metrics Polling
    # ------------------------------------------------------------------
    def _monitor_loop(self):
        while True:
            hub.sleep(POLL_INTERVAL)
            now = time.time()
            dt = max(now - self._last_poll_ts, 0.001)

            # Request port and flow stats from every connected switch
            for dp in list(self.datapaths.values()):
                parser = dp.ofproto_parser
                ofp = dp.ofproto
                dp.send_msg(parser.OFPPortStatsRequest(dp, 0, ofp.OFPP_ANY))
                dp.send_msg(parser.OFPFlowStatsRequest(dp))

            # Calculate PacketIn rate
            pkt_in_rate = self._packet_in_count / dt
            self._packet_in_count = 0
            self._last_poll_ts = now

            # Flow entry counts
            total_flows = sum(self._flow_counts.values())
            num_sw = max(len(self.datapaths), 1)
            avg_flows = total_flows / num_sw

            # CPU & memory
            cpu_pct = self._proc.cpu_percent(interval=None) if self._proc else 0.0
            mem_mb = (self._proc.memory_info().rss / (1024 * 1024)) if self._proc else 0.0

            # Path hop stretch
            avg_act = (
                sum(self._actual_hops) / len(self._actual_hops)
                if self._actual_hops
                else 0.0
            )
            avg_sht = (
                sum(self._shortest_hops) / len(self._shortest_hops)
                if self._shortest_hops
                else 0.0
            )
            stretch = (avg_act / avg_sht) if avg_sht > 0 else 1.0

            row = {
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
                "mitigations_total": self._mitigation_count,
                "last_ttd_s": round(self._ttd_list[-1], 3) if self._ttd_list else "",
                "last_ttm_s": round(self._ttm_list[-1], 3) if self._ttm_list else "",
            }
            self._append_csv(row)

            # Reset interval peak counters
            self._max_isl_pps = 0.0
            self._max_isl_util = 0.0
            self._interval_drops = 0


    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats_reply(self, ev):
        dpid = ev.msg.datapath.id
        now = time.time()
        trunks = self.trunk_ports.get(dpid, set())

        for stat in ev.msg.body:
            port_no = stat.port_no
            if port_no == ev.msg.datapath.ofproto.OFPP_LOCAL:
                continue
            key = (dpid, port_no)
            prev = self._prev_port_stats.get(key)
            curr = (
                stat.rx_packets,
                stat.tx_packets,
                stat.rx_bytes,
                stat.tx_bytes,
                stat.rx_dropped,
                stat.tx_dropped,
                now,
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
            if port_no in trunks:
                if pps > self._max_isl_pps:
                    self._max_isl_pps = pps
                if util_pct > self._max_isl_util:
                    self._max_isl_util = util_pct

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply(self, ev):
        dp = ev.msg.datapath
        dpid = dp.id
        now = time.time()
        self._flow_counts[dpid] = len(ev.msg.body)

        if self.mode != "strategy2":
            return

        # Clean up expired block records
        for k, exp in list(self._blocked_flows.items()):
            if now >= exp:
                del self._blocked_flows[k]

        trunks = self.trunk_ports.get(dpid, set())
        for stat in ev.msg.body:
            if stat.priority != FLOW_PRIORITY:
                continue
            in_port = stat.match.get("in_port")
            eth_src = stat.match.get("eth_src")
            eth_dst = stat.match.get("eth_dst")
            # Only trigger reactive blocking at the INGRESS host port (edge)
            if in_port is None or in_port in trunks:
                continue

            key = (dpid, in_port, eth_src, eth_dst)
            prev = self._prev_flow_stats.get(key)
            self._prev_flow_stats[key] = (stat.packet_count, now)
            if prev is None:
                continue
            dt = max(now - prev[1], 0.001)
            pps = max(0, stat.packet_count - prev[0]) / dt

            if pps >= PPS_THRESHOLD and key not in self._blocked_flows:
                if self._attack_start_ts is None:
                    self._attack_start_ts = prev[1]
                ttd = now - self._attack_start_ts
                self._ttd_list.append(ttd)
                self.logger.warning(
                    "[strategy2] ANOMALY DETECTED at dpid=%d port=%d src=%s dst=%s "
                    "(%.1f pkt/s >= %.1f, TTD=%.3fs)",
                    dpid, in_port, eth_src, eth_dst, pps, PPS_THRESHOLD, ttd,
                )
                self._install_drop_rule(dp, in_port, eth_src, eth_dst, now)