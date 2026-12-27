# -*- coding: utf-8 -*-
import heapq, json, os
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (CONFIG_DISPATCHER, MAIN_DISPATCHER,
                                    DEAD_DISPATCHER, set_ev_cls)
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types

FLOW_COOKIE, FLOW_PRIORITY = 0x5350, 10
IDLE_TIMEOUT, HARD_TIMEOUT = 60, 600

def dijkstra(adj, src):
    dist, prev = {src: 0}, {}
    heap = [(0, src)]
    while heap:
        d, u = heapq.heappop(heap)
        if d > dist[u]: continue
        for v in adj.get(u, {}):
            nd = d + 1
            if nd < dist.get(v, float('inf')):
                dist[v], prev[v] = nd, u
                heapq.heappush(heap, (nd, v))
    return dist, prev

def path_from_tree(prev, src, dst):
    if src == dst: return [src]
    if dst not in prev: return None
    path = [dst]
    while path[-1] != src:
        path.append(prev[path[-1]])
    return path[::-1]

def is_multicast(mac):
    return int(mac.split(':')[0], 16) & 1 == 1

class ShortestPathMesh(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.datapaths, self.adj, self.trunk_ports = {}, {}, {}
        self.hosts, self._trees = {}, {}
        cfg = "/tmp/leo_topology.json"
        if os.path.exists(cfg):
            with open(cfg) as f:
                c = json.load(f)
            self.rows, self.cols = c.get("rows", 4), c.get("cols", 5)
            self.logger.info("Loaded topology from Mininet: %dx%d",
                             self.rows, self.cols)
        else:
            self.rows, self.cols = 4, 5
        self._build_topology()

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
                    next_port[dpid] += 1; next_port[e] += 1
                    self.adj[dpid][e] = (ph, pt); self.adj[e][dpid] = (pt, ph)
                    self.trunk_ports[dpid].add(ph); self.trunk_ports[e].add(pt)
                if r + 1 < self.rows:
                    s = (r + 1) * self.cols + c + 1
                    ph, pt = next_port[dpid], next_port[s]
                    next_port[dpid] += 1; next_port[s] += 1
                    self.adj[dpid][s] = (ph, pt); self.adj[s][dpid] = (pt, ph)
                    self.trunk_ports[dpid].add(ph); self.trunk_ports[s].add(pt)
        self.logger.info("Topology: %d switches, %d ISLs",
                         len(self.adj), sum(len(v) for v in self.adj.values()) // 2)
    
    def _log_path(self, src_mac, dst_mac, path, src_loc, dst_loc):
        """Pretty-print the path with switch names, host endpoints, and hop count."""
        def sat_name(dpid):
            # Reverse of dpid = r*cols + c + 1
            idx = dpid - 1
            r, c = divmod(idx, self.cols)
            return f"satr{r}c{c}"

        hops = [sat_name(d) for d in path]
        self.logger.info(
            "ROUTE %s -> %s | switches: %s | hops=%d | from %s:%d to %s:%d",
            src_mac, dst_mac,
            " -> ".join(hops),
            len(path) - 1,
            sat_name(src_loc[0]), src_loc[1],
            sat_name(dst_loc[0]), dst_loc[1],
        )


    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _switch_features(self, ev):
        dp, ofp, parser = ev.msg.datapath, ev.msg.datapath.ofproto, ev.msg.datapath.ofproto_parser
        # Table-miss: send to controller, DO NOT flood
        inst = [parser.OFPInstructionActions(
            ofp.OFPIT_APPLY_ACTIONS,
            [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])]
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=0,
                                      match=parser.OFPMatch(), instructions=inst))

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change(self, ev):
        dp = ev.datapath
        if dp.id is None: return
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)
            for m, (d, _) in list(self.hosts.items()):
                if d == dp.id: del self.hosts[m]

    def _shortest_path(self, src, dst):
        if src not in self._trees:
            self._trees[src] = dijkstra(self.adj, src)
        return path_from_tree(self._trees[src][1], src, dst)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in(self, ev):
        msg = ev.msg; dp = msg.datapath; dpid = dp.id
        in_port = msg.match['in_port']
        eth = packet.Packet(msg.data).get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        src, dst = eth.src, eth.dst

        from_host = in_port not in self.trunk_ports.get(dpid, ())
        if from_host:
            self._learn_host(src, dpid, in_port)

        # Broadcast / multicast: deliver ONLY to host ports, one per switch
        if is_multicast(dst):
            for d, dp2 in self.datapaths.items():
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
        if is_multicast(mac): return
        if self.hosts.get(mac) == (dpid, port): return
        self.hosts[mac] = (dpid, port)
        self.logger.info("Host %s at %d:%d", mac, dpid, port)

    def _install_path(self, src_mac, dst_mac, src_loc, dst_loc):
        path = self._shortest_path(src_loc[0], dst_loc[0])
        if path is None: return
        self._log_path(src_mac, dst_mac, path, src_loc, dst_loc)
        hops = []; in_port = src_loc[1]
        for a, b in zip(path, path[1:]):
            out_port, next_in = self.adj[a][b]
            hops.append((a, in_port, out_port))
            in_port = next_in
        hops.append((path[-1], in_port, dst_loc[1]))
        for dpid, pin, pout in reversed(hops):
            dp = self.datapaths.get(dpid)
            if dp is None: return
            parser = dp.ofproto_parser
            match = parser.OFPMatch(in_port=pin, eth_src=src_mac, eth_dst=dst_mac)
            actions = [parser.OFPActionOutput(pout)]
            inst = [parser.OFPInstructionActions(dp.ofproto.OFPIT_APPLY_ACTIONS, actions)]
            dp.send_msg(parser.OFPFlowMod(
                datapath=dp, cookie=FLOW_COOKIE, priority=FLOW_PRIORITY,
                idle_timeout=IDLE_TIMEOUT, hard_timeout=HARD_TIMEOUT,
                match=match, instructions=inst))

    def _packet_out(self, dp, ports, data):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        actions = [parser.OFPActionOutput(p) for p in ports]
        dp.send_msg(parser.OFPPacketOut(
            datapath=dp, buffer_id=ofp.OFP_NO_BUFFER,
            in_port=ofp.OFPP_CONTROLLER, actions=actions, data=data))