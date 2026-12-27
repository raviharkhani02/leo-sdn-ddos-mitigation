from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import OVSKernelSwitch, RemoteController
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel
import argparse
import json


class ScaledLeoTopo(Topo):
    """
    Dynamically scalable LEO constellation grid.
    Generates a rows x cols grid of satellite switches.
    """
    def build(self, rows, cols, isl_bw=30, isl_delay="15ms", congested_bw=5, attach_hosts=True, congested_links=None):
        sat_switches = {}
        
        # 1. Create Satellite Switches and Hosts
        idx = 1
        for r in range(rows):
            for c in range(cols):
                name = f"r{r}c{c}"
                # Assign a unique DPID (formatted as 16-hex-digit string)
                dpid = f"{idx:016x}"
                
                sw = self.addSwitch(
                    f"sat{name}",
                    dpid=dpid,
                    protocols="OpenFlow13",
                )
                sat_switches[(r, c)] = sw

                if attach_hosts:
                    h = self.addHost(f"h{name}", ip=f"10.0.0.{idx}/24")
                    self.addLink(h, sw, bw=100, delay="2ms")
                
                idx += 1

        # 2. Create ISL Links dynamically (Grid connections)
        # We only connect East and South to avoid duplicate undirected links
        for r in range(rows):
            for c in range(cols):
                current_name = f"r{r}c{c}"
                current_sw = sat_switches[(r, c)]
                
                # Connect to East neighbor (Right)
                if c + 1 < cols:
                    east_name = f"r{r}c{c+1}"
                    east_sw = sat_switches[(r, c + 1)]
                    self._add_isl(current_sw, east_sw, current_name, east_name, isl_bw, isl_delay, congested_bw, congested_links)
                
                # Connect to South neighbor (Down)
                if r + 1 < rows:
                    south_name = f"r{r+1}c{c}"
                    south_sw = sat_switches[(r + 1, c)]
                    self._add_isl(current_sw, south_sw, current_name, south_name, isl_bw, isl_delay, congested_bw, congested_links)

    def _add_isl(self, sw1, sw2, name1, name2, default_bw, default_delay, congested_bw, congested_links):
        """Helper function to add links and check if they should be congested."""
        # Create a unique pair key (sorted so r0c1-r0c2 is same as r0c2-r0c1)
        pair_key = "-".join(sorted([name1, name2]))
        
        # Check if this specific link is defined as congested
        if congested_links and pair_key in congested_links:
            bw = congested_links[pair_key]
        else:
            bw = default_bw
            
        self.addLink(sw1, sw2, cls=TCLink, bw=bw, delay=default_delay)

import argparse

def run():
    parser = argparse.ArgumentParser(description="Dynamic LEO Constellation Mininet Topology")
    parser.add_argument("--rows", type=int, default=3, help="Number of rows (orbital planes)")
    parser.add_argument("--cols", type=int, default=4, help="Number of satellites per plane")
    parser.add_argument("--bw", type=int, default=30, help="Default ISL bandwidth in Mbps")
    parser.add_argument("--delay", type=str, default="15ms", help="ISL delay")
    args = parser.parse_args()

    # --- NEW: Handshake with Ryu ---
    # Save the topology dimensions so Ryu knows exactly what to build
    topology_info = {"rows": args.rows, "cols": args.cols}
    with open("/tmp/leo_topology.json", "w") as f:
        json.dump(topology_info, f)
    print(f"\n*** Saved handshake file: /tmp/leo_topology.json ({args.rows}x{args.cols})")
    # -------------------------------

    CONGESTED_LINKS = {
        "r0c1-r0c2": 5,
    }

    topo = ScaledLeoTopo(
        rows=args.rows,
        cols=args.cols,
        isl_bw=args.bw,
        isl_delay=args.delay,
        congested_bw=5,
        attach_hosts=True,
        congested_links=CONGESTED_LINKS,
    )

    net = Mininet(
        topo=topo,
        switch=OVSKernelSwitch,
        link=TCLink,
        controller=lambda name: RemoteController(name, ip="127.0.0.1", port=6653),
    )
    net.start()
    # After net.start()
    links_info = []
    for link in net.links:
        links_info.append({
            "src": link.intf1.node.name,
            "src_port": link.intf1.name,
            "dst": link.intf2.node.name,
            "dst_port": link.intf2.name
        })
    with open("/tmp/leo_links.json", "w") as f:
        json.dump(links_info, f)


    print(f"\n*** Topology started: {args.rows} rows x {args.cols} cols = {args.rows * args.cols} satellites")
    print(f"*** Total ISL links: {args.rows * (args.cols - 1) + args.cols * (args.rows - 1)}")
    print("*** Switches: satr0c0, satr0c1, ... Hosts: hr0c0, hr0c1, ...\n")
    CLI(net)
    net.stop()

if __name__ == "__main__":
    setLogLevel("info")
    run()