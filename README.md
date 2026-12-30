Copy the entire block below and paste it straight into your `README.md` file in VS Code. Once you save and push it to GitHub, it will render with the exact headings, tables, and code blocks shown here (with `matrics_all.py` removed).

```markdown
# LEO Satellite SDN DDoS Mitigation

An experimental testbed for detecting and mitigating DDoS attacks in **Low Earth Orbit (LEO) satellite constellation networks** using **Software-Defined Networking (SDN)**. Built with **Ryu** (OpenFlow 1.3) and **Mininet**, this project simulates a 3×3 satellite grid topology and compares a `baseline` controller against two reactive mitigation strategies (`strategy1` and `strategy2`).

---

## Table of Contents

- [Project Structure](#project-structure)
- [Environment & Prerequisites](#environment--prerequisites)
- [Installation & Setup](#installation--setup)
- [Configuration & Environment Variables](#configuration--environment-variables)
- [How to Run (Step-by-Step)](#how-to-run-step-by-step)
- [Analyzing Results](#analyzing-results)
- [Troubleshooting](#troubleshooting)

---

## Project Structure

```text
leo-sdn-ddos-mitigation/
├── spr.py               # Ryu SDN controller (baseline, strategy1, strategy2 + live metrics)
├── grid_3x3.py          # Mininet 3x3 LEO satellite grid topology (OpenFlow 1.3)
├── legit_probe.py       # Standalone ICMP RTT and packet-loss probe for legitimate hosts
├── attack.sh            # Repeatable UDP flood launcher using hping3
├── compare_metrics.py   # Compares controller & probe CSVs into a side-by-side table
├── results/             # Archived CSV outputs (metrics_<mode>.csv, legit_probe_<mode>.csv)
└── README.md

```

| File | Purpose |
| --- | --- |
| `spr.py` | Ryu SDN controller implementing `baseline`, `strategy1`, and `strategy2`, plus periodic metrics logging to `/tmp/metrics_<mode>.csv`. |
| `grid_3x3.py` | Builds the 3×3 grid Mininet topology connecting Open vSwitch (OpenFlow 1.3) switches and hosts. |
| `legit_probe.py` | Run inside a legitimate Mininet host to measure ICMP RTT and packet loss (`/tmp/legit_probe_<mode>.csv`). |
| `attack.sh` | Launches a repeatable UDP flood (default port `80`) using `hping3` and records `/tmp/attack_start_ts` and `/tmp/attack_end_ts` for accurate TTD/TTM calculation. |
| `compare_metrics.py` | Consolidates controller metrics and probe CSVs from `results/` (falling back to `/tmp/`) into a side-by-side comparison table. |
| `results/` | Stores archived CSV outputs (`metrics_<mode>.csv` and `legit_probe_<mode>.csv`). |

---

## Environment & Prerequisites

* **OS:** Ubuntu Linux (tested inside `/home/toor/thesis`)
* **Python:** Python `3.9` (recommended inside a virtual environment, e.g., `/home/toor/ryu-env`)
* **SDN Controller:** Ryu (`ryu-manager`)
* **OpenFlow Protocol:** OpenFlow `1.3` (via Open vSwitch / `ovs-ofctl`)
* **Network Emulator:** Mininet (`mn`)
* **Traffic & Probe Tools:** `hping3`, `ping` (`iputils-ping`)

---

## Installation & Setup

1. **Clone the repository:**
```bash
git clone [https://github.com/raviharkhani02/leo-sdn-ddos-mitigation.git](https://github.com/raviharkhani02/leo-sdn-ddos-mitigation.git)
cd leo-sdn-ddos-mitigation

```


2. **Install system dependencies (Ubuntu):**
```bash
sudo apt update
sudo apt install -y mininet openvswitch-switch hping3 iputils-ping python3.9 python3.9-venv

```


3. **Create and activate a Python 3.9 virtual environment and install Ryu:**
```bash
python3.9 -m venv ~/ryu-env
source ~/ryu-env/bin/activate
pip install --upgrade pip
pip install ryu

```


*(To generate an exact `requirements.txt` from your working environment, run `pip freeze > requirements.txt` while activated.)*
4. **Make scripts executable (one-time):**
```bash
chmod +x legit_probe.py attack.sh

```



---

## Configuration & Environment Variables

`spr.py` is configured via environment variables when launching `ryu-manager`:

| Variable | Example Value | Description |
| --- | --- | --- |
| `SDN_MODE` | `baseline` | `strategy1` | `strategy2` | Selects the routing and DDoS mitigation strategy. |
| `LEGIT_MACS` | `"00:00:00:00:00:01"` | Comma-separated MAC addresses treated as legitimate hosts. |
| `PPS_THRESHOLD` | `200` | Per-flow packet-rate threshold (pps) for reactive detection. |
| `PORT_PPS_THRESHOLD` | `500` | Per-port packet-rate threshold (pps) for port-level mitigation. |
| `CONTROL_DELAY` | `0.025` | Simulated control-plane propagation delay (seconds). |

### Runtime Files (`/tmp/`)

During each experiment run, scripts write temporary logs to `/tmp/`:

* `/tmp/metrics_<mode>.csv` — controller polling metrics (2-second interval)
* `/tmp/legit_probe_<mode>.csv` — `timestamp,rtt_ms,loss_pct` from `legit_probe.py`
* `/tmp/attack_start_ts` / `/tmp/attack_end_ts` — exact flood start and end epoch timestamps

Default attack target port in `attack.sh`: **UDP port `80`**.

---

## How to Run (Step-by-Step)

You will typically use **two terminals** (plus Mininet CLI commands) to run a full experiment.

### 1. Clean up any previous Mininet state

```bash
sudo mn -c

```

### 2. Terminal 1 — Start the Ryu Controller (`spr.py`)

Activate your Python 3.9 virtual environment and launch `spr.py` with your chosen `SDN_MODE` (`baseline`, `strategy1`, or `strategy2`):

```bash
source ~/ryu-env/bin/activate
SDN_MODE=strategy1 \
LEGIT_MACS="00:00:00:00:00:01" \
PPS_THRESHOLD=200 \
PORT_PPS_THRESHOLD=500 \
CONTROL_DELAY=0.025 \
ryu-manager spr.py

```

### 3. Terminal 2 — Start the Mininet Topology (`grid_3x3.py`)

In a new terminal, launch the 3×3 topology with root privileges:

```bash
sudo python3.9 grid_3x3.py

```

*(If your setup invokes the topology via `mn --custom`, use the corresponding `sudo mn --custom grid_3x3.py ...` command.)*

### 4. Start the Legitimate Probe & DDoS Attack

Inside the Mininet CLI (`mininet>`), run the probe on the legitimate host and the attack script on the attacker host (replace `h1` and `h2` with your topology's host names if different):

* **Start the legitimate probe:**
```bash
mininet> h1 python3.9 legit_probe.py &

```


* **Launch the UDP flood attack:**
```bash
mininet> h2 bash attack.sh

```



### 5. Archive the Results

After the attack finishes, copy the generated CSVs from `/tmp/` into `results/` before starting the next mode:

```bash
cp /tmp/metrics_*.csv /tmp/legit_probe_*.csv results/

```

Repeat steps 1–5 for each mode: `baseline`, `strategy1`, and `strategy2`.

---

## Analyzing Results

Once you have run the modes and archived the CSVs in `results/` (or while they are still in `/tmp/`), generate a side-by-side comparison table:

```bash
python3.9 compare_metrics.py

```

---

## Troubleshooting

* **Stale switches or port conflicts:** Run `sudo mn -c` before restarting Mininet if a previous run exited unexpectedly.
* **Permission denied on scripts:** Run `chmod +x legit_probe.py attack.sh`.
* **Ryu / Python version errors:** Make sure your `ryu-env` virtual environment (Python 3.9) is activated before calling `ryu-manager`.
* **No CSVs found in `results/`:** `compare_metrics.py` automatically falls back to `/tmp/`, so check that `/tmp/metrics_<mode>.csv` and `/tmp/legit_probe_<mode>.csv` exist after your run.
* **OpenFlow version mismatch:** Verify your Open vSwitch bridges are using OpenFlow 1.3 (`ovs-vsctl show` and `ovs-ofctl -O OpenFlow13 dump-flows <switch>`).

```

To preview how it will look on GitHub right inside VS Code before pushing, press **`Ctrl+Shift+V`** (or click the preview icon in the top-right corner of the editor tab).

```