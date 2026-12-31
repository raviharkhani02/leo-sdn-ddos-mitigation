
# LEO Satellite SDN DDoS Mitigation

An experimental testbed for detecting and mitigating DDoS attacks in Low Earth Orbit (LEO) satellite constellation networks using Software-Defined Networking (SDN). Built with **Ryu** (OpenFlow 1.3) and **Mininet**, this project simulates a scalable satellite grid topology (default 3×3, expandable up to 100+ nodes) and compares a `baseline` controller against two reactive mitigation strategies (`strategy1` and `strategy2`).

---

## Table of Contents

1. [Project Structure](#project-structure)
2. [Environment & Prerequisites](#environment--prerequisites)
3. [Installation & Setup](#installation--setup)
4. [Configuration & Environment Variables](#configuration--environment-variables)
5. [How to Run (Step-by-Step)](#how-to-run-step-by-step)
6. [Analyzing Results](#analyzing-results)
7. [Troubleshooting](#troubleshooting)

---

## Project Structure

```
leo-sdn-ddos-mitigation/
├── spr.py               # Ryu SDN controller (baseline, strategy1, strategy2 + live metrics) — FULLY WORKING
├── my_controller.py     # Partial/half-working strategy draft — NOT used for experiments
├── grid_3x3.py          # Mininet satellite grid topology (OpenFlow 1.3, dynamic --rows/--cols)
├── legit_probe.py       # Standalone ICMP RTT and packet-loss probe for legitimate hosts
├── attack.sh            # Repeatable UDP flood launcher using hping3
├── compare_metrics.py   # Compares controller & probe CSVs into a side-by-side table
├── results/             # Archived CSV outputs (metrics_<mode>.csv, legit_probe_<mode>.csv)
└── README.md
```

| File | Purpose |
| :--- | :--- |
| `spr.py` | **Fully working** Ryu SDN controller implementing `baseline`, `strategy1`, and `strategy2`, plus periodic metrics logging to `/tmp/metrics_<mode>.csv`. **Use this file for all experiments.** |
| `my_controller.py` | **Partial/half-working** strategy draft kept for reference only. **Do not use this file** — it is incomplete and not used in the experimental workflow. |
| `grid_3x3.py` | Builds the Mininet grid topology connecting Open vSwitch (OpenFlow 1.3) switches and hosts. Supports dynamic dimensions via `--rows` and `--cols`. |
| `legit_probe.py` | Run inside a legitimate Mininet host to measure ICMP RTT and packet loss (`/tmp/legit_probe_<mode>.csv`). |
| `attack.sh` | Launches a repeatable UDP flood (default port 80) using `hping3` and records `/tmp/attack_start_ts` and `/tmp/attack_end_ts` for accurate TTD/TTM calculation. |
| `compare_metrics.py` | Consolidates controller metrics and probe CSVs from `results/` (falling back to `/tmp/`) into a side-by-side comparison table. |
| `results/` | Stores archived CSV outputs (`metrics_<mode>.csv` and `legit_probe_<mode>.csv`). |

> **Important:** `my_controller.py` is a **half-working draft** of a mitigation strategy. It is **not** used in any experiment. The fully working controller is **`spr.py`** — always launch `ryu-manager spr.py` as shown in the steps below.

---

## Environment & Prerequisites

- **OS:** Ubuntu Linux (tested inside `/home/toor/thesis`)
- **Python:** Python 3.9 (recommended inside a virtual environment, e.g., `/home/toor/ryu-env`)
- **SDN Controller:** Ryu (`ryu-manager`)
- **OpenFlow Protocol:** OpenFlow 1.3 (via Open vSwitch / `ovs-ofctl`)
- **Network Emulator:** Mininet (`mn`)
- **Traffic & Probe Tools:** `hping3`, `ping` (iputils-ping)

> **Tip:** To generate an exact `requirements.txt` from your working environment, run:
> ```bash
> source ~/ryu-env/bin/activate
> pip freeze > requirements.txt
> ```

---

## Installation & Setup

### 1. Clone the repository

```bash
git clone https://github.com/raviharkhani02/leo-sdn-ddos-mitigation.git
cd leo-sdn-ddos-mitigation
```

### 2. Install system dependencies (Ubuntu)

```bash
sudo apt update
sudo apt install -y mininet openvswitch-switch hping3 iputils-ping python3.9 python3.9-venv
```

### 3. Create and activate a Python 3.9 virtual environment and install Ryu

```bash
python3.9 -m venv ~/ryu-env
source ~/ryu-env/bin/activate
pip install --upgrade pip
pip install ryu
```

### 4. Make scripts executable (one-time)

```bash
chmod +x legit_probe.py attack.sh
```

---

## Configuration & Environment Variables

`spr.py` is configured via environment variables when launching `ryu-manager`:

| Variable | Example Value | Description |
| :--- | :--- | :--- |
| `SDN_MODE` | `baseline` \| `strategy1` \| `strategy2` | Selects routing/mitigation strategy. |
| `LEGIT_MACS` | `"00:00:00:00:00:01"` | Comma-separated MAC addresses treated as legitimate hosts. |
| `PPS_THRESHOLD` | `200` | Per-flow packet-rate threshold (pps) for reactive detection. |
| `PORT_PPS_THRESHOLD` | `500` | Per-port packet-rate threshold (pps) for port-level mitigation. |
| `CONTROL_DELAY` | `0.025` | Simulated control-plane propagation delay (seconds). |

### Runtime Files (`/tmp/`)

During each experiment run, scripts write temporary logs to `/tmp/`:

- `/tmp/metrics_<mode>.csv` — controller polling metrics (2-second interval)
- `/tmp/legit_probe_<mode>.csv` — `timestamp,rtt_ms,loss_pct` from `legit_probe.py`
- `/tmp/attack_start_ts` / `/tmp/attack_end_ts` — exact flood start and end epoch timestamps

**Default attack target port in `attack.sh`:** UDP port `80`.

---

## How to Run (Step-by-Step)

You will typically use **two terminals** (plus Mininet CLI commands) to run a full experiment. Repeat the following steps for each mode by replacing `<mode>` with `baseline`, `strategy1`, or `strategy2`.

### 1. Clean up any previous Mininet state

```bash
sudo mn -c
```

### 2. Terminal 1 — Start the Ryu Controller (`spr.py`)

Activate your Python 3.9 virtual environment and launch `spr.py` with your chosen `SDN_MODE`:

```bash
source ~/ryu-env/bin/activate
cd ~/leo-sdn-ddos-mitigation

# Clear stale run artifacts
rm -f /tmp/attack_start_ts /tmp/attack_end_ts /tmp/legit_probe_<mode>.csv

SDN_MODE=<mode> \
LEGIT_MACS="00:00:00:00:00:01" \
PPS_THRESHOLD=200 \
PORT_PPS_THRESHOLD=500 \
CONTROL_DELAY=0.025 \
ryu-manager spr.py
```

### 3. Terminal 2 — Start the Mininet Topology (`grid_3x3.py`)

In a new terminal, launch the topology with root privileges. The topology script supports dynamic grid dimensions via `--rows` and `--cols` arguments, so you can scale beyond the default 3×3 layout — up to 40, 50, 80, or even 100 satellites (e.g., `--rows 10 --cols 10` for a 100-node grid).

```bash
# Default 3×3 grid
sudo python3.9 grid_3x3.py

# Custom grid dimensions (examples)
sudo python3.9 grid_3x3.py --rows 5 --cols 5      # 25 satellites
sudo python3.9 grid_3x3.py --rows 10 --cols 10    # 100 satellites
sudo python3.9 grid_3x3.py --rows 8 --cols 10     # 80 satellites
```

> **Note:** Larger grids require more CPU and memory. For grids above ~50 nodes, consider reducing the controller polling interval or running on a machine with sufficient resources. Host naming follows the grid layout (e.g., `h1`–`hN`), so adjust the `h1`/`h2` references in the probe and attack commands accordingly if your target host changes.

### 4. Run the Legitimate Probe & DDoS Attack (inside `mininet>`)

Start the RTT/loss probe **before** the flood so baseline latency is captured:

```bash
mininet> h1 python3.9 legit_probe.py --target 10.0.0.9 --mode <mode> --interval 0.5 &
```

> **Note:** `--mode` must match `SDN_MODE` exactly, and use `/home/toor/...` instead of `~` because Mininet runs as `root`.

Wait ~5 seconds, then launch the standardized UDP flood from the attacker host (`h2`):

```bash
mininet> h2 bash attack.sh 10.0.0.9 30 1000
```

* `10.0.0.9` — target host IP (`h9`)
* `30` — flood duration in seconds
* `1000` — inter-packet interval in microseconds (~1,000 pkt/s)

When the flood finishes, stop the probe and exit Mininet:

```bash
mininet> sh pkill -f legit_probe.py
mininet> exit
```

### 5. Clean Up & Flush Controller Metrics

```bash
sudo mn -c
```

Press `Ctrl+C` in **Terminal 1** so `spr.py` flushes `/tmp/metrics_<mode>.csv`.

### 6. Archive Results & Generate Comparison Table

```bash
cp -f /tmp/metrics_*.csv /tmp/legit_probe_*.csv ~/leo-sdn-ddos-mitigation/results/ 2>/dev/null
python3 ~/leo-sdn-ddos-mitigation/compare_metrics.py
```

---

## Analyzing Results

Once you have run the modes and archived the CSVs in `results/` (or while they are still in `/tmp/`), generate a side-by-side comparison table:

```bash
python3.9 compare_metrics.py
```

The script consolidates controller metrics and probe CSVs from `results/` (with automatic fallback to `/tmp/`) into a side-by-side comparison table.

---

## Troubleshooting

| Issue | Solution |
| :--- | :--- |
| **Stale switches or port conflicts** | Run `sudo mn -c` before restarting Mininet if a previous run exited unexpectedly. |
| **Permission denied on scripts** | Run `chmod +x legit_probe.py attack.sh`. |
| **Ryu / Python version errors** | Make sure your `ryu-env` virtual environment (Python 3.9) is activated before calling `ryu-manager`. |
| **No CSVs found in `results/`** | `compare_metrics.py` automatically falls back to `/tmp/`, so check that `/tmp/metrics_<mode>.csv` and `/tmp/legit_probe_<mode>.csv` exist after your run. |
| **OpenFlow version mismatch** | Verify your Open vSwitch bridges are using OpenFlow 1.3 (`ovs-vsctl show` and `ovs-ofctl -O OpenFlow13 dump-flows <switch>`). |
| **Probe not found inside Mininet** | Use absolute paths like `/home/toor/thesis/legit_probe.py` instead of `~`, because Mininet runs as `root`. |
| **Attack script not writing timestamps** | Ensure `attack.sh` is executable and that `/tmp/` is writable. |
| **Grid scaling issues** | Start with smaller grids (e.g., 5×5) before scaling to 10×10; monitor memory/CPU with `htop`. |
| **Wrong controller file** | If you accidentally ran `my_controller.py`, stop it and use `spr.py` instead — `my_controller.py` is an incomplete draft and will not produce valid metrics. |

---

## Quick Reference: One-Liner for Version Check

To confirm your environment before committing, run:

```bash
python3 --version && mn --version && ryu-manager --version && lsb_release -ds
```

---

## License

This project is provided for academic and research purposes on collaboration with Romars comapny. Feel free to use and adapt it with attribution.