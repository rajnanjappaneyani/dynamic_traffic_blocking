# Dynamic Host Blocking System (DHBS)
**UE24CS252B – Computer Networks | SDN Mininet Project 18**

> Dynamically detect and block suspicious hosts using OpenFlow flow rules installed by a Ryu SDN controller — no manual intervention required.

---

## Problem Statement

In traditional networks, blocking a misbehaving host requires manual ACL updates across every device. In an SDN-based architecture, the controller has a global view and can **automatically detect traffic anomalies and push DROP flow rules** to the switch in real time.

This project implements:
- A **learning switch** (MAC table, proactive flow installation)
- A **traffic monitor** that counts packets per host per time window
- **Automatic blocking** via OpenFlow DROP rules when a threshold is exceeded
- **Auto-unblock** after a configurable duration
- **Event logging** for audit and analysis

---

## Architecture

```
  h1 (10.0.0.1) ─┐
  h2 (10.0.0.2) ─┤──── s1 (OVS / OpenFlow 1.3) ──── Ryu Controller
  h3 (10.0.0.3) ─┘                                   dynamic_blocker.py
```

### Flow Priority Scheme

| Priority | Match | Action | Purpose |
|----------|-------|--------|---------|
| 0 | * (table-miss) | → Controller | Send unknowns to Ryu |
| 1 | src_ip + dst_ip | → Output port | Normal forwarding |
| 100 | src_ip = attacker | DROP | Block suspicious host |

---

## Setup & Execution

### Prerequisites
```bash
sudo apt install mininet openvswitch-switch -y
pip install ryu
```

### Step 1 – Start the Ryu controller
```bash
ryu-manager dynamic_blocker.py
```

### Step 2 – Start the Mininet topology (new terminal)
```bash
sudo python3 topology.py
```

### Step 3 – Run test scenarios inside Mininet CLI
```
mininet> py exec(open('test_scenarios.py').read())
mininet> py scenario_normal(net)    # Scenario 1: normal traffic
mininet> py scenario_attack(net)    # Scenario 2: flood + auto-block
```

### Useful CLI commands
```
mininet> pingall                            # connectivity check
mininet> s1 ovs-ofctl dump-flows s1 -O OpenFlow13   # view flow table
mininet> sh cat /tmp/dhbs_events.log        # view event log
mininet> h3 ping -f h1                     # manual flood test
mininet> iperf h1 h2                       # throughput test
```

---

## Configuration Parameters

Edit `dynamic_blocker.py`:

| Parameter | Default | Description |
|-----------|---------|-------------|
| `PACKET_RATE_THRESHOLD` | 50 | Packets per window to trigger block |
| `TIME_WINDOW` | 10 s | Window size for rate measurement |
| `BLOCK_DURATION` | 60 s | Auto-unblock after this many seconds (0 = permanent) |

---

## Expected Output

### Scenario 1 – Normal Traffic
```
[PASS] h1 can reach h2 – normal traffic not blocked ✓
[PASS] h1 ↔ h2 unaffected ✓
```

### Scenario 2 – Attack + Block
```
[OK]   h3 → h1 reachable before attack
       h3 floods h1 with 50+ pkts/10s ...
[PASS] DROP flow for h3 (10.0.0.3) installed ✓
[PASS] h3 is blocked – no packets reach h1 ✓
[PASS] h1 ↔ h2 unaffected – only attacker blocked ✓
```

### Event Log sample (`/tmp/dhbs_events.log`)
```
[2025-01-15 10:00:01] === Dynamic Host Blocking System started ===
[2025-01-15 10:00:01] Threshold: 50 pkts/10s | Block duration: 60s
[2025-01-15 10:00:04] Switch 1 connected – table-miss flow installed
[2025-01-15 10:00:45] [BLOCKED] IP=10.0.0.3 on switch=1 | rate=53 pkts/10s | duration=60s
[2025-01-15 10:01:45] [UNBLOCKED] IP=10.0.0.3 on switch=1 – block expired
```

---

## Validation

| Check | Method | Expected |
|-------|--------|---------|
| Normal connectivity | `pingall` | 0% packet loss |
| Flow rule installed | `ovs-ofctl dump-flows` | Priority-100 DROP rule present |
| Attacker blocked | `ping -c 3 h1` from h3 | 100% packet loss |
| Collateral-free | `ping -c 3 h2` from h1 | 0% packet loss |
| Throughput | `iperf h1 h2` | ~10 Mbps (link limit) |
| Auto-unblock | Wait 60s, retry | h3 reachable again |

---

## SDN Concepts Demonstrated

- **Reactive flow installation** via `packet_in` events
- **Proactive DROP rules** with configurable timeout (idle/hard)
- **Flow priority** to ensure block rules override forwarding rules
- **OpenFlow 1.3** match fields: `eth_type`, `ipv4_src`, `in_port`
- **Controller-plane separation** — all intelligence in Ryu, switch is dumb
- **Traffic monitoring** without dedicated hardware (software-defined)

---

## Demo Walkthrough

The screenshots below document a complete live demonstration of the Dynamic Host Blocking System running on Mininet with a Ryu SDN controller.

---

### Terminal Setup (Screenshots 1 – 4)

Four terminal windows are opened at the start of the demo. Each serves a distinct role:

| Terminal | Role |
|----------|------|
| **Terminal 1** | Runs the Ryu SDN controller (`ryu-manager dynamic_blocker.py`) |
| **Terminal 2** | Mininet CLI — used to issue host commands (ping, iperf, flood) |
| **Terminal 3** | Monitors the event log (`/tmp/dhbs_events.log`) in real time |
| **Terminal 4** | Shows `ovs-ofctl dump-flows s1` output — the live OpenFlow flow table |

**Screenshot 1 — Terminal 1: Ryu Controller Started**

![Terminal 1 – Ryu controller initialised](screenshots/01_terminal1_init.png)

The Ryu SDN controller is launched with `ryu-manager dynamic_blocker.py`. It listens for OpenFlow connections from the switch and logs its startup configuration (packet-rate threshold, time window, and block duration).

---

**Screenshot 2 — Terminal 2: Mininet CLI Ready**

![Terminal 2 – Mininet topology and CLI ready](screenshots/02_terminal2_init.png)

The Mininet topology (`topology.py`) is started. The three hosts (h1, h2, h3) and the Open vSwitch (s1) are created. The CLI prompt `mininet>` confirms the network is up and connected to the Ryu controller.

---

**Screenshot 3 — Terminal 3: Event Log Monitor**

![Terminal 3 – Event log tail running](screenshots/03_terminal3_init.png)

A `tail -f /tmp/dhbs_events.log` command is running to stream controller events live. The log shows the system startup banner, configured parameters, and the switch connection event ("Switch 1 connected – table-miss flow installed").

---

**Screenshot 4 — Terminal 4: Initial Flow Table**

![Terminal 4 – Initial OVS flow table](screenshots/04_terminal4_init.png)

The OpenFlow flow table on switch s1 is displayed using `ovs-ofctl dump-flows s1 -O OpenFlow13`. At this point only the **table-miss** flow (priority 0, send to controller) exists — no forwarding or blocking rules have been installed yet.

---

### Screenshot 5 — `pingall`: Baseline Connectivity Check

![Pingall – all hosts reachable](screenshots/05_pingall.png)

Running `pingall` inside the Mininet CLI verifies that all three hosts can reach each other before any attack occurs:
- h1 → h2 ✓, h1 → h3 ✓
- h2 → h1 ✓, h2 → h3 ✓
- h3 → h1 ✓, h3 → h2 ✓

**0% packet loss** across all pairs confirms the topology is healthy and the learning switch is forwarding correctly.

---

### Screenshot 6 — `h3 ping -f h1`: Flood Attack Initiated (Terminal 2)

![Terminal 2 – h3 floods h1 with ping -f](screenshots/06_h3_ping_flood_h1.png)

The command `h3 ping -f h1` is issued in Terminal 2. The `-f` (flood) flag sends ICMP Echo Requests as fast as possible — far exceeding the configured threshold of **50 packets per 10-second window**. The `.` characters in the output represent each packet sent; their rapid accumulation visually shows the flood rate.

This is the simulated **DoS/attack scenario** that the system is designed to detect and mitigate.

---

### Screenshot 7 — Block Detected (Terminal 4)

![Terminal 4 – DROP flow rule installed for h3](screenshots/07_block_detected_terminal4.png)

Within seconds of the flood starting, the Ryu controller detects that h3's packet rate has exceeded the threshold. It pushes a **priority-100 DROP flow rule** to the switch:

```
priority=100, ip, nw_src=10.0.0.3 → actions=drop
```

This rule is visible in Terminal 4's `ovs-ofctl dump-flows` output. Because it has higher priority than the normal forwarding rule (priority 1), **all packets from h3 are silently dropped at the switch** — no traffic reaches h1 at all.

The event log in Terminal 3 simultaneously shows:
```
[BLOCKED] IP=10.0.0.3 on switch=1 | rate=XX pkts/10s | duration=60s
```

---

### Screenshot 8 — `h3 ping -c 3 h1`: 100% Packet Loss (Terminal 2)

![Terminal 2 – h3 ping h1 shows 100% packet loss](screenshots/08_h3_ping_100pct_loss.png)

After the block is in place, the flood is stopped and `h3 ping -c 3 h1` is run to confirm the block is effective. All 3 packets are dropped — **100% packet loss** — proving that:
- The DROP flow rule is correctly installed and active.
- h3 (the attacker / `10.0.0.3`) is fully isolated from h1.

---

### Screenshot 9 — `h1 ping -c 3 h2`: 0% Packet Loss (Collateral-Free)

![Terminal 2 – h1 ping h2 shows 0% packet loss](screenshots/09_h1_ping_h2_0pct_loss.png)

A critical property of the system is **surgical blocking** — only the attacker is blocked, not the entire network. Running `h1 ping -c 3 h2` confirms that legitimate traffic between h1 and h2 is completely unaffected:
- All 3 packets succeed — **0% packet loss**.
- The DROP rule matches only `nw_src=10.0.0.3`, leaving all other flows untouched.

---

### Screenshot 10 — `iperf` Throughput Test: 6.22 Mbits/s

![Terminal 2 – iperf throughput between h1 and h2](screenshots/10_iperf_throughput.png)

A TCP throughput test is performed between h1 (client) and h2 (server) to confirm that the SDN controller overhead does not degrade network performance for legitimate traffic:

```bash
h2 iperf -s &
h1 iperf -c 10.0.0.2 -t 5
```

**Result: ~6.22 Mbits/s** — a realistic throughput figure for a Mininet virtual network running on a single machine. This confirms the system adds negligible overhead to normal data-plane forwarding.

---

## References

1. Ryu SDN Framework – https://ryu.readthedocs.io/
2. OpenFlow 1.3 Specification – https://opennetworking.org/
3. Mininet Walkthrough – https://mininet.org/walkthrough/
4. OVS OpenFlow Tutorial – https://github.com/openvswitch/ovs/blob/main/Documentation/tutorials/openflow-1.23.rst
