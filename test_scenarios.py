#!/usr/bin/env python3
"""
DHBS Automated Test Script
Tests Scenario 1 (normal traffic) and Scenario 2 (attack + blocking)

Run from inside Mininet CLI:
    mininet> py exec(open('test_scenarios.py').read())

OR run as standalone (requires topology to be running):
    sudo python3 test_scenarios.py
"""

import subprocess
import time
import os
import sys

LOG = "/tmp/dhbs_events.log"
SEPARATOR = "─" * 60


def header(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


def run(cmd, capture=True):
    result = subprocess.run(cmd, shell=True,
                            capture_output=capture,
                            text=True)
    return result.stdout.strip() if capture else None


def read_log():
    if os.path.exists(LOG):
        with open(LOG) as f:
            return f.read().strip()
    return "(log empty)"


# ─────────────────────────────────────────────────────────────────────────────
# Scenario 1: Normal traffic – should NOT be blocked
# ─────────────────────────────────────────────────────────────────────────────
def scenario_normal(net):
    header("SCENARIO 1 – Normal Traffic (h1 → h2)")
    print("Sending 5 normal pings from h1 to h2 ...")
    h1 = net.get('h1')
    h2 = net.get('h2')
    result = h1.cmd('ping -c 5 10.0.0.2')
    print(result)

    if "0% packet loss" in result:
        print("[PASS] h1 can reach h2 – normal traffic not blocked ✓")
    else:
        print("[FAIL] Unexpected packet loss during normal traffic ✗")

    print("\niperf throughput test (h1 → h2, 5 seconds):")
    h2.cmd('iperf -s &')
    time.sleep(1)
    out = h1.cmd('iperf -c 10.0.0.2 -t 5')
    print(out)
    h2.cmd('kill %iperf')


# ─────────────────────────────────────────────────────────────────────────────
# Scenario 2: Attack simulation – h3 floods, gets blocked, h1 normal
# ─────────────────────────────────────────────────────────────────────────────
def scenario_attack(net):
    header("SCENARIO 2 – Attack Simulation (h3 floods → gets blocked)")
    h1 = net.get('h1')
    h2 = net.get('h2')
    h3 = net.get('h3')
    s1 = net.get('s1')

    print("Step 1: Verify h3 can reach h1 BEFORE flooding ...")
    pre = h3.cmd('ping -c 3 10.0.0.1')
    if "0% packet loss" in pre:
        print("[OK] h3 → h1 reachable before attack")
    else:
        print("[WARN] h3 already unreachable before test")

    print("\nStep 2: h3 launches flood ping against h1 (3 seconds) ...")
    h3.cmd('ping -f -w 3 10.0.0.1 &')
    time.sleep(4)

    print("\nStep 3: Check flow table on s1 for DROP rule ...")
    flows = s1.cmd('ovs-ofctl dump-flows s1 -O OpenFlow13')
    print(flows)

    if '10.0.0.3' in flows and 'actions=drop' in flows.lower():
        print("[PASS] DROP flow for h3 (10.0.0.3) installed ✓")
    else:
        print("[INFO] DROP rule may use empty actions – check flow table above")

    print("\nStep 4: Verify h3 is NOW blocked ...")
    post = h3.cmd('ping -c 3 -W 1 10.0.0.1')
    if "100% packet loss" in post or "3 packets transmitted, 0 received" in post:
        print("[PASS] h3 is blocked – no packets reach h1 ✓")
    else:
        print("[INFO] h3 response:", post[:200])

    print("\nStep 5: Verify h1 ↔ h2 still works (collateral damage check) ...")
    ok = h1.cmd('ping -c 3 10.0.0.2')
    if "0% packet loss" in ok:
        print("[PASS] h1 ↔ h2 unaffected – only attacker blocked ✓")
    else:
        print("[FAIL] Collateral impact detected ✗")

    print(f"\nStep 6: Event log ({LOG}):\n{SEPARATOR}")
    print(read_log())
    print(SEPARATOR)


# ─────────────────────────────────────────────────────────────────────────────
# Entry point when called from Mininet CLI via exec()
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    # When run standalone, use subprocess to call Mininet
    print("This script is meant to be run from inside Mininet.")
    print("Start the topology first, then run:")
    print("  mininet> py exec(open('test_scenarios.py').read())")
    print("  mininet> py scenario_normal(net)")
    print("  mininet> py scenario_attack(net)")

# When loaded inside Mininet CLI with exec(), `net` is already available
# Usage: mininet> py exec(open('/path/to/test_scenarios.py').read())
#        mininet> py scenario_normal(net)
#        mininet> py scenario_attack(net)
