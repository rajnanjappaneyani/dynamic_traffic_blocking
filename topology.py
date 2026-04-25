#!/usr/bin/env python3
"""
Dynamic Host Blocking System – Mininet Topology
UE24CS252B - Computer Networks | Project 18

Topology:
    h1 (normal)  ─┐
    h2 (normal)  ─┤── s1 ── Ryu Controller (port 6633)
    h3 (attacker)─┘

Run:
    # Terminal 1 – start Ryu controller
    ryu-manager dynamic_blocker.py

    # Terminal 2 – start topology
    sudo python3 topology.py
"""

from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info
from mininet.link import TCLink


def build_network():
    setLogLevel('info')

    net = Mininet(
        controller=RemoteController,
        switch=OVSSwitch,
        link=TCLink,
        autoSetMacs=True
    )

    info("*** Adding Ryu remote controller\n")
    c0 = net.addController('c0',
                            controller=RemoteController,
                            ip='127.0.0.1',
                            port=6633)

    info("*** Adding switch\n")
    s1 = net.addSwitch('s1', protocols='OpenFlow13')

    info("*** Adding hosts\n")
    h1 = net.addHost('h1', ip='10.0.0.1/24')   # Normal host
    h2 = net.addHost('h2', ip='10.0.0.2/24')   # Normal host
    h3 = net.addHost('h3', ip='10.0.0.3/24')   # Simulated attacker

    info("*** Creating links\n")
    # Bandwidth limited to 10 Mbps, 2ms delay for realism
    net.addLink(h1, s1, bw=10, delay='2ms')
    net.addLink(h2, s1, bw=10, delay='2ms')
    net.addLink(h3, s1, bw=10, delay='2ms')

    info("*** Starting network\n")
    net.build()
    c0.start()
    s1.start([c0])

    info("\n" + "="*60 + "\n")
    info("  Dynamic Host Blocking System – Network Ready\n")
    info("="*60 + "\n")
    info("  Hosts:\n")
    info("    h1 = 10.0.0.1  (normal user)\n")
    info("    h2 = 10.0.0.2  (normal user)\n")
    info("    h3 = 10.0.0.3  (simulated attacker)\n")
    info("\n  Quick test commands:\n")
    info("    mininet> h1 ping -c 3 h2          # normal ping\n")
    info("    mininet> h3 ping -f h1             # flood ping (triggers block)\n")
    info("    mininet> sh cat /tmp/dhbs_events.log  # view event log\n")
    info("    mininet> s1 ovs-ofctl dump-flows s1   # view flow table\n")
    info("="*60 + "\n\n")

    CLI(net)

    info("*** Stopping network\n")
    net.stop()


if __name__ == '__main__':
    build_network()
