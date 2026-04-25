"""
Dynamic Host Blocking System - SDN Controller
UE24CS252B - Computer Networks
Project 18: Dynamically block hosts based on traffic behavior

Controller: Ryu
Protocol: OpenFlow 1.3
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp
from ryu.lib import hub
import time
import json
import os

# ─── Thresholds ──────────────────────────────────────────────────────────────
PACKET_RATE_THRESHOLD = 50   # packets per 10-second window → suspicious
TIME_WINDOW          = 10    # seconds
BLOCK_DURATION       = 60    # seconds before auto-unblock (0 = permanent)
LOG_FILE             = "/tmp/dhbs_events.log"

# ─── Logging helper ──────────────────────────────────────────────────────────
def log_event(msg):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

# ─── Controller ──────────────────────────────────────────────────────────────
class DynamicBlocker(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        # mac_to_port[dpid][mac] = port
        self.mac_to_port = {}

        # packet counters per host per time window
        # traffic[dpid][src_ip] = {'count': N, 'window_start': T}
        self.traffic = {}

        # blocked IPs per datapath
        # blocked[dpid][src_ip] = block_timestamp
        self.blocked = {}

        # open / clear log
        open(LOG_FILE, "w").close()
        log_event("=== Dynamic Host Blocking System started ===")
        log_event(f"Threshold: {PACKET_RATE_THRESHOLD} pkts/{TIME_WINDOW}s | "
                  f"Block duration: {BLOCK_DURATION}s")

        # background thread: auto-unblock expired entries
        self.monitor_thread = hub.spawn(self._auto_unblock_loop)

    # ── Handshake ────────────────────────────────────────────────────────────
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp   = ev.msg.datapath
        ofp  = dp.ofproto
        parser = dp.ofproto_parser

        # Table-miss: send everything to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER,
                                          ofp.OFPCML_NO_BUFFER)]
        self._add_flow(dp, 0, match, actions)
        log_event(f"Switch {dp.id} connected – table-miss flow installed")

        self.traffic[dp.id] = {}
        self.blocked[dp.id] = {}

    # ── Packet-in ────────────────────────────────────────────────────────────
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg    = ev.msg
        dp     = msg.datapath
        ofp    = dp.ofproto
        parser = dp.ofproto_parser
        dpid   = dp.id
        in_port = msg.match['in_port']

        pkt  = packet.Packet(msg.data)
        eth  = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return

        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        # ── 1. Traffic accounting & suspicious-host detection ────────────────
        if ip_pkt:
            src_ip = ip_pkt.src
            now    = time.time()

            if dpid not in self.traffic:
                self.traffic[dpid] = {}
            if dpid not in self.blocked:
                self.blocked[dpid] = {}

            rec = self.traffic[dpid].get(src_ip)
            if rec is None or (now - rec['window_start']) > TIME_WINDOW:
                self.traffic[dpid][src_ip] = {'count': 1, 'window_start': now}
            else:
                rec['count'] += 1
                if rec['count'] >= PACKET_RATE_THRESHOLD:
                    if src_ip not in self.blocked[dpid]:
                        self._block_host(dp, src_ip)
                    return  # drop packet, don't forward

            # ── Already blocked? ─────────────────────────────────────────────
            if src_ip in self.blocked.get(dpid, {}):
                return  # silently drop

        # ── 2. Learning switch logic ─────────────────────────────────────────
        src_mac = eth.src
        dst_mac = eth.dst

        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src_mac] = in_port

        out_port = (self.mac_to_port[dpid].get(dst_mac)
                    if dst_mac in self.mac_to_port.get(dpid, {})
                    else ofp.OFPP_FLOOD)

        actions = [parser.OFPActionOutput(out_port)]

        # Install a proactive flow for known unicast destinations
        if out_port != ofp.OFPP_FLOOD and ip_pkt:
            match = parser.OFPMatch(in_port=in_port,
                                    eth_src=src_mac,
                                    eth_dst=dst_mac,
                                    eth_type=0x0800,
                                    ipv4_src=ip_pkt.src,
                                    ipv4_dst=ip_pkt.dst)
            self._add_flow(dp, 1, match, actions, idle_timeout=30)

        # Send current packet
        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        out  = parser.OFPPacketOut(datapath=dp,
                                   buffer_id=msg.buffer_id,
                                   in_port=in_port,
                                   actions=actions,
                                   data=data)
        dp.send_msg(out)

    # ── Block a host ─────────────────────────────────────────────────────────
    def _block_host(self, dp, src_ip):
        dpid   = dp.id
        parser = dp.ofproto_parser

        # High-priority DROP rule
        match   = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip)
        actions = []   # empty = DROP
        self._add_flow(dp, 100, match, actions,
                       idle_timeout=BLOCK_DURATION if BLOCK_DURATION else 0,
                       hard_timeout=BLOCK_DURATION if BLOCK_DURATION else 0)

        self.blocked[dpid][src_ip] = time.time()
        rate = self.traffic[dpid][src_ip]['count']
        log_event(f"[BLOCKED] IP={src_ip} on switch={dpid} | "
                  f"rate={rate} pkts/{TIME_WINDOW}s | "
                  f"duration={BLOCK_DURATION}s")

    # ── Unblock a host ───────────────────────────────────────────────────────
    def _unblock_host(self, dp, src_ip):
        dpid   = dp.id
        ofp    = dp.ofproto
        parser = dp.ofproto_parser

        # Delete the drop flow
        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip)
        mod   = parser.OFPFlowMod(datapath=dp,
                                   command=ofp.OFPFC_DELETE,
                                   out_port=ofp.OFPP_ANY,
                                   out_group=ofp.OFPG_ANY,
                                   match=match)
        dp.send_msg(mod)
        del self.blocked[dpid][src_ip]
        self.traffic[dpid].pop(src_ip, None)
        log_event(f"[UNBLOCKED] IP={src_ip} on switch={dpid} – block expired")

    # ── Background auto-unblock loop ─────────────────────────────────────────
    def _auto_unblock_loop(self):
        while True:
            hub.sleep(5)
            if BLOCK_DURATION == 0:
                continue
            now = time.time()
            for dpid, hosts in list(self.blocked.items()):
                for ip, ts in list(hosts.items()):
                    if (now - ts) >= BLOCK_DURATION:
                        # need datapath object – look it up
                        from ryu.base.app_manager import lookup_service_brick
                        from ryu.controller.controller import Datapath
                        # we stored dp in mac_to_port keyed by dpid;
                        # retrieve via Ryu's datapath registry
                        try:
                            from ryu.controller import dpset as dpset_module
                            dpset = lookup_service_brick('dpset')
                            dp = dpset.get_datapath(dpid)
                            if dp:
                                self._unblock_host(dp, ip)
                        except Exception as e:
                            log_event(f"[WARN] auto-unblock failed: {e}")

    # ── Flow install helper ───────────────────────────────────────────────────
    def _add_flow(self, dp, priority, match, actions,
                  idle_timeout=0, hard_timeout=0):
        ofp    = dp.ofproto
        parser = dp.ofproto_parser
        inst   = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod    = parser.OFPFlowMod(datapath=dp,
                                    priority=priority,
                                    match=match,
                                    instructions=inst,
                                    idle_timeout=idle_timeout,
                                    hard_timeout=hard_timeout)
        dp.send_msg(mod)
