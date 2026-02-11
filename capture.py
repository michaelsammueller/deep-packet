"""
capture.py — Main entry point. Captures live network traffic and monitors it.

This script ties all the modules together:
  1. Opens a raw socket to capture packets (requires root/admin)
  2. Passes each packet through the parser to extract hostnames
  3. Feeds parsed info into the session tracker
  4. The session tracker checks against rules and flags matches

Usage:
    sudo python capture.py                    # Monitor default interface
    sudo python capture.py -i eth0            # Monitor specific interface
    sudo python capture.py --pcap dump.pcap   # Analyze a saved capture file

Requirements:
    pip install pyyaml scapy    (scapy is only needed for PCAP file reading)
"""

import sys
import socket
import struct
import time
import argparse
from datetime import datetime
from typing import Optional

from packet_parser import parse_packet, ParsedInfo
from session_tracker import SessionTracker, Session
from rules_engine import RulesEngine, RuleMatch


# ─── Console Colors (makes alerts stand out) ───────────────
class Colors:
    RED = "\033[91m"
    YELLOW = "\033[93m"
    GREEN = "\033[92m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


def print_banner():
    """Print a startup banner."""
    print(f"""
{Colors.CYAN}╔══════════════════════════════════════════════════════╗
║                   DeepPacket v0.1                    ║
║         SNI & DNS Based Service Detection            ║
╚══════════════════════════════════════════════════════╝{Colors.RESET}
""")


def on_alert(session: Session, match: RuleMatch):
    """
    Callback fired when an alert-level rule is triggered.
    This prints a real-time alert to the console.
    """
    timestamp = datetime.fromtimestamp(session.first_seen).strftime("%H:%M:%S")
    print(f"\n  {Colors.RED}{Colors.BOLD}⚠ ALERT{Colors.RESET}"
          f"  [{timestamp}]"
          f"  {Colors.YELLOW}{match.rule_name}{Colors.RESET}"
          f"  ({match.category})")
    print(f"           Device: {Colors.BOLD}{session.src_ip}{Colors.RESET}"
          f"  →  {session.hostname}")
    print(f"           Method: {session.detection_method}"
          f"  |  Matched: {match.matched_domain}")
    print()


def on_flag(session: Session, match: RuleMatch):
    """
    Called for flag-level (non-alert) detections.
    Quieter than alerts — just a single line.
    """
    timestamp = datetime.fromtimestamp(session.first_seen).strftime("%H:%M:%S")
    print(f"  {Colors.GREEN}● FLAG{Colors.RESET}"
          f"  [{timestamp}]"
          f"  {session.src_ip} → {match.rule_name}"
          f"  ({session.hostname})")


def capture_live(tracker: SessionTracker, interface: Optional[str] = None):
    """
    Capture packets from a live network interface using raw sockets.

    This creates a raw socket that receives ALL packets on the network
    interface (promiscuous mode). On Linux, this uses AF_PACKET sockets.
    On macOS/Windows, you'd need scapy or a similar library instead.

    Requires root privileges (sudo).
    """
    print(f"[*] Starting live capture...")
    if interface:
        print(f"    Interface: {interface}")
    print(f"    Press Ctrl+C to stop\n")

    try:
        # Create raw socket (Linux only — AF_PACKET)
        # ETH_P_IP (0x0800) captures all IPv4 packets
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0800))

        if interface:
            sock.bind((interface, 0))

        print(f"[✓] Listening for packets...\n")

        packet_count = 0
        last_cleanup = time.time()

        while True:
            # Receive a packet (up to 65535 bytes)
            raw_data, addr = sock.recvfrom(65535)

            # Skip the Ethernet header (14 bytes) to get to the IP header
            # Ethernet frame: [6 bytes dst MAC] [6 bytes src MAC] [2 bytes type]
            ip_data = raw_data[14:]

            # Parse the packet
            info = parse_packet(ip_data)
            if info:
                match = tracker.process_packet(info)

                # If matched but action is "flag" (not "alert"), show a quieter message
                if match and match.action == "flag":
                    session_id = f"{info.src_ip}:{info.src_port}->{info.dst_ip}:{info.dst_port}"
                    session = tracker.sessions.get(session_id)
                    if session:
                        on_flag(session, match)

            packet_count += 1

            # Periodic cleanup and stats (every 30 seconds)
            if time.time() - last_cleanup > 30:
                tracker.cleanup_expired()
                stats = tracker.get_stats()
                print(f"  {Colors.CYAN}[stats]{Colors.RESET}"
                      f"  Packets: {packet_count}"
                      f"  |  Active sessions: {stats['active_sessions']}"
                      f"  |  Flagged: {stats['flagged_sessions']}")
                last_cleanup = time.time()

    except PermissionError:
        print(f"\n{Colors.RED}[ERROR] Raw socket requires root privileges.{Colors.RESET}")
        print(f"  Run with: sudo python capture.py\n")
        sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n\n[*] Stopping capture...")
        stats = tracker.get_stats()
        print(f"    Total packets processed: {packet_count}")
        print(f"    Flagged sessions: {stats['flagged_sessions']}")
        if stats['by_rule']:
            print(f"    Detections by service:")
            for rule, count in stats['by_rule'].items():
                print(f"      - {rule}: {count}")
        print()


def analyze_pcap(tracker: SessionTracker, pcap_path: str):
    """
    Analyze a previously captured PCAP file.

    This is useful for:
    - Testing your rules against real traffic without going live
    - Forensic analysis of saved captures
    - Developing and debugging detection logic

    Requires scapy: pip install scapy
    """
    try:
        from scapy.all import rdpcap, IP
    except ImportError:
        print(f"{Colors.RED}[ERROR] scapy is required for PCAP analysis.{Colors.RESET}")
        print("  Install with: pip install scapy")
        sys.exit(1)

    print(f"[*] Reading PCAP file: {pcap_path}\n")

    packets = rdpcap(pcap_path)
    print(f"    Loaded {len(packets)} packets\n")

    for i, pkt in enumerate(packets):
        if IP in pkt:
            # Convert scapy packet to raw bytes (IP layer onwards)
            raw_ip = bytes(pkt[IP])
            info = parse_packet(raw_ip)
            if info:
                match = tracker.process_packet(info)
                if match and match.action == "flag":
                    session_id = f"{info.src_ip}:{info.src_port}->{info.dst_ip}:{info.dst_port}"
                    session = tracker.sessions.get(session_id)
                    if session:
                        on_flag(session, match)

    # Print summary
    stats = tracker.get_stats()
    print(f"\n{'='*55}")
    print(f"  PCAP Analysis Complete")
    print(f"{'='*55}")
    print(f"  Packets analyzed: {len(packets)}")
    print(f"  Sessions tracked: {stats['active_sessions']}")
    print(f"  Flagged sessions: {stats['flagged_sessions']}")
    if stats['by_rule']:
        print(f"\n  Detections by service:")
        for rule, count in sorted(stats['by_rule'].items(), key=lambda x: -x[1]):
            print(f"    {Colors.YELLOW}{rule}{Colors.RESET}: {count} sessions")
    print()


def run_demo(tracker: SessionTracker):
    """
    Run a demonstration with simulated packets.
    Useful for testing without needing root access or live traffic.
    """
    from packet_parser import (
        extract_sni, extract_dns_query, DetectionMethod, ParsedInfo
    )

    print(f"[*] Running demo with simulated traffic...\n")

    # Simulate a series of network events
    simulated_events = [
        ParsedInfo("www.youtube.com", DetectionMethod.DNS_QUERY,
                   "192.168.1.100", "8.8.8.8", 52431, 53),
        ParsedInfo("www.youtube.com", DetectionMethod.TLS_SNI,
                   "192.168.1.100", "142.250.80.46", 54321, 443),
        ParsedInfo("r4---sn-abc.googlevideo.com", DetectionMethod.TLS_SNI,
                   "192.168.1.100", "142.250.80.100", 54322, 443),
        ParsedInfo("docs.google.com", DetectionMethod.TLS_SNI,
                   "192.168.1.101", "142.250.80.50", 55000, 443),
        ParsedInfo("www.facebook.com", DetectionMethod.DNS_QUERY,
                   "192.168.1.102", "8.8.8.8", 52500, 53),
        ParsedInfo("edge-chat.instagram.com", DetectionMethod.TLS_SNI,
                   "192.168.1.102", "157.240.1.63", 55100, 443),
        ParsedInfo("cdn.nflxvideo.net", DetectionMethod.TLS_SNI,
                   "192.168.1.103", "23.246.20.10", 55200, 443),
        ParsedInfo("api.twitter.com", DetectionMethod.TLS_SNI,
                   "192.168.1.100", "104.244.42.1", 55300, 443),
        ParsedInfo("store.steampowered.com", DetectionMethod.DNS_QUERY,
                   "192.168.1.104", "8.8.8.8", 52600, 53),
        ParsedInfo("example.com", DetectionMethod.TLS_SNI,
                   "192.168.1.105", "93.184.216.34", 55400, 443),
        ParsedInfo("web.telegram.org", DetectionMethod.TLS_SNI,
                   "192.168.1.102", "149.154.167.99", 55500, 443),
    ]

    for event in simulated_events:
        match = tracker.process_packet(event)
        if match and match.action == "flag":
            session_id = f"{event.src_ip}:{event.src_port}->{event.dst_ip}:{event.dst_port}"
            session = tracker.sessions.get(session_id)
            if session:
                on_flag(session, match)

    # Print summary
    print()
    stats = tracker.get_stats()
    print(f"{'='*55}")
    print(f"  Demo Complete")
    print(f"{'='*55}")
    print(f"  Events processed: {len(simulated_events)}")
    print(f"  Sessions tracked: {stats['active_sessions']}")
    print(f"  Flagged sessions: {stats['flagged_sessions']}")
    if stats['by_rule']:
        print(f"\n  Detections by service:")
        for rule, count in sorted(stats['by_rule'].items(), key=lambda x: -x[1]):
            print(f"    {Colors.YELLOW}{rule}{Colors.RESET}: {count} sessions")

    # Show database contents
    print(f"\n  Recent flagged sessions from database:")
    for row in tracker.get_flagged_sessions(10):
        print(f"    [{row['detection_method']}] {row['src_ip']} → "
              f"{row['rule_name']} ({row['hostname']})")
    print()


def main():
    parser = argparse.ArgumentParser(
        description="Network Traffic Monitor — Detect services via SNI/DNS"
    )
    parser.add_argument("-i", "--interface",
                        help="Network interface to capture on (e.g., eth0)")
    parser.add_argument("--pcap",
                        help="Analyze a PCAP file instead of live capture")
    parser.add_argument("--rules", default="config/rules.yaml",
                        help="Path to rules YAML file (default: config/rules.yaml)")
    parser.add_argument("--demo", action="store_true",
                        help="Run a demo with simulated traffic")
    parser.add_argument("--db", default="sessions.db",
                        help="Path to SQLite database (default: sessions.db)")

    args = parser.parse_args()

    print_banner()

    # Initialize components
    rules = RulesEngine(args.rules)
    tracker = SessionTracker(rules, db_path=args.db)
    tracker.alert_callback = on_alert

    if args.demo:
        run_demo(tracker)
    elif args.pcap:
        analyze_pcap(tracker, args.pcap)
    else:
        capture_live(tracker, args.interface)


if __name__ == "__main__":
    main()