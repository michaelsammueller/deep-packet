"""
packet_parser.py — Extracts SNI from TLS handshakes and domains from DNS queries.

This is the core detection module. It looks at raw packet bytes and pulls
out the hostname the device is trying to reach. Two methods:

1. TLS SNI Extraction:
   When a device connects to https://youtube.com, the first TLS message
   (Client Hello) contains the hostname in cleartext. We parse that.

2. DNS Query Extraction:
   Before the TLS connection even starts, the device asks a DNS server
   "what's the IP for youtube.com?" — we can read that too.

Both signals feed into the rules engine.
"""

import struct
from dataclasses import dataclass
from enum import Enum
from typing import Optional


class DetectionMethod(Enum):
    TLS_SNI = "TLS_SNI"       # Extracted from TLS Client Hello
    DNS_QUERY = "DNS_QUERY"   # Extracted from DNS request


@dataclass
class ParsedInfo:
    """Result of parsing a packet — the hostname and how we found it."""
    hostname: str
    method: DetectionMethod
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int


def parse_ip_header(data: bytes) -> Optional[dict]:
    """
    Parse an IPv4 header.

    IPv4 header structure (first 20 bytes minimum):
    ┌─────────┬─────────┬──────────────────┬──────────────────────┐
    │ Version │  IHL    │   Total Length    │   Identification     │
    │ (4 bit) │ (4 bit) │   (16 bits)      │   (16 bits)          │
    ├─────────┴─────────┼──────────────────┼──────────────────────┤
    │     Flags/Frag    │      TTL         │     Protocol         │
    ├───────────────────┼──────────────────┼──────────────────────┤
    │            Source IP Address (32 bits)                       │
    ├─────────────────────────────────────────────────────────────┤
    │         Destination IP Address (32 bits)                    │
    └─────────────────────────────────────────────────────────────┘
    """
    if len(data) < 20:
        return None

    version_ihl = data[0]
    version = version_ihl >> 4
    if version != 4:
        return None

    ihl = (version_ihl & 0x0F) * 4  # Header length in bytes
    protocol = data[9]

    # Extract IPs as dotted notation
    src_ip = f"{data[12]}.{data[13]}.{data[14]}.{data[15]}"
    dst_ip = f"{data[16]}.{data[17]}.{data[18]}.{data[19]}"

    return {
        "header_length": ihl,
        "protocol": protocol,  # 6 = TCP, 17 = UDP
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "payload": data[ihl:],
    }


def parse_tcp_header(data: bytes) -> Optional[dict]:
    """
    Parse a TCP header to get ports and payload.

    TCP header structure (first 20 bytes minimum):
    ┌──────────────────┬──────────────────┐
    │   Source Port     │  Dest Port       │
    │   (16 bits)       │  (16 bits)       │
    ├──────────────────┴──────────────────┤
    │          Sequence Number             │
    ├─────────────────────────────────────┤
    │       Acknowledgment Number          │
    ├──────────┬──────────────────────────┤
    │ Data Off │  Flags, Window, etc.     │
    └──────────┴──────────────────────────┘
    """
    if len(data) < 20:
        return None

    src_port, dst_port = struct.unpack("!HH", data[0:4])
    data_offset = (data[12] >> 4) * 4

    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "payload": data[data_offset:],
    }


def parse_udp_header(data: bytes) -> Optional[dict]:
    """
    Parse a UDP header. Much simpler than TCP — always 8 bytes.

    ┌──────────────────┬──────────────────┐
    │   Source Port     │  Dest Port       │
    ├──────────────────┼──────────────────┤
    │     Length        │    Checksum      │
    └──────────────────┴──────────────────┘
    """
    if len(data) < 8:
        return None

    src_port, dst_port = struct.unpack("!HH", data[0:4])

    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "payload": data[8:],
    }


def extract_sni(tls_data: bytes) -> Optional[str]:
    """
    Extract the Server Name Indication (SNI) from a TLS Client Hello.

    This is the KEY function. Here's what a TLS Client Hello looks like:

    Byte 0:     Content Type (0x16 = Handshake)
    Bytes 1-2:  TLS Version
    Bytes 3-4:  Length of the record
    Byte 5:     Handshake Type (0x01 = Client Hello)
    ...
    Then deep inside, there's an Extensions section, and within that,
    Extension Type 0x0000 is SNI, which contains the hostname.

    We parse through this structure to find the hostname.
    """
    try:
        # ── Step 1: Verify this is a TLS Handshake record ──
        if len(tls_data) < 6:
            return None
        if tls_data[0] != 0x16:  # Not a Handshake record
            return None

        # ── Step 2: Verify this is a Client Hello ──
        # Byte 5 is the handshake type
        if tls_data[5] != 0x01:  # Not Client Hello
            return None

        # ── Step 3: Skip past fixed fields to reach Extensions ──
        # Client Hello structure after handshake header:
        #   - 2 bytes: client version
        #   - 32 bytes: random
        #   - 1 byte: session ID length, then session ID
        #   - 2 bytes: cipher suites length, then cipher suites
        #   - 1 byte: compression methods length, then methods
        #   - 2 bytes: extensions length, then extensions

        offset = 5 + 4  # Skip TLS record header (5) + handshake header (4)

        # Skip client version (2) + random (32)
        offset += 2 + 32

        # Skip session ID
        if offset >= len(tls_data):
            return None
        session_id_len = tls_data[offset]
        offset += 1 + session_id_len

        # Skip cipher suites
        if offset + 2 > len(tls_data):
            return None
        cipher_suites_len = struct.unpack("!H", tls_data[offset:offset + 2])[0]
        offset += 2 + cipher_suites_len

        # Skip compression methods
        if offset >= len(tls_data):
            return None
        comp_methods_len = tls_data[offset]
        offset += 1 + comp_methods_len

        # ── Step 4: Parse Extensions to find SNI ──
        if offset + 2 > len(tls_data):
            return None
        extensions_len = struct.unpack("!H", tls_data[offset:offset + 2])[0]
        offset += 2

        extensions_end = offset + extensions_len

        while offset + 4 <= extensions_end and offset + 4 <= len(tls_data):
            ext_type = struct.unpack("!H", tls_data[offset:offset + 2])[0]
            ext_len = struct.unpack("!H", tls_data[offset + 2:offset + 4])[0]
            offset += 4

            if ext_type == 0x0000:  # SNI extension found!
                # SNI extension structure:
                #   2 bytes: SNI list length
                #   1 byte: server name type (0 = hostname)
                #   2 bytes: server name length
                #   N bytes: the actual hostname
                if offset + 5 > len(tls_data):
                    return None
                sni_list_len = struct.unpack("!H", tls_data[offset:offset + 2])[0]
                name_type = tls_data[offset + 2]
                name_len = struct.unpack("!H", tls_data[offset + 3:offset + 5])[0]

                if name_type == 0:  # Host name
                    name_start = offset + 5
                    name_end = name_start + name_len
                    if name_end <= len(tls_data):
                        hostname = tls_data[name_start:name_end].decode("ascii", errors="ignore")
                        return hostname
                return None

            offset += ext_len

    except (IndexError, struct.error):
        return None

    return None


def extract_dns_query(dns_data: bytes) -> Optional[str]:
    """
    Extract the queried domain name from a DNS request.

    DNS query structure:
    ┌──────────────────────────────────────┐
    │  Transaction ID (2 bytes)            │
    │  Flags (2 bytes)                     │
    │  Questions Count (2 bytes)           │
    │  Answer/Authority/Additional counts  │
    ├──────────────────────────────────────┤
    │  Query Name (variable length)        │  ← This is what we want
    │  Query Type (2 bytes)                │
    │  Query Class (2 bytes)               │
    └──────────────────────────────────────┘

    The query name is encoded as labels:
      3www7youtube3com0
    Each number is the length of the next label, ending with 0.
    """
    try:
        if len(dns_data) < 12:
            return None

        # Check flags — we only want queries (QR bit = 0)
        flags = struct.unpack("!H", dns_data[2:4])[0]
        qr = (flags >> 15) & 1
        if qr != 0:  # This is a response, not a query
            return None

        # Parse the domain name starting at byte 12
        offset = 12
        labels = []

        while offset < len(dns_data):
            label_len = dns_data[offset]
            if label_len == 0:  # End of domain name
                break
            offset += 1
            if offset + label_len > len(dns_data):
                return None
            label = dns_data[offset:offset + label_len].decode("ascii", errors="ignore")
            labels.append(label)
            offset += label_len

        if labels:
            return ".".join(labels)

    except (IndexError, struct.error):
        return None

    return None


def parse_packet(raw_bytes: bytes) -> Optional[ParsedInfo]:
    """
    Main entry point — takes raw packet bytes (starting from IP header)
    and returns parsed info if it contains a TLS SNI or DNS query.

    This is what you call from the capture loop.
    """

    # ── Parse IP header ──
    ip = parse_ip_header(raw_bytes)
    if ip is None:
        return None

    # ── TCP packets (protocol 6) — check for TLS Client Hello ──
    if ip["protocol"] == 6:
        tcp = parse_tcp_header(ip["payload"])
        if tcp is None:
            return None

        # TLS typically on port 443, but we check the payload regardless
        sni = extract_sni(tcp["payload"])
        if sni:
            return ParsedInfo(
                hostname=sni,
                method=DetectionMethod.TLS_SNI,
                src_ip=ip["src_ip"],
                dst_ip=ip["dst_ip"],
                src_port=tcp["src_port"],
                dst_port=tcp["dst_port"],
            )

    # ── UDP packets (protocol 17) — check for DNS queries ──
    elif ip["protocol"] == 17:
        udp = parse_udp_header(ip["payload"])
        if udp is None:
            return None

        # Standard DNS is on port 53
        if udp["dst_port"] == 53:
            domain = extract_dns_query(udp["payload"])
            if domain:
                return ParsedInfo(
                    hostname=domain,
                    method=DetectionMethod.DNS_QUERY,
                    src_ip=ip["src_ip"],
                    dst_ip=ip["dst_ip"],
                    src_port=udp["src_port"],
                    dst_port=udp["dst_port"],
                )

    return None


# ─── Self-test with crafted packets ────────────────────────
if __name__ == "__main__":
    print("=== Packet Parser Self-Test ===\n")

    # Build a fake TLS Client Hello with SNI = "www.youtube.com"
    def build_test_client_hello(hostname: str) -> bytes:
        """Construct a minimal valid TLS Client Hello for testing."""
        name_bytes = hostname.encode("ascii")

        # SNI extension (type 0x0000)
        sni_entry = (
            b"\x00"                                          # Name type: hostname
            + struct.pack("!H", len(name_bytes))             # Name length
            + name_bytes                                     # The hostname
        )
        sni_extension = (
            struct.pack("!H", len(sni_entry))                # SNI list length
            + sni_entry
        )
        extension = (
            b"\x00\x00"                                     # Extension type: SNI
            + struct.pack("!H", len(sni_extension))          # Extension data length
            + sni_extension
        )
        extensions_block = struct.pack("!H", len(extension)) + extension

        # Client Hello body
        client_hello_body = (
            b"\x03\x03"          # Client version: TLS 1.2
            + b"\x00" * 32      # Random (32 bytes)
            + b"\x00"           # Session ID length: 0
            + b"\x00\x02"       # Cipher suites length: 2
            + b"\x00\x2f"       # One cipher suite
            + b"\x01"           # Compression methods length: 1
            + b"\x00"           # Null compression
            + extensions_block
        )

        # Handshake header
        handshake = (
            b"\x01"                                          # Handshake type: Client Hello
            + b"\x00" + struct.pack("!H", len(client_hello_body))  # Length (3 bytes)
            + client_hello_body
        )

        # TLS record header
        tls_record = (
            b"\x16"                                          # Content type: Handshake
            + b"\x03\x01"                                   # TLS version
            + struct.pack("!H", len(handshake))             # Record length
            + handshake
        )

        return tls_record

    # Test SNI extraction
    test_tls = build_test_client_hello("www.youtube.com")
    sni = extract_sni(test_tls)
    print(f"  TLS SNI extraction: {'✓ ' + sni if sni else '✗ Failed'}")

    # Build a fake DNS query for "youtube.com"
    def build_test_dns_query(domain: str) -> bytes:
        """Construct a minimal valid DNS query for testing."""
        # Header: ID=0x1234, Flags=0x0100 (standard query), Questions=1
        header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)

        # Encode domain name
        qname = b""
        for label in domain.split("."):
            qname += bytes([len(label)]) + label.encode("ascii")
        qname += b"\x00"  # Terminator

        # Query type A (1), class IN (1)
        question = qname + struct.pack("!HH", 1, 1)

        return header + question

    # Test DNS extraction
    test_dns = build_test_dns_query("youtube.com")
    domain = extract_dns_query(test_dns)
    print(f"  DNS query extraction: {'✓ ' + domain if domain else '✗ Failed'}")

    # Test full packet parsing (wrap TLS in TCP in IP)
    def build_test_ip_tcp_tls(src_ip, dst_ip, src_port, dst_port, tls_payload):
        """Wrap TLS data in TCP and IP headers for testing."""
        # TCP header (20 bytes, data offset = 5 words)
        tcp_header = struct.pack("!HH", src_port, dst_port)  # Ports
        tcp_header += struct.pack("!I", 0)                    # Seq number
        tcp_header += struct.pack("!I", 0)                    # Ack number
        tcp_header += struct.pack("!BBH", 0x50, 0x02, 65535)  # Offset=5, SYN, Window
        tcp_header += struct.pack("!HH", 0, 0)               # Checksum, Urgent

        tcp_segment = tcp_header + tls_payload

        # IP header (20 bytes)
        total_len = 20 + len(tcp_segment)
        ip_parts = src_ip.split(".")
        dp_parts = dst_ip.split(".")
        ip_header = bytes([
            0x45, 0x00,                                        # Version, IHL, TOS
        ]) + struct.pack("!H", total_len) + bytes([
            0x00, 0x00, 0x00, 0x00,                            # ID, Flags, Frag
            64, 6,                                              # TTL, Protocol (TCP=6)
            0x00, 0x00,                                        # Checksum
            int(ip_parts[0]), int(ip_parts[1]), int(ip_parts[2]), int(ip_parts[3]),
            int(dp_parts[0]), int(dp_parts[1]), int(dp_parts[2]), int(dp_parts[3]),
        ])

        return ip_header + tcp_segment

    test_packet = build_test_ip_tcp_tls(
        "192.168.1.100", "142.250.80.46", 54321, 443,
        build_test_client_hello("www.youtube.com")
    )
    result = parse_packet(test_packet)
    if result:
        print(f"\n  Full packet parse: ✓")
        print(f"    Hostname:  {result.hostname}")
        print(f"    Method:    {result.method.value}")
        print(f"    From:      {result.src_ip}:{result.src_port}")
        print(f"    To:        {result.dst_ip}:{result.dst_port}")
    else:
        print(f"\n  Full packet parse: ✗ Failed")