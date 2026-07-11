#!/usr/bin/env python3
"""
Enhanced PCAP test generator with multiple test scenarios.
Includes TLS Client Hello with SNI, HTTP, DNS, QUIC, and more.
"""

import struct
import random
import sys

class PCAPWriter:
    def __init__(self, filename):
        self.file = open(filename, 'wb')
        self.write_global_header()
        self.timestamp = 1700000000
        
    def write_global_header(self):
        header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        self.file.write(header)
        
    def write_packet(self, data, ts_sec=None, ts_usec=None):
        if ts_sec is None:
            ts_sec = self.timestamp
        if ts_usec is None:
            ts_usec = random.randint(0, 999999)
        self.timestamp += 1
        
        pkt_header = struct.pack('<IIII', ts_sec, ts_usec, len(data), len(data))
        self.file.write(pkt_header)
        self.file.write(data)
        
    def close(self):
        self.file.close()


def create_ethernet_header(src_mac, dst_mac, ethertype=0x0800):
    return bytes.fromhex(dst_mac.replace(':', '')) + \
           bytes.fromhex(src_mac.replace(':', '')) + \
           struct.pack('>H', ethertype)


def create_ip_header(src_ip, dst_ip, protocol, payload_len):
    version_ihl = 0x45
    tos = 0
    total_len = 20 + payload_len
    ident = random.randint(1, 65535)
    flags_frag = 0x4000
    ttl = 64
    checksum = 0
    
    header = struct.pack('>BBHHHBBH',
                         version_ihl, tos, total_len,
                         ident, flags_frag,
                         ttl, protocol, checksum)
    
    header += bytes([int(x) for x in src_ip.split('.')])
    header += bytes([int(x) for x in dst_ip.split('.')])
    
    return header


def create_tcp_header(src_port, dst_port, seq, ack, flags, payload_len=0):
    data_offset = 5 << 4
    window = 65535
    checksum = 0
    urgent = 0
    
    return struct.pack('>HHIIBBHHH',
                       src_port, dst_port,
                       seq, ack,
                       data_offset, flags,
                       window, checksum, urgent)


def create_udp_header(src_port, dst_port, payload_len):
    length = 8 + payload_len
    checksum = 0
    return struct.pack('>HHHH', src_port, dst_port, length, checksum)


def create_tls_client_hello(sni):
    """Create a TLS Client Hello with SNI extension."""
    sni_bytes = sni.encode('ascii')
    sni_entry = struct.pack('>BH', 0, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack('>H', len(sni_entry)) + sni_entry
    sni_ext = struct.pack('>HH', 0x0000, len(sni_list)) + sni_list
    
    supported_versions = struct.pack('>HHB', 0x002b, 3, 2) + struct.pack('>H', 0x0304)
    extensions = sni_ext + supported_versions
    extensions_data = struct.pack('>H', len(extensions)) + extensions
    
    client_version = struct.pack('>H', 0x0303)
    random_bytes = bytes([random.randint(0, 255) for _ in range(32)])
    session_id = struct.pack('B', 0)
    cipher_suites = struct.pack('>H', 4) + struct.pack('>HH', 0x1301, 0x1302)
    compression = struct.pack('BB', 1, 0)
    
    client_hello_body = client_version + random_bytes + session_id + cipher_suites + compression + extensions_data
    
    handshake = struct.pack('B', 0x01)
    handshake += struct.pack('>I', len(client_hello_body))[1:]
    handshake += client_hello_body
    
    record = struct.pack('B', 0x16)
    record += struct.pack('>H', 0x0301)
    record += struct.pack('>H', len(handshake))
    record += handshake
    
    return record


def create_quic_initial_packet(sni):
    """
    Create a simplified QUIC Initial packet containing a TLS Client Hello
    inside a CRYPTO frame.
    
    Structure:
      QUIC Long Header (Initial)
      Version
      Connection IDs
      Token (empty)
      Length
      Packet Number (1 byte, value 0)
      CRYPTO Frame (frame type 0x06)
        Offset (0)
        Length
        TLS Client Hello data
    """
    tls_data = create_tls_client_hello(sni)
    
    # CRYPTO frame
    crypto_data = b''
    crypto_data += struct.pack('B', 0x06)  # CRYPTO frame type
    
    # Offset = 0 (1 byte varint: 0x00)
    crypto_data += struct.pack('B', 0)
    
    # Length of CRYPTO data (as varint)
    if len(tls_data) < 64:
        crypto_data += struct.pack('B', len(tls_data))
    else:
        crypto_data += struct.pack('>H', (1 << 14) | len(tls_data))  # 2-byte varint
    
    crypto_data += tls_data
    
    # Packet number: 1 byte (value 0)
    pn = struct.pack('B', 0)
    
    # Length of payload (packet number + CRYPTO frame)
    payload = pn + crypto_data
    payload_len = len(payload)
    
    # Length field as varint
    if payload_len < 64:
        length_field = struct.pack('B', payload_len)
    elif payload_len < 16384:
        length_field = struct.pack('>H', (1 << 14) | payload_len)
    else:
        length_field = struct.pack('>I', (2 << 30) | payload_len)
    
    # Connection IDs (random 8-byte)
    dcid = bytes([random.randint(0, 255) for _ in range(8)])
    scid = bytes([random.randint(0, 255) for _ in range(8)])
    
    # Token length and token (empty)
    token_field = struct.pack('B', 0)
    
    # Build packet
    quic_packet = b''
    quic_packet += struct.pack('B', 0xC0)  # Long header | Fixed | Initial | Reserved
    quic_packet += struct.pack('>I', 0x00000001)  # QUIC v1
    quic_packet += struct.pack('B', len(dcid)) + dcid
    quic_packet += struct.pack('B', len(scid)) + scid
    quic_packet += token_field
    quic_packet += length_field
    quic_packet += payload
    
    return quic_packet


def create_http_request(host, path='/'):
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: DPI-Test/2.0\r\nAccept: */*\r\n\r\n".encode()


def create_dns_query(domain):
    txid = struct.pack('>H', random.randint(1, 65535))
    flags = struct.pack('>H', 0x0100)
    counts = struct.pack('>HHHH', 1, 0, 0, 0)
    
    question = b''
    for label in domain.split('.'):
        question += struct.pack('B', len(label)) + label.encode()
    question += struct.pack('B', 0)
    question += struct.pack('>HH', 1, 1)
    
    return txid + flags + counts + question


def make_tls_flow(writer, user_mac, user_ip, gateway_mac, dst_ip, sni, dst_port, seq_base):
    """Generate a full TLS connection: SYN → SYN-ACK → ACK → TLS Client Hello."""
    src_port = random.randint(49152, 65535)
    
    # TCP SYN
    eth = create_ethernet_header(user_mac, gateway_mac)
    tcp = create_tcp_header(src_port, dst_port, seq_base, 0, 0x02)
    ip = create_ip_header(user_ip, dst_ip, 6, len(tcp))
    writer.write_packet(eth + ip + tcp)
    
    # TCP SYN-ACK
    tcp = create_tcp_header(dst_port, src_port, seq_base + 1000, seq_base + 1, 0x12)
    ip = create_ip_header(dst_ip, user_ip, 6, len(tcp))
    eth = create_ethernet_header(gateway_mac, user_mac)
    writer.write_packet(eth + ip + tcp)
    
    # TCP ACK
    eth = create_ethernet_header(user_mac, gateway_mac)
    tcp = create_tcp_header(src_port, dst_port, seq_base + 1, seq_base + 1001, 0x10)
    ip = create_ip_header(user_ip, dst_ip, 6, len(tcp))
    writer.write_packet(eth + ip + tcp)
    
    # TLS Client Hello
    tls_data = create_tls_client_hello(sni)
    tcp = create_tcp_header(src_port, dst_port, seq_base + 1, seq_base + 1001, 0x18)
    ip = create_ip_header(user_ip, dst_ip, 6, len(tcp) + len(tls_data))
    writer.write_packet(eth + ip + tcp + tls_data)
    
    return seq_base + 10000


def make_http_flow(writer, user_mac, user_ip, gateway_mac, dst_ip, host, dst_port, seq_base):
    """Generate an HTTP connection: SYN → HTTP GET."""
    src_port = random.randint(49152, 65535)
    
    eth = create_ethernet_header(user_mac, gateway_mac)
    tcp = create_tcp_header(src_port, dst_port, seq_base, 0, 0x02)
    ip = create_ip_header(user_ip, dst_ip, 6, len(tcp))
    writer.write_packet(eth + ip + tcp)
    
    http_data = create_http_request(host)
    tcp = create_tcp_header(src_port, dst_port, seq_base + 1, 1, 0x18)
    ip = create_ip_header(user_ip, dst_ip, 6, len(tcp) + len(http_data))
    writer.write_packet(eth + ip + tcp + http_data)
    
    return seq_base + 10000


def make_quic_flow(writer, user_mac, user_ip, gateway_mac, dst_ip, sni, seq_base):
    """Generate a QUIC connection (UDP on port 443)."""
    src_port = random.randint(49152, 65535)
    
    quic_data = create_quic_initial_packet(sni)
    eth = create_ethernet_header(user_mac, gateway_mac)
    udp = create_udp_header(src_port, 443, len(quic_data))
    ip = create_ip_header(user_ip, dst_ip, 17, len(udp) + len(quic_data))
    writer.write_packet(eth + ip + udp + quic_data)
    
    return seq_base


def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--stress':
        mode = 'stress'
    elif len(sys.argv) > 1 and sys.argv[1] == '--bandwidth':
        mode = 'bandwidth'
    else:
        mode = 'demo'
    
    writer = PCAPWriter('test_dpi.pcap')
    
    user_mac = '00:11:22:33:44:55'
    user_ip = '192.168.1.100'
    gateway_mac = 'aa:bb:cc:dd:ee:ff'
    
    # ========== TLS Connections (HTTPS) ==========
    tls_connections = [
        ('142.250.185.206', 'www.google.com', 443),
        ('142.250.185.110', 'www.youtube.com', 443),
        ('157.240.1.35', 'www.facebook.com', 443),
        ('157.240.1.174', 'www.instagram.com', 443),
        ('104.244.42.65', 'twitter.com', 443),
        ('52.94.236.248', 'www.amazon.com', 443),
        ('23.52.167.61', 'www.netflix.com', 443),
        ('140.82.114.4', 'github.com', 443),
        ('104.16.85.20', 'discord.com', 443),
        ('35.186.224.25', 'zoom.us', 443),
        ('35.186.227.140', 'web.telegram.org', 443),
        ('99.86.0.100', 'www.tiktok.com', 443),
        ('35.186.224.47', 'open.spotify.com', 443),
        ('192.0.78.24', 'www.cloudflare.com', 443),
        ('13.107.42.14', 'www.microsoft.com', 443),
        ('17.253.144.10', 'www.apple.com', 443),
        # New app signatures
        ('151.101.1.140', 'www.reddit.com', 443),
        ('151.101.65.140', 'www.twitch.tv', 443),
        ('108.174.10.10', 'www.linkedin.com', 443),
        ('23.235.43.160', 'www.pinterest.com', 443),
        ('151.101.129.69', 'stackoverflow.com', 443),
        ('108.177.119.100', 'chat.openai.com', 443),
        ('104.18.24.201', 'www.perplexity.ai', 443),
        ('13.107.42.14', 'teams.microsoft.com', 443),
        ('114.114.114.114', 'www.snapchat.com', 443),
    ]
    
    # ========== HTTP Connections (unencrypted) ==========
    http_connections = [
        ('93.184.216.34', 'example.com', 80),
        ('185.199.108.153', 'httpbin.org', 80),
        ('151.101.1.140', 'www.reddit.com', 80),
    ]
    
    # ========== QUIC/HTTP3 Connections ==========
    quic_connections = [
        ('142.250.185.206', 'www.google.com'),
        ('142.250.185.110', 'www.youtube.com'),
        ('157.240.1.35', 'www.facebook.com'),
    ]
    
    # ========== DNS Queries ==========
    dns_queries = [
        'www.google.com',
        'www.youtube.com',
        'www.facebook.com',
        'api.twitter.com',
        'www.reddit.com',
        'www.twitch.tv',
        'chat.openai.com',
        'www.perplexity.ai',
    ]
    
    # ========== Multiple User Simulation ==========
    users = [
        ('00:11:22:33:44:55', '192.168.1.100'),  # Main user
        ('00:11:22:33:44:66', '192.168.1.101'),  # Second user
        ('00:11:22:33:44:77', '192.168.1.102'),  # Third user
    ]
    
    seq_base = 1000
    
    # --- Generate test traffic based on mode ---
    
    if mode == 'stress':
        # Stress test: many connections to test throughput
        print("Generating stress test PCAP (500+ packets)...")
        multi_tls = [
            ('142.250.185.206', 'www.google.com', 443),
            ('142.250.185.110', 'www.youtube.com', 443),
            ('157.240.1.35', 'www.facebook.com', 443),
            ('104.244.42.65', 'twitter.com', 443),
            ('140.82.114.4', 'github.com', 443),
        ]
        for _ in range(15):
            for dst_ip, sni, dst_port in multi_tls:
                seq_base = make_tls_flow(writer, user_mac, user_ip, gateway_mac,
                                        dst_ip, sni, dst_port, seq_base)
        
    elif mode == 'bandwidth':
        # Bandwidth test: large payloads
        print("Generating bandwidth test PCAP (large payloads)...")
        for i in range(20):
            large_data = bytes([random.randint(0, 255) for _ in range(1400)])
            eth = create_ethernet_header(user_mac, gateway_mac)
            tcp = create_tcp_header(50000 + i, 443, seq_base, 1000, 0x18)
            ip = create_ip_header(user_ip, '142.250.185.206', 6, len(tcp) + len(large_data))
            writer.write_packet(eth + ip + tcp + large_data)
            seq_base += 1000
        
    # --- Standard demo traffic (always generated) ---
    
    # 1. Main user TLS traffic
    for dst_ip, sni, dst_port in tls_connections:
        seq_base = make_tls_flow(writer, user_mac, user_ip, gateway_mac,
                                dst_ip, sni, dst_port, seq_base)
    
    # 2. HTTP connections (unencrypted)
    for dst_ip, host, dst_port in http_connections:
        seq_base = make_http_flow(writer, user_mac, user_ip, gateway_mac,
                                 dst_ip, host, dst_port, seq_base)
    
    # 3. QUIC/HTTP3 connections (UDP port 443)
    for dst_ip, sni in quic_connections:
        seq_base = make_quic_flow(writer, user_mac, user_ip, gateway_mac,
                                 dst_ip, sni, seq_base)
    
    # 4. DNS queries
    dns_server = '8.8.8.8'
    for domain in dns_queries:
        src_port = random.randint(49152, 65535)
        dns_data = create_dns_query(domain)
        eth = create_ethernet_header(user_mac, gateway_mac)
        udp = create_udp_header(src_port, 53, len(dns_data))
        ip = create_ip_header(user_ip, dns_server, 17, len(udp) + len(dns_data))
        writer.write_packet(eth + ip + udp + dns_data)
    
    # 5. Second user traffic (different IP, different sites)
    user2_mac, user2_ip = users[1]
    for dst_ip, sni, dst_port in [
        ('172.217.0.100', 'www.google.com', 443),
        ('157.240.1.35', 'www.facebook.com', 443),
        ('140.82.114.4', 'github.com', 443),
    ]:
        seq_base = make_tls_flow(writer, user2_mac, user2_ip, gateway_mac,
                                dst_ip, sni, dst_port, seq_base)
    
    # 6. Blocked IP traffic (from 192.168.1.50 - blocked source)
    blocked_source_ip = '192.168.1.50'
    blocked_mac = '00:11:22:33:44:56'
    for i in range(5):
        src_port = random.randint(49152, 65535)
        dst_ip = '172.217.0.100'
        eth = create_ethernet_header(blocked_mac, gateway_mac)
        tcp = create_tcp_header(src_port, 443, seq_base, 0, 0x02)
        ip = create_ip_header(blocked_source_ip, dst_ip, 6, len(tcp))
        writer.write_packet(eth + ip + tcp)
        seq_base += 1000
    
    # 7. Blocked domain traffic (tiktok.com from second user)
    seq_base = make_tls_flow(writer, user2_mac, user2_ip, gateway_mac,
                           '99.86.0.100', 'www.tiktok.com', 443, seq_base)
    
    # 8. Some plain TCP traffic (non-TLS, non-HTTP)
    for i in range(3):
        src_port = random.randint(49152, 65535)
        eth = create_ethernet_header(user_mac, gateway_mac)
        tcp = create_tcp_header(src_port, 22, seq_base, 0, 0x02)  # SSH
        ip = create_ip_header(user_ip, '10.0.0.1', 6, len(tcp))
        writer.write_packet(eth + ip + tcp)
        
        # SSH data (encrypted, won't be classified)
        data = bytes([random.randint(0, 255) for _ in range(100)])
        tcp = create_tcp_header(src_port, 22, seq_base + 1, 1, 0x18)
        ip = create_ip_header(user_ip, '10.0.0.1', 6, len(tcp) + len(data))
        writer.write_packet(eth + ip + tcp + data)
        seq_base += 10000
    
    # 9. Non-HTTP port 80 traffic (won't match HTTP parser)
    for i, host in enumerate(['ftp.example.com', 'mail.example.com']):
        src_port = random.randint(49152, 65535)
        eth = create_ethernet_header(user_mac, gateway_mac)
        data = f"USER admin\r\n".encode()
        tcp = create_tcp_header(src_port, 21, seq_base, 0, 0x18)
        ip = create_ip_header(user_ip, '10.0.0.2', 6, len(tcp) + len(data))
        writer.write_packet(eth + ip + tcp + data)
        seq_base += 10000
    
    writer.close()
    
    # Summary
    total_tls = len(tls_connections) + 3 + 3 + 1  # main + user2 + blocked domain + repeated
    total_http = len(http_connections)
    total_quic = len(quic_connections)
    total_dns = len(dns_queries)
    total_blocked = 5
    total_other = 3 + 2  # SSH + FTP
    
    print(f"Created test_dpi.pcap with test traffic")
    print(f"  - {total_tls} TLS connections with SNI")
    print(f"  - {total_http} HTTP connections (Host header)")
    print(f"  - {total_quic} QUIC/HTTP3 connections")
    print(f"  - {total_dns} DNS queries")
    print(f"  - {total_blocked} packets from blocked IP")
    print(f"  - {total_other} other protocol packets (SSH, FTP)")
    print(f"  - Multiple user IPs (192.168.1.100, 192.168.1.101)")
    print(f"  - Multiple protocol detection methods (TLS SNI, HTTP Host, DNS, QUIC)")
    print(f"\nDetectable applications: 25+ including Google, YouTube, Facebook,")
    print(f"  Instagram, Twitter/X, Netflix, Amazon, GitHub, Reddit, Twitch,")
    print(f"  LinkedIn, Pinterest, StackOverflow, ChatGPT, Perplexity, and more!")
    
    if mode == 'stress':
        print(f"\nStress test mode: ~{total_tls * 4 + 20} total packets")
    elif mode == 'bandwidth':
        print(f"\nBandwidth test mode: includes 20 large (1400 byte) payloads")


if __name__ == '__main__':
    main()
