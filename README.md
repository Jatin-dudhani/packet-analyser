# DPI Engine - Deep Packet Inspection System


This document explains **everything** about this project - from basic networking concepts to the complete code architecture. After reading this, you should understand exactly how packets flow through the system without needing to read the code.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet (Simple Version)](#5-the-journey-of-a-packet-simple-version)
6. [The Journey of a Packet (Multi-threaded Version)](#6-the-journey-of-a-packet-multi-threaded-version)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI Extraction Works](#8-how-sni-extraction-works)
9. [How Blocking Works](#9-how-blocking-works)
10. [Building and Running](#10-building-and-running)
11. [Understanding the Output](#11-understanding-the-output)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP), DPI looks *inside* the packet payload.

### Real-World Uses:
- **ISPs**: Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises**: Block social media on office networks
- **Parental Controls**: Block inappropriate websites
- **Security**: Detect malware or intrusion attempts

### What Our DPI Engine Does:
```
User Traffic (PCAP) → [DPI Engine] → Filtered Traffic (PCAP)
                           ↓
                    - Identifies apps (YouTube, Facebook, etc.)
                    - Blocks based on rules
                    - Generates reports
```

---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple "layers":

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** - headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or "flow") is uniquely identified by 5 values:

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | 192.168.1.100 | Who is sending |
| Destination IP | 172.217.14.206 | Where it's going |
| Source Port | 54321 | Sender's application identifier |
| Destination Port | 443 | Service being accessed (443 = HTTPS) |
| Protocol | TCP (6) | TCP or UDP |

**Why is this important?** 
- All packets with the same 5-tuple belong to the same connection
- If we block one packet of a connection, we should block all of them
- This is how we "track" conversations between computers

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a "Client Hello" message
2. This message includes the domain name in **plaintext** (not encrypted yet!)
3. The server uses this to know which certificate to send

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension:
        └── Server Name: "www.youtube.com"  ← We extract THIS!
```

**This is the key to DPI**: Even though HTTPS is encrypted, the domain name is visible in the first packet!

---

## 3. Project Overview

### What This Project Does

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ Wireshark   │     │ DPI Engine  │     │ Output      │
│ Capture     │ ──► │             │ ──► │ PCAP        │
│ (input.pcap)│     │ - Parse     │     │ (filtered)  │
└─────────────┘     │ - Classify  │     └─────────────┘
                    │ - Block     │
                    │ - Report    │
                    └─────────────┘
```

### Two Versions

| Version | File | Use Case |
|---------|------|----------|
| Simple (Single-threaded) | `src/main_working.cpp` | Learning, small captures |
| Self-contained Multi-threaded | `src/dpi_mt.cpp` | Production, large captures (no extra deps) |
| Modular Multi-threaded | `src/main_dpi.cpp` + DPIEngine | Full feature set (JSON, throttle, save-rules) |

---

## 4. File Structure

```
packet_analyzer/
├── include/                    # Header files (declarations)
│   ├── pcap_reader.h          # PCAP file reading
│   ├── packet_parser.h        # Network protocol parsing
│   ├── sni_extractor.h        # TLS/HTTP/QUIC inspection
│   ├── types.h                # Data structures (FiveTuple, AppType, etc.)
│   ├── rule_manager.h         # Blocking rules (multi-threaded version)
│   ├── connection_tracker.h   # Flow tracking (multi-threaded version)
│   ├── load_balancer.h        # LB thread (multi-threaded version)
│   ├── fast_path.h            # FP thread (multi-threaded version)
│   ├── thread_safe_queue.h    # Thread-safe queue
│   └── dpi_engine.h           # Main orchestrator
│
├── src/                        # Implementation files
│   ├── pcap_reader.cpp        # PCAP file handling
│   ├── packet_parser.cpp      # Protocol parsing
│   ├── sni_extractor.cpp      # SNI/Host/QUIC/DNS extraction
│   ├── types.cpp              # Helper functions + app classification
│   ├── rule_manager.cpp       # Blocking rules + persistence
│   ├── connection_tracker.cpp # Flow tracking
│   ├── load_balancer.cpp      # Load balancer threads
│   ├── fast_path.cpp          # Fast path processors (with throttling)
│   ├── dpi_engine.cpp         # Main orchestrator (with JSON export)
│   ├── main_working.cpp       # ★ SIMPLE VERSION ★
│   ├── main_dpi.cpp           # ★ MODULAR MULTI-THREADED VERSION ★
│   └── dpi_mt.cpp             # ★ SELF-CONTAINED MULTI-THREADED VERSION ★
│
├── generate_test_pcap.py      # Creates test data (3 modes: demo, stress, bandwidth)
├── test_dpi.pcap              # Sample capture with various traffic
├── output.pcap                # Example filtered output
├── README.md                  # This file!
├── WINDOWS_SETUP.md           # Windows build guide
└── CMakeLists.txt             # CMake build configuration
```

---

## 5. The Journey of a Packet (Simple Version)

Let's trace a single packet through `main_working.cpp`:

### Step 1: Read PCAP File

```cpp
PcapReader reader;
reader.open("capture.pcap");
```

**What happens:**
1. Open the file in binary mode
2. Read the 24-byte global header (magic number, version, etc.)
3. Verify it's a valid PCAP file

**PCAP File Format:**
```
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ← Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ← Timestamp, length
│ Packet Data (variable)     │  ← Actual network bytes
├────────────────────────────┤
│ Packet Header (16 bytes)   │
│ Packet Data (variable)     │
├────────────────────────────┤
│ ... more packets ...       │
└────────────────────────────┘
```

### Step 2: Read Each Packet

```cpp
while (reader.readNextPacket(raw)) {
    // raw.data contains the packet bytes
    // raw.header contains timestamp and length
}
```

**What happens:**
1. Read 16-byte packet header
2. Read N bytes of packet data (N = header.incl_len)
3. Return false when no more packets

### Step 3: Parse Protocol Headers

```cpp
PacketParser::parse(raw, parsed);
```

**What happens (in packet_parser.cpp):**

```
raw.data bytes:
[0-13]   Ethernet Header
[14-33]  IP Header  
[34-53]  TCP Header
[54+]    Payload

After parsing:
parsed.src_mac  = "00:11:22:33:44:55"
parsed.dest_mac = "aa:bb:cc:dd:ee:ff"
parsed.src_ip   = "192.168.1.100"
parsed.dest_ip  = "172.217.14.206"
parsed.src_port = 54321
parsed.dest_port = 443
parsed.protocol = 6 (TCP)
parsed.has_tcp  = true
```

**Parsing the Ethernet Header (14 bytes):**
```
Bytes 0-5:   Destination MAC
Bytes 6-11:  Source MAC
Bytes 12-13: EtherType (0x0800 = IPv4)
```

**Parsing the IP Header (20+ bytes):**
```
Byte 0:      Version (4 bits) + Header Length (4 bits)
Byte 8:      TTL (Time To Live)
Byte 9:      Protocol (6=TCP, 17=UDP)
Bytes 12-15: Source IP
Bytes 16-19: Destination IP
```

**Parsing the TCP Header (20+ bytes):**
```
Bytes 0-1:   Source Port
Bytes 2-3:   Destination Port
Bytes 4-7:   Sequence Number
Bytes 8-11:  Acknowledgment Number
Byte 12:     Data Offset (header length)
Byte 13:     Flags (SYN, ACK, FIN, etc.)
```

### Step 4: Create Five-Tuple and Look Up Flow

```cpp
FiveTuple tuple;
tuple.src_ip = parseIP(parsed.src_ip);
tuple.dst_ip = parseIP(parsed.dest_ip);
tuple.src_port = parsed.src_port;
tuple.dst_port = parsed.dest_port;
tuple.protocol = parsed.protocol;

Flow& flow = flows[tuple];  // Get or create
```

**What happens:**
- The flow table is a hash map: `FiveTuple → Flow`
- If this 5-tuple exists, we get the existing flow
- If not, a new flow is created
- All packets with the same 5-tuple share the same flow

### Step 5: Extract SNI (Deep Packet Inspection)

```cpp
// For HTTPS traffic (port 443)
if (pkt.tuple.dst_port == 443 && pkt.payload_length > 5) {
    auto sni = SNIExtractor::extract(payload, payload_length);
    if (sni) {
        flow.sni = *sni;                    // "www.youtube.com"
        flow.app_type = sniToAppType(*sni); // AppType::YOUTUBE
    }
}
```

**What happens (in sni_extractor.cpp):**

1. **Check if it's a TLS Client Hello:**
   ```
   Byte 0: Content Type = 0x16 (Handshake) ✓
   Byte 5: Handshake Type = 0x01 (Client Hello) ✓
   ```

2. **Navigate to Extensions:**
   ```
   Skip: Version, Random, Session ID, Cipher Suites, Compression
   ```

3. **Find SNI Extension (type 0x0000):**
   ```
   Extension Type: 0x0000 (SNI)
   Extension Length: N
   SNI List Length: M
   SNI Type: 0x00 (hostname)
   SNI Length: L
   SNI Value: "www.youtube.com"  ← FOUND!
   ```

4. **Map SNI to App Type:**
   ```cpp
   // In types.cpp
   if (sni.find("youtube") != std::string::npos) {
       return AppType::YOUTUBE;
   }
   ```

### Step 6: Check Blocking Rules

```cpp
if (rules.isBlocked(tuple.src_ip, flow.app_type, flow.sni)) {
    flow.blocked = true;
}
```

**What happens:**
```cpp
// Check IP blacklist
if (blocked_ips.count(src_ip)) return true;

// Check app blacklist
if (blocked_apps.count(app)) return true;

// Check domain blacklist (substring match)
for (const auto& dom : blocked_domains) {
    if (sni.find(dom) != std::string::npos) return true;
}

return false;
```

### Step 7: Forward or Drop

```cpp
if (flow.blocked) {
    dropped++;
    // Don't write to output
} else {
    forwarded++;
    // Write packet to output file
    output.write(packet_header);
    output.write(packet_data);
}
```

### Step 8: Generate Report

After processing all packets:
```cpp
// Count apps
for (const auto& [tuple, flow] : flows) {
    app_stats[flow.app_type]++;
}

// Print report
"YouTube: 150 packets (15%)"
"Facebook: 80 packets (8%)"
...
```

---

## 6. The Journey of a Packet (Multi-threaded Version)

The multi-threaded version (`dpi_mt.cpp`) adds **parallelism** for high performance:

### Architecture Overview

```
                    ┌─────────────────┐
                    │  Reader Thread  │
                    │  (reads PCAP)   │
                    └────────┬────────┘
                             │
              ┌──────────────┴──────────────┐
              │      hash(5-tuple) % 2      │
              ▼                             ▼
    ┌─────────────────┐           ┌─────────────────┐
    │  LB0 Thread     │           │  LB1 Thread     │
    │  (Load Balancer)│           │  (Load Balancer)│
    └────────┬────────┘           └────────┬────────┘
             │                             │
      ┌──────┴──────┐               ┌──────┴──────┐
      │hash % 2     │               │hash % 2     │
      ▼             ▼               ▼             ▼
┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
│FP0 Thread│ │FP1 Thread│   │FP2 Thread│ │FP3 Thread│
│(Fast Path)│ │(Fast Path)│   │(Fast Path)│ │(Fast Path)│
└─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
      │            │              │            │
      └────────────┴──────────────┴────────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │   Output Queue        │
              └───────────┬───────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │  Output Writer Thread │
              │  (writes to PCAP)     │
              └───────────────────────┘
```

### Why This Design?

1. **Load Balancers (LBs):** Distribute work across FPs
2. **Fast Paths (FPs):** Do the actual DPI processing
3. **Consistent Hashing:** Same 5-tuple always goes to same FP

**Why consistent hashing matters:**
```
Connection: 192.168.1.100:54321 → 142.250.185.206:443

Packet 1 (SYN):         hash → FP2
Packet 2 (SYN-ACK):     hash → FP2  (same FP!)
Packet 3 (Client Hello): hash → FP2  (same FP!)
Packet 4 (Data):        hash → FP2  (same FP!)

All packets of this connection go to FP2.
FP2 can track the flow state correctly.
```

### Detailed Flow

#### Step 1: Reader Thread

```cpp
// Main thread reads PCAP
while (reader.readNextPacket(raw)) {
    Packet pkt = createPacket(raw);
    
    // Hash to select Load Balancer
    size_t lb_idx = hash(pkt.tuple) % num_lbs;
    
    // Push to LB's queue
    lbs_[lb_idx]->queue().push(pkt);
}
```

#### Step 2: Load Balancer Thread

```cpp
void LoadBalancer::run() {
    while (running_) {
        // Pop from my input queue
        auto pkt = input_queue_.pop();
        
        // Hash to select Fast Path
        size_t fp_idx = hash(pkt.tuple) % num_fps_;
        
        // Push to FP's queue
        fps_[fp_idx]->queue().push(pkt);
    }
}
```

#### Step 3: Fast Path Thread

```cpp
void FastPath::run() {
    while (running_) {
        // Pop from my input queue
        auto pkt = input_queue_.pop();
        
        // Look up flow (each FP has its own flow table)
        Flow& flow = flows_[pkt.tuple];
        
        // Classify (SNI extraction)
        classifyFlow(pkt, flow);
        
        // Check rules
        if (rules_->isBlocked(pkt.tuple.src_ip, flow.app_type, flow.sni)) {
            stats_->dropped++;
        } else {
            // Forward: push to output queue
            output_queue_->push(pkt);
        }
    }
}
```

#### Step 4: Output Writer Thread

```cpp
void outputThread() {
    while (running_ || output_queue_.size() > 0) {
        auto pkt = output_queue_.pop();
        
        // Write to output file
        output_file.write(packet_header);
        output_file.write(pkt.data);
    }
}
```

### Thread-Safe Queue

The magic that makes multi-threading work:

```cpp
template<typename T>
class TSQueue {
    std::queue<T> queue_;
    std::mutex mutex_;
    std::condition_variable not_empty_;
    std::condition_variable not_full_;
    
    void push(T item) {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push(item);
        not_empty_.notify_one();  // Wake up waiting consumer
    }
    
    T pop() {
        std::unique_lock<std::mutex> lock(mutex_);
        not_empty_.wait(lock, [&]{ return !queue_.empty(); });
        T item = queue_.front();
        queue_.pop();
        return item;
    }
};
```

**How it works:**
- `push()`: Producer adds item, signals waiting consumers
- `pop()`: Consumer waits until item available, then takes it
- `mutex`: Only one thread can access at a time
- `condition_variable`: Efficient waiting (no busy-loop)

---

## 7. Deep Dive: Each Component

### pcap_reader.h / pcap_reader.cpp

**Purpose:** Read network captures saved by Wireshark

**Key structures:**
```cpp
struct PcapGlobalHeader {
    uint32_t magic_number;   // 0xa1b2c3d4 identifies PCAP
    uint16_t version_major;  // Usually 2
    uint16_t version_minor;  // Usually 4
    uint32_t snaplen;        // Max packet size captured
    uint32_t network;        // 1 = Ethernet
};

struct PcapPacketHeader {
    uint32_t ts_sec;         // Timestamp (seconds)
    uint32_t ts_usec;        // Timestamp (microseconds)
    uint32_t incl_len;       // Bytes saved in file
    uint32_t orig_len;       // Original packet size
};
```

**Key functions:**
- `open(filename)`: Open PCAP, validate header
- `readNextPacket(raw)`: Read next packet into buffer
- `close()`: Clean up

### packet_parser.h / packet_parser.cpp

**Purpose:** Extract protocol fields from raw bytes

**Key function:**
```cpp
bool PacketParser::parse(const RawPacket& raw, ParsedPacket& parsed) {
    parseEthernet(...);  // Extract MACs, EtherType
    parseIPv4(...);      // Extract IPs, protocol, TTL
    parseTCP(...);       // Extract ports, flags, seq numbers
    // OR
    parseUDP(...);       // Extract ports
}
```

**Important concepts:**

*Network Byte Order:* Network protocols use big-endian (most significant byte first). Your computer might use little-endian. We use `ntohs()` and `ntohl()` to convert:
```cpp
// ntohs = Network TO Host Short (16-bit)
uint16_t port = ntohs(*(uint16_t*)(data + offset));

// ntohl = Network TO Host Long (32-bit)
uint32_t seq = ntohl(*(uint32_t*)(data + offset));
```

### sni_extractor.h / sni_extractor.cpp

**Purpose:** Extract domain names from TLS, HTTP, QUIC, and DNS

**For TLS (HTTPS):**
```cpp
std::optional<std::string> SNIExtractor::extract(
    const uint8_t* payload, 
    size_t length
) {
    // 1. Verify TLS record header
    // 2. Verify Client Hello handshake
    // 3. Skip to extensions
    // 4. Find SNI extension (type 0x0000)
    // 5. Extract hostname string
}
```

**For HTTP:**
```cpp
std::optional<std::string> HTTPHostExtractor::extract(
    const uint8_t* payload,
    size_t length
) {
    // 1. Verify HTTP request (GET, POST, etc.)
    // 2. Search for "Host: " header
    // 3. Extract value until newline
}
```

**For QUIC/HTTP3 (UDP port 443):**
```cpp
std::optional<std::string> QUICSNIExtractor::extract(
    const uint8_t* payload, size_t length
) {
    // 1. Parse QUIC long header (Initial packet type)
    // 2. Skip connection IDs, token, packet number
    // 3. Parse CRYPTO frame to find TLS Client Hello
    // 4. Fallback: search for TLS record header pattern
}
```

**For DNS:**
```cpp
std::optional<std::string> DNSExtractor::extractQuery(
    const uint8_t* payload, size_t length
) {
    // 1. Verify DNS query (not response)
    // 2. Parse DNS label format
    // 3. Reconstruct domain name
}
```

### types.h / types.cpp

**Purpose:** Define data structures used throughout

**FiveTuple:**
```cpp
struct FiveTuple {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
    
    bool operator==(const FiveTuple& other) const;
};
```

**AppType (25+ detectable applications):**
```cpp
enum class AppType {
    UNKNOWN, HTTP, HTTPS, DNS, TLS, QUIC,
    GOOGLE, YOUTUBE, FACEBOOK, TWITTER, INSTAGRAM,
    NETFLIX, AMAZON, MICROSOFT, APPLE, WHATSAPP,
    TELEGRAM, TIKTOK, SPOTIFY, ZOOM, DISCORD,
    GITHUB, CLOUDFLARE, REDDIT, TWITCH, LINKEDIN,
    PINTEREST, STACKOVERFLOW, SNAPCHAT, TEAMS,
    CHATGPT, OPENAI, PERPLEXITY,
    APP_COUNT
};
```

**sniToAppType function:**
```cpp
AppType sniToAppType(const std::string& sni) {
    if (sni.find("youtube") != std::string::npos) 
        return AppType::YOUTUBE;
    if (sni.find("facebook") != std::string::npos) 
        return AppType::FACEBOOK;
    if (sni.find("reddit") != std::string::npos)
        return AppType::REDDIT;
    if (sni.find("chatgpt") != std::string::npos ||
        sni.find("openai") != std::string::npos)
        return AppType::CHATGPT;
    if (sni.find("perplexity") != std::string::npos)
        return AppType::PERPLEXITY;
    // ... 25+ patterns total
}
```

---

## 8. How SNI Extraction Works

### The TLS Handshake

When you visit `https://www.youtube.com`:

```
┌──────────┐                              ┌──────────┐
│  Browser │                              │  Server  │
└────┬─────┘                              └────┬─────┘
     │                                         │
     │ ──── Client Hello ─────────────────────►│
     │      (includes SNI: www.youtube.com)    │
     │                                         │
     │ ◄─── Server Hello ───────────────────── │
     │      (includes certificate)             │
     │                                         │
     │ ──── Key Exchange ─────────────────────►│
     │                                         │
     │ ◄═══ Encrypted Data ══════════════════► │
     │      (from here on, everything is       │
     │       encrypted - we can't see it)      │
```

**We can only extract SNI from the Client Hello!**

### TLS Client Hello Structure

```
Byte 0:     Content Type = 0x16 (Handshake)
Bytes 1-2:  Version = 0x0301 (TLS 1.0)
Bytes 3-4:  Record Length

-- Handshake Layer --
Byte 5:     Handshake Type = 0x01 (Client Hello)
Bytes 6-8:  Handshake Length

-- Client Hello Body --
Bytes 9-10:  Client Version
Bytes 11-42: Random (32 bytes)
Byte 43:     Session ID Length (N)
Bytes 44 to 44+N: Session ID
... Cipher Suites ...
... Compression Methods ...

-- Extensions --
Bytes X-X+1: Extensions Length
For each extension:
    Bytes: Extension Type (2)
    Bytes: Extension Length (2)
    Bytes: Extension Data

-- SNI Extension (Type 0x0000) --
Extension Type: 0x0000
Extension Length: L
  SNI List Length: M
  SNI Type: 0x00 (hostname)
  SNI Length: K
  SNI Value: "www.youtube.com" ← THE GOAL!
```

### SNI Extraction Code (Simplified)

```cpp
std::optional<std::string> SNIExtractor::extract(
    const uint8_t* payload, size_t length
) {
    // Check TLS record header
    if (payload[0] != 0x16) return std::nullopt;  // Not handshake
    if (payload[5] != 0x01) return std::nullopt;  // Not Client Hello
    
    size_t offset = 43;  // Skip to session ID
    
    // Skip Session ID
    uint8_t session_len = payload[offset];
    offset += 1 + session_len;
    
    // Skip Cipher Suites
    uint16_t cipher_len = readUint16BE(payload + offset);
    offset += 2 + cipher_len;
    
    // Skip Compression Methods
    uint8_t comp_len = payload[offset];
    offset += 1 + comp_len;
    
    // Read Extensions Length
    uint16_t ext_len = readUint16BE(payload + offset);
    offset += 2;
    
    // Search for SNI extension
    size_t ext_end = offset + ext_len;
    while (offset + 4 <= ext_end) {
        uint16_t ext_type = readUint16BE(payload + offset);
        uint16_t ext_data_len = readUint16BE(payload + offset + 2);
        offset += 4;
        
        if (ext_type == 0x0000) {  // SNI!
            // Parse SNI structure
            uint16_t sni_len = readUint16BE(payload + offset + 3);
            return std::string(
                (char*)(payload + offset + 5), 
                sni_len
            );
        }
        
        offset += ext_data_len;
    }
    
    return std::nullopt;  // SNI not found
}
```

### QUIC/HTTP3 SNI Extraction

QUIC (used by HTTP/3) runs over UDP on port 443. The TLS handshake is embedded inside QUIC Initial packets within CRYPTO frames:

```
QUIC Initial Packet (UDP):
  Byte 0:     Header Form (1) | Fixed (1) | Type (2) | Reserved (4)
  Bytes 1-4:  Version (e.g., 0x00000001 for QUIC v1)
  Bytes 5+:   DCID Length + DCID + SCID Length + SCID
              Token Length + Token + Length + Packet Number
              ┌────────────────────────────────────────┐
              │ CRYPTO Frame (type 0x06):              │
              │   Offset + Length + TLS Client Hello   │
              │   (which contains the SNI!)            │
              └────────────────────────────────────────┘
```

The `QUICSNIExtractor` parses the QUIC long header, navigates connection IDs, finds the CRYPTO frame, and extracts the TLS Client Hello within it — all without needing QUIC decryption keys, since the Initial packet's CRYPTO data is not encrypted with 1-RTT keys.

---

## 9. How Blocking Works

### Rule Types

| Rule Type | Example | What it Blocks |
|-----------|---------|----------------|
| IP | `192.168.1.50` | All traffic from this source |
| App | `YouTube` | All YouTube connections |
| Domain | `tiktok` | Any SNI containing "tiktok" |
| Port | `443` | All traffic to this destination port |

### The Blocking Flow

```
Packet arrives
      │
      ▼
┌─────────────────────────────────┐
│ Is source IP in blocked list?  │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Is app type in blocked list?   │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Does SNI match blocked domain? │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
            FORWARD
```

### Flow-Based Blocking

**Important:** We block at the *flow* level, not packet level.

```
Connection to YouTube:
  Packet 1 (SYN)           → No SNI yet, FORWARD
  Packet 2 (SYN-ACK)       → No SNI yet, FORWARD  
  Packet 3 (ACK)           → No SNI yet, FORWARD
  Packet 4 (Client Hello)  → SNI: www.youtube.com
                           → App: YOUTUBE (blocked!)
                           → Mark flow as BLOCKED
                           → DROP this packet
  Packet 5 (Data)          → Flow is BLOCKED → DROP
  Packet 6 (Data)          → Flow is BLOCKED → DROP
  ...all subsequent packets → DROP
```

**Why this approach?**
- We can't identify the app until we see the Client Hello
- Once identified, we block all future packets of that flow
- The connection will fail/timeout on the client

---

## 10. Building and Running

### Prerequisites

- **macOS/Linux** with C++17 compiler
- **g++** or **clang++**
- No external libraries needed!

### Build Using CMake (recommended)

```bash
mkdir build && cd build
cmake ..
cmake --build . -j
# Binaries: dpi_simple, dpi_mt, dpi_full, test_core
```

Run tests:
```bash
./test_core      # or: cmake --build . --target check
```

### Build Manually (no CMake required)

**Simple Version (single-threaded, best for learning):**
```bash
g++ -std=c++17 -O2 -I include -o dpi_simple \
    src/main_simple.cpp \
    src/pcap_reader.cpp \
    src/packet_parser.cpp \
    src/sni_extractor.cpp \
    src/types.cpp
```

**Self-contained Multi-threaded Version (recommended):**
```bash
g++ -std=c++17 -pthread -O2 -I include -o dpi_mt \
    src/dpi_mt.cpp \
    src/pcap_reader.cpp \
    src/packet_parser.cpp \
    src/sni_extractor.cpp \
    src/types.cpp \
    src/fast_path.cpp \
    src/load_balancer.cpp \
    src/connection_tracker.cpp \
    src/rule_manager.cpp \
    src/web_dashboard.cpp
```

**Modular Multi-threaded Version (full DPIEngine with all features):**
```bash
g++ -std=c++17 -pthread -O2 -I include -o dpi_full \
    src/main_dpi.cpp \
    src/dpi_engine.cpp \
    src/pcap_reader.cpp \
    src/packet_parser.cpp \
    src/sni_extractor.cpp \
    src/types.cpp \
    src/fast_path.cpp \
    src/load_balancer.cpp \
    src/connection_tracker.cpp \
    src/rule_manager.cpp \
    src/web_dashboard.cpp
```

**Unit tests:**
```bash
g++ -std=c++17 -I include -o test_core \
    tests/test_core.cpp \
    src/types.cpp \
    src/sni_extractor.cpp
```

### Running

**Basic usage:**
```bash
./dpi_mt test_dpi.pcap output.pcap
```

**With blocking:**
```bash
./dpi_mt test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

**Live console statistics (updates every second):**
```bash
./dpi_mt test_dpi.pcap output.pcap --live-stats
# Shows: [Live] Packets: 446 | Fwd: 446 | Drop: 0 | Rate: 445 pkt/s
```

**Web dashboard (live browser UI):**
```bash
./dpi_mt test_dpi.pcap output.pcap --web-dashboard 8080
# Open http://localhost:8080/ in your browser
```

**Both together with custom keep-alive (30s):**
```bash
./dpi_mt test_dpi.pcap output.pcap --live-stats --web-dashboard 8080 --dashboard-keepalive 30
```

**JSON report output (dpi_full):**
```bash
./dpi_full test_dpi.pcap output.pcap --json
```

**Bandwidth throttling (limit to 100 KB/s, dpi_full):**
```bash
./dpi_full test_dpi.pcap output.pcap --throttle 100000
```

**Persistent rules (save/load from file, dpi_full):**
```bash
# Save rules after processing
./dpi_full test_dpi.pcap output.pcap \
    --block-app YouTube --save-rules myrules.txt

# Load rules from file
./dpi_full test_dpi.pcap output.pcap --rules myrules.txt
```

**Configure threads:**
```bash
./dpi_mt test_dpi.pcap output.pcap --lbs 4 --fps 4
# Creates 4 LB threads × 4 FP threads = 16 processing threads
```

### Creating Test Data

**Demo mode (standard test with 25+ detectable apps):**
```bash
python3 generate_test_pcap.py
```

**Stress test (500+ packets for throughput testing):**
```bash
python3 generate_test_pcap.py --stress
```

**Bandwidth test (large payloads for throttling demo):**
```bash
python3 generate_test_pcap.py --bandwidth
```

---

## 11. Understanding the Output

### Sample Output

```
╔══════════════════════════════════════════════════════════════╗
║              DPI ENGINE v2.0 (Multi-threaded)                 ║
╠══════════════════════════════════════════════════════════════╣
║ Load Balancers:  2    FPs per LB:  2    Total FPs:  4        ║
╚══════════════════════════════════════════════════════════════╝

[Rules] Blocked app: YouTube
[Rules] Blocked app: TikTok
[Rules] Blocked IP: 192.168.1.50
[Rules] Blocked domain: facebook

[Reader] Processing packets...
[Reader] Done reading 146 packets

╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                        ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:               146                           ║
║ Total Bytes:               11370                           ║
║ TCP Packets:                 135                           ║
║ UDP Packets:                  11                           ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                   136                           ║
║ Dropped:                      10                           ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATISTICS                                             ║
║   LB0 dispatched:             74                           ║
║   LB1 dispatched:             72                           ║
║   FP0 processed:              74                           ║
║   FP1 processed:               0                           ║
║   FP2 processed:               0                           ║
║   FP3 processed:              72                           ║
╠══════════════════════════════════════════════════════════════╣
║                   APPLICATION BREAKDOWN                       ║
╠══════════════════════════════════════════════════════════════╣
║ HTTPS                68  46.6% #########                     ║
║ Unknown              37  25.3% #####                         ║
║ DNS                   8   5.5% #                             ║
║ Twitter/X             8   5.5% #                             ║
║ HTTP                  3   2.1%                               ║
║ TikTok                2   1.4% (BLOCKED)                     ║
║ GitHub                2   1.4%                               ║
║ Google                2   1.4%                               ║
║ Facebook              2   1.4% (BLOCKED)                     ║
║ StackOverflow         1   0.7%                               ║
║ Twitch                1   0.7%                               ║
║ ChatGPT               1   0.7%                               ║
║ LinkedIn              1   0.7%                               ║
║ ...                     ...                                  ║
╚══════════════════════════════════════════════════════════════╝

[Detected Domains/SNIs]
  - www.youtube.com -> YouTube (BLOCKED)
  - chat.openai.com -> ChatGPT
  - stackoverflow.com -> StackOverflow
  - www.twitch.tv -> Twitch
  - www.perplexity.ai -> Perplexity
  - www.linkedin.com -> LinkedIn
  - github.com -> GitHub
  - www.facebook.com -> Facebook (BLOCKED)
  - www.tiktok.com -> TikTok (BLOCKED)
  ...
```

### What Each Section Means

| Section | Meaning |
|---------|---------|
| Configuration | Number of threads created, throttling status |
| Rules | Which blocking rules are active |
| Total Packets | Packets read from input file |
| Forwarded | Packets written to output file |
| Dropped | Packets blocked (not written) |
| Thread Statistics | Work distribution across LBs and FPs |
| Blocking Rules | Count of IP/App/Domain/Port block rules |
| Application Breakdown | Traffic classification results (25+ app types) |
| Detected SNIs | Actual domain names found from TLS/QUIC/HTTP/DNS |

---

## 12. Extending the Project

### Already Implemented Features

The following improvements have been implemented on top of the base project:

1. **✅ 25+ App Signatures** — Detection for Reddit, Twitch, LinkedIn, Pinterest, StackOverflow, Snapchat, Microsoft Teams, ChatGPT, OpenAI, Perplexity, and more

2. **✅ Bandwidth Throttling** — `--throttle <bps>` option limits throughput by delaying packets instead of dropping them

3. **✅ QUIC/HTTP3 Support** — Parses QUIC Initial packets (RFC 9000), navigates CRYPTO frames to extract TLS Client Hello and SNI from UDP port 443 traffic

4. **✅ Persistent Rules** — `--rules <file>` to load and `--save-rules <file>` to save blocking rules

5. **✅ JSON Report Export** — `--json` flag outputs structured machine-readable reports

6. **✅ Enhanced Test Generator** — `generate_test_pcap.py` supports `--stress` (500+ packets) and `--bandwidth` (large payloads) modes with 25+ simulated app scenarios

7. **✅ Live Statistics Dashboard** — `--live-stats` flag prints per-second console updates showing packet count, forward/drop breakdown, and rate:
    ```
    [Live] Packets: 446 | Fwd: 446 | Drop: 0 | Rate: 445 pkt/s
    ```

8. **✅ Web Dashboard** — `--web-dashboard <port>` flag starts an embedded HTTP server that serves:
    - **`/`** — Dark-themed HTML dashboard with real-time cards, packet rate sparkline (canvas), and application bar chart
    - **`/stats`** — JSON API with live statistics and app distribution
    - Dashboard auto-refreshes every 1 second via `fetch('/stats')`

    ```
    ┌─────────────────────┐
    │   DPI Engine        │─── HTTP Server ───► Browser at
    │   Process Packets   │    (embedded)       http://localhost:8080/
    │   ├─ /stats (JSON)  │                       ├─ Cards (packets,
    │   └─ / (HTML)       │                       │   forwarded, dropped)
    └─────────────────────┘                       ├─ Rate sparkline
                                                  └─ App bar chart
    ```

### Ideas for Further Improvement

1. **Real-time PCAP Capture** — Use libpcap or native APIs to capture directly from network interfaces instead of reading files

2. **TLS Fingerprinting (JA3)** — Identify applications by TLS handshake parameters even without SNI (useful for VPN/proxy traffic)

3. **Machine Learning Classification** — Train a model on packet features (size, timing, TLS parameters) for app identification without SNI dependency

---

## Summary

This DPI engine demonstrates:

1. **Network Protocol Parsing** - Understanding packet structure (Ethernet, IP, TCP, UDP, TLS, QUIC)
2. **Deep Packet Inspection** - Looking inside encrypted connections via SNI extraction
3. **Application Classification** - Identifying 25+ applications from domain patterns
4. **Flow Tracking** - Managing stateful connections across packets
5. **Multi-threaded Architecture** - Scaling with thread pools (Reader → LB → FP → Writer)
6. **Rule Engine** - Blocking by IP, application, domain, or port with persistence
7. **Performance Controls** - Bandwidth throttling, thread configuration, JSON export
8. **Live Dashboard** - Per-second console stats and embedded web UI with real-time charts

---

## Questions?

If you have questions about any part of this project, the code is well-commented and follows the same flow described in this document. Start with the simple version (`main_working.cpp`) to understand the concepts, then move to the multi-threaded version (`dpi_mt.cpp`) to see how parallelism is added.

Happy learning! 🚀
