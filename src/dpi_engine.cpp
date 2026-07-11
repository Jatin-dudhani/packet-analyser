#include "dpi_engine.h"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <cstring>
#include <thread>
#include "web_dashboard.h"

namespace DPI {

// ============================================================================
// DPIEngine Implementation
// ============================================================================

DPIEngine::DPIEngine(const Config& config)
    : config_(config), output_queue_(10000) {
    
    std::cout << "\n";
    std::cout << "╔══════════════════════════════════════════════════════════════╗\n";
    std::cout << "║                    DPI ENGINE v1.0                            ║\n";
    std::cout << "║               Deep Packet Inspection System                   ║\n";
    std::cout << "╠══════════════════════════════════════════════════════════════╣\n";
    std::cout << "║ Configuration:                                                ║\n";
    std::cout << "║   Load Balancers:    " << std::setw(3) << config.num_load_balancers << "                                       ║\n";
    std::cout << "║   FPs per LB:        " << std::setw(3) << config.fps_per_lb << "                                       ║\n";
    std::cout << "║   Total FP threads:  " << std::setw(3) << (config.num_load_balancers * config.fps_per_lb) << "                                       ║\n";
    std::cout << "╚══════════════════════════════════════════════════════════════╝\n";
}

DPIEngine::~DPIEngine() {
    stop();
}

bool DPIEngine::initialize() {
    // Create rule manager
    rule_manager_ = std::make_unique<RuleManager>();
    
    // Load rules if specified
    if (!config_.rules_file.empty()) {
        rule_manager_->loadRules(config_.rules_file);
    }
    
    // Create output callback
    auto output_cb = [this](const PacketJob& job, PacketAction action) {
        handleOutput(job, action);
    };
    
    // Create FP manager (creates FP threads and their queues)
    int total_fps = config_.num_load_balancers * config_.fps_per_lb;
    fp_manager_ = std::make_unique<FPManager>(total_fps, rule_manager_.get(), output_cb);
    
    // Apply throttling if configured
    if (config_.throttle_bps > 0) {
        for (int i = 0; i < total_fps; i++) {
            fp_manager_->getFP(i).setThrottleBps(config_.throttle_bps / total_fps);
        }
        std::cout << "[DPIEngine] Throttling enabled: " << config_.throttle_bps 
                  << " bytes/sec total (" << (config_.throttle_bps / total_fps)
                  << " per FP)\n";
    }
    
    // Create LB manager (creates LB threads, connects to FP queues)
    lb_manager_ = std::make_unique<LBManager>(
        config_.num_load_balancers,
        config_.fps_per_lb,
        fp_manager_->getQueuePtrs()
    );
    
    // Create global connection table
    global_conn_table_ = std::make_unique<GlobalConnectionTable>(total_fps);
    for (int i = 0; i < total_fps; i++) {
        global_conn_table_->registerTracker(i, &fp_manager_->getFP(i).getConnectionTracker());
    }
    
    std::cout << "[DPIEngine] Initialized successfully\n";
    return true;
}

void DPIEngine::start() {
    if (running_) return;
    
    running_ = true;
    processing_complete_ = false;
    
    // Start output thread
    output_thread_ = std::thread(&DPIEngine::outputThreadFunc, this);
    
    // Start FP threads
    fp_manager_->startAll();
    
    // Start LB threads
    lb_manager_->startAll();
    
    // Start live stats thread
    if (config_.live_stats) {
        stats_thread_ = std::thread(&DPIEngine::statsThreadFunc, this);
    }
    
    // Start web dashboard
    if (config_.web_port > 0) {
        dashboard_ = std::make_unique<WebDashboard>(
            config_.web_port,
            [this]() { return getLiveStatsJSON(); },
            config_.dashboard_keepalive
        );
        dashboard_->start();
    }
    
    std::cout << "[DPIEngine] All threads started\n";
}

void DPIEngine::stop() {
    if (!running_) return;
    
    running_ = false;
    
    // Stop LB threads first (they feed FPs)
    if (lb_manager_) {
        lb_manager_->stopAll();
    }
    
    // Stop FP threads
    if (fp_manager_) {
        fp_manager_->stopAll();
    }
    
    // Stop output thread
    output_queue_.shutdown();
    if (output_thread_.joinable()) {
        output_thread_.join();
    }
    
    // Stop live stats thread
    if (stats_thread_.joinable()) {
        stats_thread_.join();
    }
    
    // Stop web dashboard (keepalive handled internally)
    dashboard_.reset();
    
    std::cout << "[DPIEngine] All threads stopped\n";
}

void DPIEngine::waitForCompletion() {
    // Wait for reader to finish
    if (reader_thread_.joinable()) {
        reader_thread_.join();
    }
    
    // Wait a bit for queues to drain
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    
    // Signal completion
    processing_complete_ = true;
}

bool DPIEngine::processFile(const std::string& input_file,
                            const std::string& output_file) {
    
    std::cout << "\n[DPIEngine] Processing: " << input_file << "\n";
    std::cout << "[DPIEngine] Output to:  " << output_file << "\n\n";
    
    // Initialize if not already done
    if (!rule_manager_) {
        if (!initialize()) {
            return false;
        }
    }
    
    // Open output file
    output_file_.open(output_file, std::ios::binary);
    if (!output_file_.is_open()) {
        std::cerr << "[DPIEngine] Error: Cannot open output file\n";
        return false;
    }
    
    // Start processing threads
    start();
    
    // Start reader thread
    reader_thread_ = std::thread(&DPIEngine::readerThreadFunc, this, input_file);
    
    // Wait for completion
    waitForCompletion();
    
    // Give some time for final packets to process
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    
    // Stop all threads
    stop();
    
    // Close output file
    if (output_file_.is_open()) {
        output_file_.close();
    }
    
    // Print final report
    if (config_.json_output) {
        std::cout << generateJSONReport();
    } else {
        std::cout << generateReport();
        std::cout << fp_manager_->generateClassificationReport();
    }
    
    // Keep dashboard alive after processing
    if (config_.web_port > 0 && config_.dashboard_keepalive > 0) {
        std::cout << "\n[Dashboard] Server stays up at http://localhost:" << config_.web_port
                  << " for " << config_.dashboard_keepalive << "s. Press Ctrl+C to exit.\n";
        int remain = config_.dashboard_keepalive;
        while (remain > 0 && running_) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            remain--;
        }
    }
    
    return true;
}

void DPIEngine::readerThreadFunc(const std::string& input_file) {
    PacketAnalyzer::PcapReader reader;
    
    if (!reader.open(input_file)) {
        std::cerr << "[Reader] Error: Cannot open input file\n";
        return;
    }
    
    // Write PCAP header to output
    writeOutputHeader(reader.getGlobalHeader());
    
    PacketAnalyzer::RawPacket raw;
    PacketAnalyzer::ParsedPacket parsed;
    uint32_t packet_id = 0;
    
    std::cout << "[Reader] Starting packet processing...\n";
    
    while (reader.readNextPacket(raw)) {
        // Parse the packet
        if (!PacketAnalyzer::PacketParser::parse(raw, parsed)) {
            continue;  // Skip unparseable packets
        }
        
        // Only process IP packets with TCP/UDP
        if (!parsed.has_ip || (!parsed.has_tcp && !parsed.has_udp)) {
            continue;
        }
        
        // Create packet job
        PacketJob job = createPacketJob(raw, parsed, packet_id++);
        
        // Update global stats
        stats_.total_packets++;
        stats_.total_bytes += raw.data.size();
        
        if (parsed.has_tcp) {
            stats_.tcp_packets++;
        } else if (parsed.has_udp) {
            stats_.udp_packets++;
        }
        
        // Send to appropriate LB based on hash
        LoadBalancer& lb = lb_manager_->getLBForPacket(job.tuple);
        lb.getInputQueue().push(std::move(job));
    }
    
    std::cout << "[Reader] Finished reading " << packet_id << " packets\n";
    reader.close();
}

PacketJob DPIEngine::createPacketJob(const PacketAnalyzer::RawPacket& raw,
                                      const PacketAnalyzer::ParsedPacket& parsed,
                                      uint32_t packet_id) {
    PacketJob job;
    job.packet_id = packet_id;
    job.ts_sec = raw.header.ts_sec;
    job.ts_usec = raw.header.ts_usec;
    
    // Set five-tuple - parse IP addresses from string back to uint32
    auto parseIP = [](const std::string& ip) -> uint32_t {
        uint32_t result = 0;
        int octet = 0;
        int shift = 0;
        for (char c : ip) {
            if (c == '.') {
                result |= (octet << shift);
                shift += 8;
                octet = 0;
            } else if (c >= '0' && c <= '9') {
                octet = octet * 10 + (c - '0');
            }
        }
        result |= (octet << shift);
        return result;
    };
    
    job.tuple.src_ip = parseIP(parsed.src_ip);
    job.tuple.dst_ip = parseIP(parsed.dest_ip);
    job.tuple.src_port = parsed.src_port;
    job.tuple.dst_port = parsed.dest_port;
    job.tuple.protocol = parsed.protocol;
    
    // TCP flags
    job.tcp_flags = parsed.tcp_flags;
    
    // Copy packet data
    job.data = raw.data;
    
    // Calculate offsets
    job.eth_offset = 0;
    job.ip_offset = 14;  // Ethernet header is 14 bytes
    
    // IP header length
    if (job.data.size() > 14) {
        uint8_t ip_ihl = job.data[14] & 0x0F;
        size_t ip_header_len = ip_ihl * 4;
        job.transport_offset = 14 + ip_header_len;
        
        // Transport header length
        if (parsed.has_tcp && job.data.size() > job.transport_offset) {
            uint8_t tcp_data_offset = (job.data[job.transport_offset + 12] >> 4) & 0x0F;
            size_t tcp_header_len = tcp_data_offset * 4;
            job.payload_offset = job.transport_offset + tcp_header_len;
        } else if (parsed.has_udp) {
            job.payload_offset = job.transport_offset + 8;  // UDP header is 8 bytes
        }
        
        if (job.payload_offset < job.data.size()) {
            job.payload_length = job.data.size() - job.payload_offset;
            job.payload_data = job.data.data() + job.payload_offset;
        }
    }
    
    return job;
}

void DPIEngine::outputThreadFunc() {
    while (running_ || !output_queue_.empty()) {
        auto job_opt = output_queue_.popWithTimeout(std::chrono::milliseconds(100));
        
        if (job_opt) {
            writeOutputPacket(*job_opt);
        }
    }
}

void DPIEngine::handleOutput(const PacketJob& job, PacketAction action) {
    if (action == PacketAction::DROP) {
        stats_.dropped_packets++;
        return;
    }
    
    stats_.forwarded_packets++;
    output_queue_.push(job);
}

bool DPIEngine::writeOutputHeader(const PacketAnalyzer::PcapGlobalHeader& header) {
    std::lock_guard<std::mutex> lock(output_mutex_);
    
    if (!output_file_.is_open()) return false;
    
    output_file_.write(reinterpret_cast<const char*>(&header), sizeof(header));
    return output_file_.good();
}

void DPIEngine::writeOutputPacket(const PacketJob& job) {
    std::lock_guard<std::mutex> lock(output_mutex_);
    
    if (!output_file_.is_open()) return;
    
    // Write packet header
    PacketAnalyzer::PcapPacketHeader pkt_header;
    pkt_header.ts_sec = job.ts_sec;
    pkt_header.ts_usec = job.ts_usec;
    pkt_header.incl_len = job.data.size();
    pkt_header.orig_len = job.data.size();
    
    output_file_.write(reinterpret_cast<const char*>(&pkt_header), sizeof(pkt_header));
    output_file_.write(reinterpret_cast<const char*>(job.data.data()), job.data.size());
}

// ============================================================================
// Rule Management API
// ============================================================================

void DPIEngine::blockIP(const std::string& ip) {
    if (rule_manager_) {
        rule_manager_->blockIP(ip);
    }
}

void DPIEngine::unblockIP(const std::string& ip) {
    if (rule_manager_) {
        rule_manager_->unblockIP(ip);
    }
}

void DPIEngine::blockApp(AppType app) {
    if (rule_manager_) {
        rule_manager_->blockApp(app);
    }
}

void DPIEngine::blockApp(const std::string& app_name) {
    for (int i = 0; i < static_cast<int>(AppType::APP_COUNT); i++) {
        if (appTypeToString(static_cast<AppType>(i)) == app_name) {
            blockApp(static_cast<AppType>(i));
            return;
        }
    }
    std::cerr << "[DPIEngine] Unknown app: " << app_name << "\n";
}

void DPIEngine::unblockApp(AppType app) {
    if (rule_manager_) {
        rule_manager_->unblockApp(app);
    }
}

void DPIEngine::unblockApp(const std::string& app_name) {
    for (int i = 0; i < static_cast<int>(AppType::APP_COUNT); i++) {
        if (appTypeToString(static_cast<AppType>(i)) == app_name) {
            unblockApp(static_cast<AppType>(i));
            return;
        }
    }
}

void DPIEngine::blockDomain(const std::string& domain) {
    if (rule_manager_) {
        rule_manager_->blockDomain(domain);
    }
}

void DPIEngine::unblockDomain(const std::string& domain) {
    if (rule_manager_) {
        rule_manager_->unblockDomain(domain);
    }
}

bool DPIEngine::loadRules(const std::string& filename) {
    if (rule_manager_) {
        return rule_manager_->loadRules(filename);
    }
    return false;
}

bool DPIEngine::saveRules(const std::string& filename) {
    if (rule_manager_) {
        return rule_manager_->saveRules(filename);
    }
    return false;
}

// ============================================================================
// Reporting
// ============================================================================

std::string DPIEngine::generateReport() const {
    std::ostringstream ss;
    
    ss << "\n╔══════════════════════════════════════════════════════════════╗\n";
    ss << "║                    DPI ENGINE STATISTICS                      ║\n";
    ss << "╠══════════════════════════════════════════════════════════════╣\n";
    
    ss << "║ PACKET STATISTICS                                             ║\n";
    ss << "║   Total Packets:      " << std::setw(12) << stats_.total_packets.load() << "                        ║\n";
    ss << "║   Total Bytes:        " << std::setw(12) << stats_.total_bytes.load() << "                        ║\n";
    ss << "║   TCP Packets:        " << std::setw(12) << stats_.tcp_packets.load() << "                        ║\n";
    ss << "║   UDP Packets:        " << std::setw(12) << stats_.udp_packets.load() << "                        ║\n";
    
    ss << "╠══════════════════════════════════════════════════════════════╣\n";
    ss << "║ FILTERING STATISTICS                                          ║\n";
    ss << "║   Forwarded:          " << std::setw(12) << stats_.forwarded_packets.load() << "                        ║\n";
    ss << "║   Dropped/Blocked:    " << std::setw(12) << stats_.dropped_packets.load() << "                        ║\n";
    
    if (stats_.total_packets > 0) {
        double drop_rate = 100.0 * stats_.dropped_packets.load() / stats_.total_packets.load();
        ss << "║   Drop Rate:          " << std::setw(11) << std::fixed << std::setprecision(2) << drop_rate << "%                        ║\n";
    }
    
    if (lb_manager_) {
        auto lb_stats = lb_manager_->getAggregatedStats();
        ss << "╠══════════════════════════════════════════════════════════════╣\n";
        ss << "║ LOAD BALANCER STATISTICS                                      ║\n";
        ss << "║   LB Received:        " << std::setw(12) << lb_stats.total_received << "                        ║\n";
        ss << "║   LB Dispatched:      " << std::setw(12) << lb_stats.total_dispatched << "                        ║\n";
    }
    
    if (fp_manager_) {
        auto fp_stats = fp_manager_->getAggregatedStats();
        ss << "╠══════════════════════════════════════════════════════════════╣\n";
        ss << "║ FAST PATH STATISTICS                                          ║\n";
        ss << "║   FP Processed:       " << std::setw(12) << fp_stats.total_processed << "                        ║\n";
        ss << "║   FP Forwarded:       " << std::setw(12) << fp_stats.total_forwarded << "                        ║\n";
        ss << "║   FP Dropped:         " << std::setw(12) << fp_stats.total_dropped << "                        ║\n";
        ss << "║   Active Connections: " << std::setw(12) << fp_stats.total_connections << "                        ║\n";
    }
    
    if (rule_manager_) {
        auto rule_stats = rule_manager_->getStats();
        ss << "╠══════════════════════════════════════════════════════════════╣\n";
        ss << "║ BLOCKING RULES                                                ║\n";
        ss << "║   Blocked IPs:        " << std::setw(12) << rule_stats.blocked_ips << "                        ║\n";
        ss << "║   Blocked Apps:       " << std::setw(12) << rule_stats.blocked_apps << "                        ║\n";
        ss << "║   Blocked Domains:    " << std::setw(12) << rule_stats.blocked_domains << "                        ║\n";
        ss << "║   Blocked Ports:      " << std::setw(12) << rule_stats.blocked_ports << "                        ║\n";
    }
    
    ss << "╚══════════════════════════════════════════════════════════════╝\n";
    
    return ss.str();
}

std::string DPIEngine::generateClassificationReport() const {
    if (fp_manager_) {
        return fp_manager_->generateClassificationReport();
    }
    return "";
}

std::string DPIEngine::generateJSONReport() const {
    std::ostringstream ss;
    
    ss << "{\n";
    ss << "  \"engine\": {\n";
    ss << "    \"version\": \"1.0\",\n";
    ss << "    \"load_balancers\": " << config_.num_load_balancers << ",\n";
    ss << "    \"fps_per_lb\": " << config_.fps_per_lb << ",\n";
    ss << "    \"total_fps\": " << (config_.num_load_balancers * config_.fps_per_lb) << "\n";
    ss << "  },\n";
    
    ss << "  \"packet_stats\": {\n";
    ss << "    \"total_packets\": " << stats_.total_packets.load() << ",\n";
    ss << "    \"total_bytes\": " << stats_.total_bytes.load() << ",\n";
    ss << "    \"tcp_packets\": " << stats_.tcp_packets.load() << ",\n";
    ss << "    \"udp_packets\": " << stats_.udp_packets.load() << ",\n";
    ss << "    \"forwarded\": " << stats_.forwarded_packets.load() << ",\n";
    ss << "    \"dropped\": " << stats_.dropped_packets.load();
    
    if (stats_.total_packets > 0) {
        double drop_rate = 100.0 * stats_.dropped_packets.load() / stats_.total_packets.load();
        ss << ",\n    \"drop_rate_pct\": " << std::fixed << std::setprecision(2) << drop_rate;
    }
    ss << "\n  }";
    
    if (lb_manager_) {
        auto lb_stats = lb_manager_->getAggregatedStats();
        ss << ",\n  \"load_balancers\": {\n";
        ss << "    \"received\": " << lb_stats.total_received << ",\n";
        ss << "    \"dispatched\": " << lb_stats.total_dispatched << "\n";
        ss << "  }";
    }
    
    if (fp_manager_) {
        auto fp_stats = fp_manager_->getAggregatedStats();
        ss << ",\n  \"fast_paths\": {\n";
        ss << "    \"processed\": " << fp_stats.total_processed << ",\n";
        ss << "    \"forwarded\": " << fp_stats.total_forwarded << ",\n";
        ss << "    \"dropped\": " << fp_stats.total_dropped << ",\n";
        ss << "    \"active_connections\": " << fp_stats.total_connections << "\n";
        ss << "  }";
    }
    
    if (rule_manager_) {
        auto rule_stats = rule_manager_->getStats();
        ss << ",\n  \"rules\": {\n";
        ss << "    \"blocked_ips\": " << rule_stats.blocked_ips << ",\n";
        ss << "    \"blocked_apps\": " << rule_stats.blocked_apps << ",\n";
        ss << "    \"blocked_domains\": " << rule_stats.blocked_domains << ",\n";
        ss << "    \"blocked_ports\": " << rule_stats.blocked_ports << "\n";
        ss << "  }";
    }
    
    // Add application distribution
    if (fp_manager_) {
        ss << ",\n  \"applications\": [\n";
        bool first = true;
        auto report = fp_manager_->generateClassificationReport();
        // Extract app counts from the formatted report (quick parse of the ASCII report)
        // For a proper JSON, we aggregate from FP connection trackers
        std::unordered_map<AppType, size_t> app_counts;
        size_t total = 0;
        for (int i = 0; i < config_.num_load_balancers * config_.fps_per_lb; i++) {
            fp_manager_->getFP(i).getConnectionTracker().forEach([&](const Connection& conn) {
                app_counts[conn.app_type]++;
                total++;
            });
        }
        std::vector<std::pair<AppType, size_t>> sorted_apps(app_counts.begin(), app_counts.end());
        std::sort(sorted_apps.begin(), sorted_apps.end(),
                  [](const auto& a, const auto& b) { return a.second > b.second; });
        for (const auto& pair : sorted_apps) {
            if (!first) ss << ",\n";
            first = false;
            double pct = total > 0 ? (100.0 * pair.second / total) : 0;
            ss << "    { \"app\": \"" << appTypeToString(pair.first)
               << "\", \"connections\": " << pair.second
               << ", \"pct\": " << std::fixed << std::setprecision(1) << pct << " }";
        }
        ss << "\n  ]";
    }
    
    ss << "\n}\n";
    return ss.str();
}

const DPIStats& DPIEngine::getStats() const {
    return stats_;
}

void DPIEngine::printStatus() const {
    std::cout << "\n--- Live Status ---\n";
    std::cout << "Packets: " << stats_.total_packets.load()
              << " | Forwarded: " << stats_.forwarded_packets.load()
              << " | Dropped: " << stats_.dropped_packets.load() << "\n";
    
    if (fp_manager_) {
        auto fp_stats = fp_manager_->getAggregatedStats();
        std::cout << "Connections: " << fp_stats.total_connections << "\n";
    }
}

// ============================================================================
// Live Stats Dashboard
// ============================================================================

void DPIEngine::statsThreadFunc() {
    auto last = std::chrono::steady_clock::now();
    uint64_t prev_packets = 0;

    while (running_) {
        std::this_thread::sleep_for(std::chrono::seconds(1));

        auto now = std::chrono::steady_clock::now();
        double elapsed = std::chrono::duration<double>(now - last).count();
        last = now;

        uint64_t total = stats_.total_packets.load();
        uint64_t fwd = stats_.forwarded_packets.load();
        uint64_t drop = stats_.dropped_packets.load();
        double rate = (total - prev_packets) / elapsed;
        prev_packets = total;

        // Clear line with carriage return
        std::cout << "\r\033[K";
        std::cout << "[Live] Packets: " << total
                  << " | Fwd: " << fwd
                  << " | Drop: " << drop
                  << " | Rate: " << std::fixed << std::setprecision(0) << rate << " pkt/s";
        std::cout.flush();
    }
    std::cout << "\n";
}

// ============================================================================
// Web Dashboard
// ============================================================================

std::string DPIEngine::getLiveStatsJSON() {
    std::ostringstream ss;

    uint64_t total = stats_.total_packets.load();
    uint64_t fwd = stats_.forwarded_packets.load();
    uint64_t drop = stats_.dropped_packets.load();

    ss << "{\n";
    ss << "  \"total_packets\": " << total << ",\n";
    ss << "  \"forwarded_packets\": " << fwd << ",\n";
    ss << "  \"dropped_packets\": " << drop << ",\n";
    ss << "  \"running\": " << (running_.load() ? "true" : "false") << ",\n";
    ss << "  \"processing_complete\": " << (processing_complete_.load() ? "true" : "false") << ",\n";

    if (fp_manager_) {
        auto fp_stats = fp_manager_->getAggregatedStats();
        ss << "  \"fp_processed\": " << fp_stats.total_processed << ",\n";
        ss << "  \"fp_forwarded\": " << fp_stats.total_forwarded << ",\n";
        ss << "  \"fp_dropped\": " << fp_stats.total_dropped << ",\n";
        ss << "  \"connections\": " << fp_stats.total_connections << ",\n";

        // App distribution
        ss << "  \"applications\": [\n";
        std::unordered_map<AppType, size_t> app_counts;
        size_t app_total = 0;
        for (int i = 0; i < config_.num_load_balancers * config_.fps_per_lb; i++) {
            fp_manager_->getFP(i).getConnectionTracker().forEach([&](const Connection& conn) {
                app_counts[conn.app_type]++;
                app_total++;
            });
        }
        std::vector<std::pair<AppType, size_t>> sorted_apps(app_counts.begin(), app_counts.end());
        std::sort(sorted_apps.begin(), sorted_apps.end(),
                  [](const auto& a, const auto& b) { return a.second > b.second; });
        bool first = true;
        for (const auto& pair : sorted_apps) {
            if (!first) ss << ",\n";
            first = false;
            double pct = app_total > 0 ? (100.0 * pair.second / app_total) : 0;
            ss << "    { \"app\": \"" << appTypeToString(pair.first)
               << "\", \"connections\": " << pair.second
               << ", \"pct\": " << std::fixed << std::setprecision(1) << pct << " }";
        }
        ss << "\n  ]\n";
    }

    ss << "}\n";
    return ss.str();
}



} // namespace DPI
