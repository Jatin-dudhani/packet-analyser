#include <cassert>
#include <iostream>
#include <string>
#include <cstring>
#include <cstdint>
#include <vector>
#include <optional>

#include "types.h"
#include "sni_extractor.h"

using namespace DPI;

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { std::cout << "  " << name << "... "; } while(0)
#define PASS() do { std::cout << "PASS\n"; tests_passed++; } while(0)
#define FAIL(msg) do { std::cout << "FAIL: " << msg << "\n"; tests_failed++; } while(0)

static void test_app_type_to_string() {
    TEST("UNKNOWN -> \"Unknown\"");
    if (appTypeToString(AppType::UNKNOWN) == "Unknown") PASS(); else FAIL("got " + appTypeToString(AppType::UNKNOWN));

    TEST("HTTP -> \"HTTP\"");
    if (appTypeToString(AppType::HTTP) == "HTTP") PASS(); else FAIL("got " + appTypeToString(AppType::HTTP));

    TEST("HTTPS -> \"HTTPS\"");
    if (appTypeToString(AppType::HTTPS) == "HTTPS") PASS(); else FAIL("got " + appTypeToString(AppType::HTTPS));

    TEST("YOUTUBE -> \"YouTube\"");
    if (appTypeToString(AppType::YOUTUBE) == "YouTube") PASS(); else FAIL("got " + appTypeToString(AppType::YOUTUBE));

    TEST("GOOGLE -> \"Google\"");
    if (appTypeToString(AppType::GOOGLE) == "Google") PASS(); else FAIL("got " + appTypeToString(AppType::GOOGLE));

    TEST("FACEBOOK -> \"Facebook\"");
    if (appTypeToString(AppType::FACEBOOK) == "Facebook") PASS(); else FAIL("got " + appTypeToString(AppType::FACEBOOK));

    TEST("NETFLIX -> \"Netflix\"");
    if (appTypeToString(AppType::NETFLIX) == "Netflix") PASS(); else FAIL("got " + appTypeToString(AppType::NETFLIX));

    TEST("DNS -> \"DNS\"");
    if (appTypeToString(AppType::DNS) == "DNS") PASS(); else FAIL("got " + appTypeToString(AppType::DNS));

    TEST("TLS -> \"TLS\"");
    if (appTypeToString(AppType::TLS) == "TLS") PASS(); else FAIL("got " + appTypeToString(AppType::TLS));

    TEST("QUIC -> \"QUIC\"");
    if (appTypeToString(AppType::QUIC) == "QUIC") PASS(); else FAIL("got " + appTypeToString(AppType::QUIC));
}

static void test_sni_to_app_type() {
    TEST("youtube.com -> YOUTUBE");
    if (sniToAppType("youtube.com") == AppType::YOUTUBE) PASS(); else FAIL("");

    TEST("www.youtube.com -> YOUTUBE");
    if (sniToAppType("www.youtube.com") == AppType::YOUTUBE) PASS(); else FAIL("");

    TEST("google.com -> GOOGLE");
    if (sniToAppType("google.com") == AppType::GOOGLE) PASS(); else FAIL("");

    TEST("facebook.com -> FACEBOOK");
    if (sniToAppType("facebook.com") == AppType::FACEBOOK) PASS(); else FAIL("");

    TEST("netflix.com -> NETFLIX");
    if (sniToAppType("netflix.com") == AppType::NETFLIX) PASS(); else FAIL("");

    TEST("github.com -> GITHUB");
    if (sniToAppType("github.com") == AppType::GITHUB) PASS(); else FAIL("");

    TEST("chat.openai.com -> OPENAI");
    if (sniToAppType("chat.openai.com") == AppType::OPENAI) PASS(); else FAIL("");

    TEST("known domain not in list -> HTTPS (fallback)");
    if (sniToAppType("unknown.example.com") == AppType::HTTPS) PASS(); else FAIL("");

    TEST("empty string -> UNKNOWN");
    if (sniToAppType("") == AppType::UNKNOWN) PASS(); else FAIL("");

    TEST("tiktok.com -> TIKTOK");
    if (sniToAppType("tiktok.com") == AppType::TIKTOK) PASS(); else FAIL("");
}

static void test_five_tuple_hash() {
    FiveTupleHash hasher;

    TEST("same tuple gives same hash");
    FiveTuple t1{0xC0A80001, 0x08080808, 443, 54321, 6};
    auto h1 = hasher(t1);
    auto h2 = hasher(t1);
    if (h1 == h2) PASS(); else FAIL("");

    TEST("different src_ip changes hash");
    FiveTuple t2{0xC0A80002, 0x08080808, 443, 54321, 6};
    if (hasher(t1) != hasher(t2)) PASS(); else FAIL("collision");

    TEST("reverse tuple gives different hash typically");
    auto rev = t1.reverse();
    if (hasher(t1) != hasher(rev)) PASS(); else FAIL("reverse collision");

    TEST("TCP vs UDP different hash");
    FiveTuple t3{0xC0A80001, 0x08080808, 443, 54321, 17};
    if (hasher(t1) != hasher(t3)) PASS(); else FAIL("protocol collision");
}

static void test_five_tuple_reverse() {
    TEST("reverse swaps src/dst ip");
    FiveTuple t{0xC0A80001, 0x08080808, 443, 54321, 6};
    auto r = t.reverse();
    if (r.src_ip == t.dst_ip && r.dst_ip == t.src_ip &&
        r.src_port == t.dst_port && r.dst_port == t.src_port &&
        r.protocol == t.protocol) PASS();
    else FAIL("");

    TEST("reverse of reverse is original");
    if (t.reverse().reverse() == t) PASS(); else FAIL("");
}

// Minimal valid TLS Client Hello for testing SNI extraction
static std::vector<uint8_t> makeTlsClientHello(const std::string& sni) {
    std::vector<uint8_t> data;
    // TLS Record header: ContentType 0x16 (Handshake)
    data.push_back(0x16);
    // Version: TLS 1.2 (0x0303)
    data.push_back(0x03);
    data.push_back(0x03);
    // Record length placeholder (will be calculated)
    size_t record_len_pos = data.size();
    data.push_back(0x00);
    data.push_back(0x00);

    // Handshake header: type 0x01 (Client Hello)
    data.push_back(0x01);
    // Handshake length placeholder (3 bytes)
    size_t handshake_len_pos = data.size();
    data.push_back(0x00);
    data.push_back(0x00);
    data.push_back(0x00);

    // Client Version: TLS 1.2
    data.push_back(0x03);
    data.push_back(0x03);

    // Random: 32 bytes of zeros
    data.insert(data.end(), 32, 0x00);

    // Session ID: length 0
    data.push_back(0x00);

    // Cipher Suites: length 0 (empty)
    data.push_back(0x00);
    data.push_back(0x00);

    // Compression Methods: length 0
    data.push_back(0x00);

    // Extensions length placeholder
    size_t ext_len_pos = data.size();
    data.push_back(0x00);
    data.push_back(0x00);

    // SNI Extension
    // Extension type: 0x0000 (server_name)
    data.push_back(0x00);
    data.push_back(0x00);
    // Extension data length placeholder
    size_t ext_data_len_pos = data.size();
    data.push_back(0x00);
    data.push_back(0x00);

    // SNI List length (2 bytes) = sni_length + 3 (type + length fields)
    size_t sni_list_len_pos = data.size();
    data.push_back(0x00);
    data.push_back(0x00);
    // SNI type: 0x00 (host_name)
    data.push_back(0x00);
    // SNI length (2 bytes)
    size_t sni_len_pos = data.size();
    data.push_back(0x00);
    data.push_back(0x00);
    // SNI value
    size_t sni_start = data.size();
    data.insert(data.end(), sni.begin(), sni.end());
    size_t sni_length = data.size() - sni_start;

    // Fix SNI length
    data[sni_len_pos] = (sni_length >> 8) & 0xFF;
    data[sni_len_pos + 1] = sni_length & 0xFF;

    // Fix SNI list length = sni_length + 3
    uint16_t sni_list_len = sni_length + 3;
    data[sni_list_len_pos] = (sni_list_len >> 8) & 0xFF;
    data[sni_list_len_pos + 1] = sni_list_len & 0xFF;

    // Fix extension data length = sni_list_len + 2
    uint16_t ext_data_len = sni_list_len + 2;
    data[ext_data_len_pos] = (ext_data_len >> 8) & 0xFF;
    data[ext_data_len_pos + 1] = ext_data_len & 0xFF;

    // Fix extensions length = ext_data_len + 2 (type field already written)
    uint16_t ext_len = ext_data_len + 4;
    data[ext_len_pos] = (ext_len >> 8) & 0xFF;
    data[ext_len_pos + 1] = ext_len & 0xFF;

    // Handshake body starts after Client Hello type (1) + length (3) + version (2) + random (32) + session_id (1) + cipher (2) + compression (1) = 42
    // So handshake length = total after handshake header - 4
    uint32_t handshake_body_len = data.size() - 5; // 5 = handshake type + 3 length bytes
    handshake_body_len -= 4; // subtract handshake header itself... wait let me think
    // Actually the handshake length field is the length of everything after the handshake type + length fields
    // handshake header = 1 (type) + 3 (length) = 4 bytes
    // So handshake length = data.size() - (5 record header) - 4 (handshake header)
    uint32_t hs_len = data.size() - 9;
    data[handshake_len_pos] = (hs_len >> 16) & 0xFF;
    data[handshake_len_pos + 1] = (hs_len >> 8) & 0xFF;
    data[handshake_len_pos + 2] = hs_len & 0xFF;

    // Record length = data.size() - 5 (record header)
    uint16_t rec_len = data.size() - 5;
    data[record_len_pos] = (rec_len >> 8) & 0xFF;
    data[record_len_pos + 1] = rec_len & 0xFF;

    return data;
}

static void test_sni_extraction() {
    // Test isTLSClientHello first
    TEST("isTLSClientHello rejects empty");
    if (!SNIExtractor::isTLSClientHello(nullptr, 0)) PASS(); else FAIL("");

    TEST("isTLSClientHello rejects small buffer");
    uint8_t small[5] = {0};
    if (!SNIExtractor::isTLSClientHello(small, 5)) PASS(); else FAIL("");

    TEST("isTLSClientHello detects valid TLS Client Hello");
    auto valid = makeTlsClientHello("example.com");
    if (SNIExtractor::isTLSClientHello(valid.data(), valid.size())) PASS(); else FAIL("");

    // Now test extraction
    TEST("extract SNI from valid Client Hello");
    auto result = SNIExtractor::extract(valid.data(), valid.size());
    if (result && *result == "example.com") PASS();
    else FAIL("got " + (result ? *result : "(null)"));

    TEST("extract SNI for www.google.com");
    auto google = makeTlsClientHello("www.google.com");
    auto r2 = SNIExtractor::extract(google.data(), google.size());
    if (r2 && *r2 == "www.google.com") PASS();
    else FAIL("got " + (r2 ? *r2 : "(null)"));

    TEST("extract SNI for long domain");
    auto long_sni = makeTlsClientHello("a-very-long-subdomain.example.com");
    auto r3 = SNIExtractor::extract(long_sni.data(), long_sni.size());
    if (r3 && *r3 == "a-very-long-subdomain.example.com") PASS();
    else FAIL("got " + (r3 ? *r3 : "(null)"));
}

static void test_http_host_extraction() {
    TEST("isHTTPRequest GET");
    const char* get_req = "GET /index.html HTTP/1.1\r\n";
    if (HTTPHostExtractor::isHTTPRequest((const uint8_t*)get_req, strlen(get_req))) PASS();
    else FAIL("");

    TEST("isHTTPRequest POST");
    const char* post_req = "POST /api/data HTTP/1.1\r\n";
    if (HTTPHostExtractor::isHTTPRequest((const uint8_t*)post_req, strlen(post_req))) PASS();
    else FAIL("");

    TEST("isHTTPRequest rejects garbage");
    const char* garbage = "GARBAGE DATA HERE\r\n";
    if (!HTTPHostExtractor::isHTTPRequest((const uint8_t*)garbage, strlen(garbage))) PASS();
    else FAIL("");

    TEST("extract Host header");
    std::string http_req = "GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n";
    auto host = HTTPHostExtractor::extract(
        (const uint8_t*)http_req.data(), http_req.size());
    if (host && *host == "www.example.com") PASS();
    else FAIL("got " + (host ? *host : "(null)"));

    TEST("extract Host with port strips port");
    std::string http_req2 = "GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
    auto host2 = HTTPHostExtractor::extract(
        (const uint8_t*)http_req2.data(), http_req2.size());
    if (host2 && *host2 == "example.com") PASS();
    else FAIL("got " + (host2 ? *host2 : "(null)"));

    TEST("extract Host with no Host header returns nullopt");
    std::string http_req3 = "GET / HTTP/1.1\r\n\r\n";
    auto host3 = HTTPHostExtractor::extract(
        (const uint8_t*)http_req3.data(), http_req3.size());
    if (!host3) PASS();
    else FAIL("got " + *host3);
}

static void test_dns_extraction() {
    TEST("isDNSQuery rejects short buffer");
    uint8_t short_buf[5] = {0};
    if (!DNSExtractor::isDNSQuery(short_buf, 5)) PASS(); else FAIL("");

    // Build a minimal valid DNS query for "example.com"
    TEST("isDNSQuery and extractQuery on valid DNS query");
    {
        std::vector<uint8_t> dns;
        // DNS header (12 bytes)
        dns.push_back(0x00); dns.push_back(0x01); // ID
        dns.push_back(0x00); dns.push_back(0x00); // flags (standard query)
        dns.push_back(0x00); dns.push_back(0x01); // QDCOUNT = 1
        dns.push_back(0x00); dns.push_back(0x00); // ANCOUNT = 0
        dns.push_back(0x00); dns.push_back(0x00); // NSCOUNT = 0
        dns.push_back(0x00); dns.push_back(0x00); // ARCOUNT = 0
        // Question: "example.com"
        dns.push_back(7); // label length
        const char example[] = "example";
        dns.insert(dns.end(), example, example + 7);
        dns.push_back(3); // label length
        const char com[] = "com";
        dns.insert(dns.end(), com, com + 3);
        dns.push_back(0); // end of domain
        dns.push_back(0x00); dns.push_back(0x01); // QTYPE = A
        dns.push_back(0x00); dns.push_back(0x01); // QCLASS = IN

        bool is_q = DNSExtractor::isDNSQuery(dns.data(), dns.size());
        if (!is_q) { FAIL("isDNSQuery returned false"); return; }

        auto q = DNSExtractor::extractQuery(dns.data(), dns.size());
        if (q && *q == "example.com") PASS();
        else FAIL("got " + (q ? *q : "(null)"));
    }

    TEST("isDNSQuery rejects response (QR bit set)");
    {
        std::vector<uint8_t> dns(12, 0);
        dns[2] = 0x80; // QR bit set (response)
        if (!DNSExtractor::isDNSQuery(dns.data(), dns.size())) PASS();
        else FAIL("");
    }
}

static void test_connection_state_values() {
    TEST("ConnectionState values match expectations");
    if (static_cast<int>(ConnectionState::NEW) == 0 &&
        static_cast<int>(ConnectionState::ESTABLISHED) == 1 &&
        static_cast<int>(ConnectionState::CLASSIFIED) == 2 &&
        static_cast<int>(ConnectionState::BLOCKED) == 3 &&
        static_cast<int>(ConnectionState::CLOSED) == 4) PASS();
    else FAIL("enum values changed");
}

int main() {
    std::cout << "===== DPI Core Unit Tests =====\n\n";

    std::cout << "[appTypeToString]\n";
    test_app_type_to_string();

    std::cout << "\n[sniToAppType]\n";
    test_sni_to_app_type();

    std::cout << "\n[FiveTupleHash]\n";
    test_five_tuple_hash();

    std::cout << "\n[FiveTuple::reverse]\n";
    test_five_tuple_reverse();

    std::cout << "\n[SNI Extraction]\n";
    test_sni_extraction();

    std::cout << "\n[HTTP Host Extraction]\n";
    test_http_host_extraction();

    std::cout << "\n[DNS Extraction]\n";
    test_dns_extraction();

    std::cout << "\n[ConnectionState]\n";
    test_connection_state_values();

    std::cout << "\n===== Results: " << tests_passed << " passed, "
              << tests_failed << " failed =====\n";

    return tests_failed > 0 ? 1 : 0;
}
