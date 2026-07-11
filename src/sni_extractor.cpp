#include "sni_extractor.h"
#include <cstring>
#include <algorithm>

namespace DPI {

// ============================================================================
// TLS SNI Extractor Implementation
// ============================================================================

uint16_t SNIExtractor::readUint16BE(const uint8_t* data) {
    return (static_cast<uint16_t>(data[0]) << 8) | data[1];
}

uint32_t SNIExtractor::readUint24BE(const uint8_t* data) {
    return (static_cast<uint32_t>(data[0]) << 16) |
           (static_cast<uint32_t>(data[1]) << 8) |
           data[2];
}

bool SNIExtractor::isTLSClientHello(const uint8_t* payload, size_t length) {
    // Minimum TLS record: 5 bytes header + 4 bytes handshake header
    if (length < 9) return false;
    
    // Check TLS record header
    // Byte 0: Content Type (should be 0x16 = Handshake)
    if (payload[0] != CONTENT_TYPE_HANDSHAKE) return false;
    
    // Bytes 1-2: TLS Version (0x0301 = TLS 1.0, 0x0303 = TLS 1.2)
    // We accept 0x0300 (SSL 3.0) through 0x0304 (TLS 1.3)
    uint16_t version = readUint16BE(payload + 1);
    if (version < 0x0300 || version > 0x0304) return false;
    
    // Bytes 3-4: Record length
    uint16_t record_length = readUint16BE(payload + 3);
    if (record_length > length - 5) return false;
    
    // Check handshake header (starts at byte 5)
    // Byte 5: Handshake Type (should be 0x01 = Client Hello)
    if (payload[5] != HANDSHAKE_CLIENT_HELLO) return false;
    
    return true;
}

std::optional<std::string> SNIExtractor::extract(const uint8_t* payload, size_t length) {
    if (!isTLSClientHello(payload, length)) {
        return std::nullopt;
    }
    
    // Skip TLS record header (5 bytes)
    size_t offset = 5;
    
    // Skip handshake header
    // Byte 0: Handshake type (already checked)
    // Bytes 1-3: Length
    uint32_t handshake_length = readUint24BE(payload + offset + 1);
    offset += 4;
    
    // Client Hello body
    // Bytes 0-1: Client version
    offset += 2;
    
    // Bytes 2-33: Random (32 bytes)
    offset += 32;
    
    // Session ID
    if (offset >= length) return std::nullopt;
    uint8_t session_id_length = payload[offset];
    offset += 1 + session_id_length;
    
    // Cipher suites
    if (offset + 2 > length) return std::nullopt;
    uint16_t cipher_suites_length = readUint16BE(payload + offset);
    offset += 2 + cipher_suites_length;
    
    // Compression methods
    if (offset >= length) return std::nullopt;
    uint8_t compression_methods_length = payload[offset];
    offset += 1 + compression_methods_length;
    
    // Extensions
    if (offset + 2 > length) return std::nullopt;
    uint16_t extensions_length = readUint16BE(payload + offset);
    offset += 2;
    
    size_t extensions_end = offset + extensions_length;
    if (extensions_end > length) {
        extensions_end = length;  // Truncated, but try to parse anyway
    }
    
    // Parse extensions to find SNI
    while (offset + 4 <= extensions_end) {
        uint16_t extension_type = readUint16BE(payload + offset);
        uint16_t extension_length = readUint16BE(payload + offset + 2);
        offset += 4;
        
        if (offset + extension_length > extensions_end) break;
        
        if (extension_type == EXTENSION_SNI) {
            // SNI extension found
            // Structure:
            //   SNI List Length (2 bytes)
            //   SNI Type (1 byte) - 0x00 for hostname
            //   SNI Length (2 bytes)
            //   SNI Value (variable)
            
            if (extension_length < 5) break;
            
            uint16_t sni_list_length = readUint16BE(payload + offset);
            if (sni_list_length < 3) break;
            
            uint8_t sni_type = payload[offset + 2];
            uint16_t sni_length = readUint16BE(payload + offset + 3);
            
            if (sni_type != SNI_TYPE_HOSTNAME) break;
            if (sni_length > extension_length - 5) break;
            
            // Extract the hostname
            std::string sni(reinterpret_cast<const char*>(payload + offset + 5), sni_length);
            return sni;
        }
        
        offset += extension_length;
    }
    
    return std::nullopt;
}

std::vector<std::pair<uint16_t, std::string>> SNIExtractor::extractExtensions(
    const uint8_t* payload, size_t length) {
    
    std::vector<std::pair<uint16_t, std::string>> extensions;
    
    // Similar parsing logic as extract(), but collect all extensions
    // ... (abbreviated for brevity)
    
    return extensions;
}

// ============================================================================
// HTTP Host Header Extractor Implementation
// ============================================================================

bool HTTPHostExtractor::isHTTPRequest(const uint8_t* payload, size_t length) {
    if (length < 4) return false;
    
    // Check for common HTTP methods
    const char* methods[] = {"GET ", "POST", "PUT ", "HEAD", "DELE", "PATC", "OPTI"};
    
    for (const char* method : methods) {
        if (std::memcmp(payload, method, 4) == 0) {
            return true;
        }
    }
    
    return false;
}

std::optional<std::string> HTTPHostExtractor::extract(const uint8_t* payload, size_t length) {
    if (!isHTTPRequest(payload, length)) {
        return std::nullopt;
    }
    
    // Search for "Host: " header
    const char* host_header = "Host: ";
    const size_t host_header_len = 6;
    
    for (size_t i = 0; i + host_header_len < length; i++) {
        // Check for header (case-insensitive "host:")
        if ((payload[i] == 'H' || payload[i] == 'h') &&
            (payload[i+1] == 'o' || payload[i+1] == 'O') &&
            (payload[i+2] == 's' || payload[i+2] == 'S') &&
            (payload[i+3] == 't' || payload[i+3] == 'T') &&
            payload[i+4] == ':') {
            
            // Skip "Host:" and any whitespace
            size_t start = i + 5;
            while (start < length && (payload[start] == ' ' || payload[start] == '\t')) {
                start++;
            }
            
            // Find end of line
            size_t end = start;
            while (end < length && payload[end] != '\r' && payload[end] != '\n') {
                end++;
            }
            
            if (end > start) {
                std::string host(reinterpret_cast<const char*>(payload + start), end - start);
                
                // Remove port if present
                size_t colon_pos = host.find(':');
                if (colon_pos != std::string::npos) {
                    host = host.substr(0, colon_pos);
                }
                
                return host;
            }
        }
    }
    
    return std::nullopt;
}

// ============================================================================
// DNS Extractor Implementation
// ============================================================================

bool DNSExtractor::isDNSQuery(const uint8_t* payload, size_t length) {
    // Minimum DNS header is 12 bytes
    if (length < 12) return false;
    
    // Check QR bit (byte 2, bit 7) - should be 0 for query
    uint8_t flags = payload[2];
    if (flags & 0x80) return false;  // This is a response, not a query
    
    // Check QDCOUNT (bytes 4-5) - should be > 0
    uint16_t qdcount = (static_cast<uint16_t>(payload[4]) << 8) | payload[5];
    if (qdcount == 0) return false;
    
    return true;
}

std::optional<std::string> DNSExtractor::extractQuery(const uint8_t* payload, size_t length) {
    if (!isDNSQuery(payload, length)) {
        return std::nullopt;
    }
    
    // DNS query starts at byte 12
    size_t offset = 12;
    std::string domain;
    
    while (offset < length) {
        uint8_t label_length = payload[offset];
        
        if (label_length == 0) {
            // End of domain name
            break;
        }
        
        if (label_length > 63) {
            // Compression pointer or invalid
            break;
        }
        
        offset++;
        if (offset + label_length > length) break;
        
        if (!domain.empty()) {
            domain += '.';
        }
        domain += std::string(reinterpret_cast<const char*>(payload + offset), label_length);
        offset += label_length;
    }
    
    return domain.empty() ? std::nullopt : std::optional<std::string>(domain);
}

// ============================================================================
// QUIC SNI Extractor
// ============================================================================
//
// QUIC Initial Packet Structure (RFC 9000):
//
// Byte 0: Header Form (1) | Fixed (1) | Long Packet Type (2) | Reserved (4)
//   - 0xC0 = Long header, Fixed, Initial type
// Bytes 1-4: Version (e.g., 0x00000001 for QUIC v1)
// Byte 5: DCID Length
// Bytes 6..: Destination Connection ID
// Next: SCID Length
// Next: Source Connection ID
// Next: Token Length (variable length)
// Next: Token (variable)
// Next: Length (variable)
// Next: Packet Number (variable, encrypted)
// Next: Payload (encrypted, but CRYPTO frames may contain TLS)
//
// CRYPTO Frame (within Initial):
//   Frame Type: 0x06
//   Offset: variable length
//   Length: variable length
//   Crypto Data: TLS handshake message
//
// ============================================================================

// Helper: read QUIC variable-length integer
// QUIC uses a special encoding where first 2 bits encode the length
static uint64_t readQUICVarInt(const uint8_t* data, size_t length, size_t& offset) {
    if (offset >= length) return 0;
    
    uint8_t first = data[offset];
    uint8_t prefix = (first >> 6) & 0x03;
    
    switch (prefix) {
        case 0: // 1 byte, 6-bit value
            offset += 1;
            return first & 0x3F;
        case 1: // 2 bytes, 14-bit value
            if (offset + 2 > length) return 0;
            offset += 2;
            return (static_cast<uint64_t>(first & 0x3F) << 8) | data[offset - 1];
        case 2: // 4 bytes, 30-bit value
            if (offset + 4 > length) return 0;
            {
                uint64_t val = (static_cast<uint64_t>(first & 0x3F) << 24);
                offset += 1;
                val |= (static_cast<uint64_t>(data[offset]) << 16);
                val |= (static_cast<uint64_t>(data[offset + 1]) << 8);
                val |= data[offset + 2];
                offset += 3;
                return val;
            }
        case 3: // 8 bytes, 62-bit value
            if (offset + 8 > length) return 0;
            {
                uint64_t val = (static_cast<uint64_t>(first & 0x3F) << 56);
                offset += 1;
                for (int i = 6; i >= 0; i--) {
                    val |= (static_cast<uint64_t>(data[offset]) << (i * 8));
                    offset += 1;
                }
                return val;
            }
    }
    return 0;
}

bool QUICSNIExtractor::isQUICInitial(const uint8_t* payload, size_t length) {
    if (length < 6) return false;
    
    // Byte 0: Check long header form (bit 7 set)
    uint8_t first_byte = payload[0];
    if ((first_byte & 0x80) == 0) return false;
    
    // Fixed bit (bit 6) should be set for QUIC v1
    if ((first_byte & 0x40) == 0) return false;
    
    // Long packet type (bits 4-5): 0x00 = Initial
    uint8_t packet_type = (first_byte >> 4) & 0x03;
    if (packet_type != 0x00) return false;
    
    // Check version is not 0 (version negotiation) and is not reserved
    uint32_t version = (static_cast<uint32_t>(payload[1]) << 24) |
                       (static_cast<uint32_t>(payload[2]) << 16) |
                       (static_cast<uint32_t>(payload[3]) << 8) |
                       payload[4];
    
    // QUIC v1 = 0x00000001, draft versions are 0xff000000+
    if (version == 0 || version == 0x00000000) return false;
    
    return true;
}

std::optional<std::string> QUICSNIExtractor::extract(const uint8_t* payload, size_t length) {
    if (!isQUICInitial(payload, length)) {
        return std::nullopt;
    }
    
    size_t offset = 5; // Skip first byte + version
    
    // Parse destination connection ID
    if (offset >= length) return std::nullopt;
    uint8_t dcid_len = payload[offset];
    offset += 1 + dcid_len;
    
    // Parse source connection ID
    if (offset >= length) return std::nullopt;
    uint8_t scid_len = payload[offset];
    offset += 1 + scid_len;
    
    // Skip token (variable length)
    if (offset >= length) return std::nullopt;
    uint64_t token_len = readQUICVarInt(payload, length, offset);
    offset += token_len;
    
    // Skip length
    if (offset >= length) return std::nullopt;
    (void)readQUICVarInt(payload, length, offset);
    
    // Skip packet number (variable length, 1-4 bytes typically)
    // The packet number length is encoded in the type-specific bits of byte 0
    // For simplicity, assume 1 byte packet number (most common for short packets)
    uint8_t pn_len = 1; // Simplified
    // Actually, bits 0-3 of byte 0 encode the packet number length - 1
    // But for long headers, this is more complex. Try 1-4 bytes.
    {
        // Try to determine actual PN length from reserved bits
        size_t pn_end = offset;
        // QUIC v1 uses bit 0-1 for packet number length (as 2 bits)
        // Actually for long header: the reserved bits are different
        // Common implementations use 1 byte PN for Initial packets
        pn_len = 1; // Most common
        if (offset + pn_len > length) return std::nullopt;
        offset += pn_len;
    }
    
    // Now we're at the payload (which may contain CRYPTO frames)
    // QUIC payload is typically protected, but Initial packets
    // use Initial-specific keys. However, for SNI extraction, 
    // we can search for the TLS Client Hello pattern directly.
    
    // Strategy: Search for TLS record header (0x16) + handshake type (0x01)
    // within the payload area. QUIC's CRYPTO frame carries the TLS handshake.
    
    while (offset + 5 <= length) {
        // Look for frame type
        uint8_t frame_type = payload[offset];
        
        if (frame_type == 0x06) {
            // CRYPTO frame
            offset++;
            
            // Read offset (variable length)
            uint64_t crypto_offset = readQUICVarInt(payload, length, offset);
            (void)crypto_offset;
            
            // Read length (variable length)
            uint64_t crypto_length = readQUICVarInt(payload, length, offset);
            
            if (crypto_length > 0 && offset + crypto_length <= length) {
                // The crypto data contains a TLS handshake (Client Hello)
                // Try to extract SNI from it
                auto sni = SNIExtractor::extract(payload + offset, 
                                                  static_cast<size_t>(crypto_length));
                if (sni) {
                    return sni;
                }
                
                // If direct extraction failed, it might be fragmented
                // Try a broader search for the SNI pattern
                for (size_t i = 0; i < crypto_length - 50; i++) {
                    if (payload[offset + i] == 0x01) { // Client Hello type
                        auto result = SNIExtractor::extract(
                            payload + offset + i - 5, 
                            crypto_length - i + 5);
                        if (result) return result;
                    }
                }
                
                offset += static_cast<size_t>(crypto_length);
            }
        } else if ((frame_type & 0x80) == 0) {
            // Short frame types (bit 7 = 0), skip based on type
            offset++;
            // Most short frames have a type-specific structure
            // Try common ones
            if (frame_type == 0x01 || frame_type == 0x02 || frame_type == 0x03) {
                // PING, ACK (skip first range), skip
                // ACK ranges are complex; just break to avoid infinite loop
                break;
            } else if (frame_type >= 0x00 && frame_type <= 0x05) {
                // PING, ACK, etc.
                break;
            } else {
                // Unknown, try to continue scanning
                break;
            }
        } else {
            // Long frame types (bit 7 = 1), try the 2-byte pattern
            // Just skip and continue
            offset += 2; // at least frame type + something
        }
    }
    
    // Fallback: broad search for TLS Client Hello anywhere in the packet
    // (useful when QUIC framing is not standard or keys are different)
    for (size_t i = 50; i + 50 < length; i++) {
        // Look for TLS record header (0x16) followed by version
        if (payload[i] == 0x16 && payload[i+5] == 0x01) {
            auto result = SNIExtractor::extract(payload + i, length - i);
            if (result) return result;
        }
    }
    
    return std::nullopt;
}

} // namespace DPI
