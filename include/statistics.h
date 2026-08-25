#ifndef NETGUARD_STATISTICS_H
#define NETGUARD_STATISTICS_H

#include <cstdint>
#include <atomic>
#include <limits>
#include <string>

namespace NetGuard {

// ============================================================================
// PacketStatistics
// Tracks size-related statistics about packets processed by the engine.
// This is additive to DPI::DPIStats — it does not replace it.
// ============================================================================
class PacketStatistics {
public:
    PacketStatistics();

    // Call this once for every packet that gets processed.
    // size_bytes should be the total on-wire length of the packet.
    void recordPacket(uint32_t size_bytes, bool is_ipv4);

    // Read-only accessors for the report
    uint64_t getTotalPackets() const;
    uint64_t getTotalBytes() const;
    uint32_t getMinPacketSize() const;
    uint32_t getMaxPacketSize() const;
    double   getAveragePacketSize() const;
    uint64_t getIPv4Packets() const;
    uint64_t getNonIPv4Packets() const;

    // Produces a formatted block of text, ready to print in the report
    std::string toReportString() const;

private:
    std::atomic<uint64_t> total_packets_{0};
    std::atomic<uint64_t> total_bytes_{0};
    std::atomic<uint32_t> min_packet_size_;
    std::atomic<uint32_t> max_packet_size_{0};
    std::atomic<uint64_t> ipv4_packets_{0};
    std::atomic<uint64_t> non_ipv4_packets_{0};
};

} // namespace NetGuard

#endif // NETGUARD_STATISTICS_H