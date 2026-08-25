#include "statistics.h"
#include <sstream>
#include <iomanip>

namespace NetGuard {

PacketStatistics::PacketStatistics() {
    // Start "minimum so far" at the largest possible value.
    // That way, the very first real packet we see is guaranteed
    // to be smaller than this starting value, so it correctly
    // becomes the new minimum.
    min_packet_size_ = std::numeric_limits<uint32_t>::max();
}

void PacketStatistics::recordPacket(uint32_t size_bytes, bool is_ipv4) {
    total_packets_++;
    total_bytes_ += size_bytes;

    if (is_ipv4) {
        ipv4_packets_++;
    } else {
        non_ipv4_packets_++;
    }

    // Update minimum: keep replacing until our value is no longer smaller
    uint32_t current_min = min_packet_size_.load();
    while (size_bytes < current_min &&
           !min_packet_size_.compare_exchange_weak(current_min, size_bytes)) {
        // compare_exchange_weak updates current_min automatically on failure
    }

    // Update maximum: same pattern, opposite direction
    uint32_t current_max = max_packet_size_.load();
    while (size_bytes > current_max &&
           !max_packet_size_.compare_exchange_weak(current_max, size_bytes)) {
    }
}

uint64_t PacketStatistics::getTotalPackets() const {
    return total_packets_.load();
}

uint64_t PacketStatistics::getTotalBytes() const {
    return total_bytes_.load();
}

uint32_t PacketStatistics::getMinPacketSize() const {
    // If no packets were ever recorded, min is still "max possible value" —
    // that's not meaningful, so report 0 instead.
    uint64_t count = total_packets_.load();
    if (count == 0) return 0;
    return min_packet_size_.load();
}

uint32_t PacketStatistics::getMaxPacketSize() const {
    return max_packet_size_.load();
}

double PacketStatistics::getAveragePacketSize() const {
    uint64_t count = total_packets_.load();
    if (count == 0) return 0.0;
    return static_cast<double>(total_bytes_.load()) / static_cast<double>(count);
}

uint64_t PacketStatistics::getIPv4Packets() const {
    return ipv4_packets_.load();
}

uint64_t PacketStatistics::getNonIPv4Packets() const {
    return non_ipv4_packets_.load();
}

std::string PacketStatistics::toReportString() const {
    std::ostringstream ss;
    ss << std::fixed << std::setprecision(2);

    ss << "Packet Size Statistics\n";
    ss << "----------------------------------------\n";
    ss << "Min packet size      : " << getMinPacketSize() << " bytes\n";
    ss << "Max packet size      : " << getMaxPacketSize() << " bytes\n";
    ss << "Average packet size  : " << getAveragePacketSize() << " bytes\n";
    ss << "IPv4 packets         : " << getIPv4Packets() << "\n";
    ss << "Non-IPv4 packets     : " << getNonIPv4Packets() << "\n";

    return ss.str();
}

} // namespace NetGuard