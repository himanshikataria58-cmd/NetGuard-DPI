#ifndef NETGUARD_JSON_REPORT_H
#define NETGUARD_JSON_REPORT_H

#include <string>
#include <vector>
#include <utility>
#include <cstdint>

namespace NetGuard {

// One entry in the application breakdown, e.g. ("YouTube", 39)
using AppCount = std::pair<std::string, uint64_t>;

// Everything needed to write a report.json describing one run
// of the engine. This struct is just data — JsonReportWriter
// is responsible for turning it into a JSON file.
struct JsonReportData {
    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    uint64_t tcp_packets = 0;
    uint64_t udp_packets = 0;
    uint64_t forwarded = 0;
    uint64_t dropped = 0;

    uint32_t min_packet_size = 0;
    uint32_t max_packet_size = 0;
    double   avg_packet_size = 0.0;
    uint64_t ipv4_packets = 0;
    uint64_t non_ipv4_packets = 0;

    std::vector<AppCount> app_breakdown;
};

class JsonReportWriter {
public:
    // Writes `data` as a JSON file to `filename`.
    // Returns true on success.
    static bool writeToFile(const JsonReportData& data, const std::string& filename);

private:
    // Escapes characters that aren't safe to put directly inside
    // a JSON string, e.g. a domain name containing a quote.
    static std::string escapeJson(const std::string& s);
};

} // namespace NetGuard

#endif // NETGUARD_JSON_REPORT_H