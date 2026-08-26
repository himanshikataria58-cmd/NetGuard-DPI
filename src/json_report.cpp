#include "json_report.h"
#include <fstream>
#include <iostream>
#include <sstream>
#include <iomanip>

namespace NetGuard {

std::string JsonReportWriter::escapeJson(const std::string& s) {
    std::string result;
    result.reserve(s.size());

    for (char c : s) {
        switch (c) {
            case '"':  result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\n': result += "\\n";  break;
            case '\r': result += "\\r";  break;
            case '\t': result += "\\t";  break;
            default:   result += c;      break;
        }
    }

    return result;
}

bool JsonReportWriter::writeToFile(const JsonReportData& data, const std::string& filename) {
    std::ofstream out(filename);
    if (!out.is_open()) {
        std::cerr << "[JsonReport] Error: could not open " << filename << " for writing\n";
        return false;
    }

    out << std::fixed << std::setprecision(2);

    out << "{\n";
    out << "  \"total_packets\": " << data.total_packets << ",\n";
    out << "  \"total_bytes\": " << data.total_bytes << ",\n";
    out << "  \"tcp_packets\": " << data.tcp_packets << ",\n";
    out << "  \"udp_packets\": " << data.udp_packets << ",\n";
    out << "  \"forwarded\": " << data.forwarded << ",\n";
    out << "  \"dropped\": " << data.dropped << ",\n";

    out << "  \"packet_size\": {\n";
    out << "    \"min\": " << data.min_packet_size << ",\n";
    out << "    \"max\": " << data.max_packet_size << ",\n";
    out << "    \"average\": " << data.avg_packet_size << "\n";
    out << "  },\n";

    out << "  \"ipv4_packets\": " << data.ipv4_packets << ",\n";
    out << "  \"non_ipv4_packets\": " << data.non_ipv4_packets << ",\n";

    out << "  \"application_breakdown\": [\n";
    for (size_t i = 0; i < data.app_breakdown.size(); i++) {
        const auto& [name, count] = data.app_breakdown[i];
        out << "    { \"application\": \"" << escapeJson(name)
            << "\", \"count\": " << count << " }";
        if (i + 1 < data.app_breakdown.size()) {
            out << ",";
        }
        out << "\n";
    }
    out << "  ]\n";

    out << "}\n";

    out.close();

    std::cout << "[JsonReport] Wrote report to " << filename << "\n";
    return true;
}

} // namespace NetGuard