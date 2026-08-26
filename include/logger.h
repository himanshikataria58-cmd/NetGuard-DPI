#ifndef NETGUARD_LOGGER_H
#define NETGUARD_LOGGER_H

#include <string>
#include <mutex>

namespace NetGuard {

enum class LogLevel {
    INFO,
    WARN,
    ERROR
};

// A minimal, thread-safe logger that prefixes messages with
// a severity tag, e.g. "[INFO] Opened PCAP file: test.pcap"
class Logger {
public:
    static void info(const std::string& message);
    static void warn(const std::string& message);
    static void error(const std::string& message);

private:
    static void log(LogLevel level, const std::string& message);
    static std::string levelToString(LogLevel level);

    // Guards console output so log lines from different threads
    // don't get interleaved/garbled with each other.
    static std::mutex mutex_;
};

} // namespace NetGuard

#endif // NETGUARD_LOGGER_H