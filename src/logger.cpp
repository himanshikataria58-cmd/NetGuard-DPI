#include "logger.h"
#include <iostream>
#include <chrono>
#include <iomanip>
#include <ctime>

namespace NetGuard {

// Definition of the static mutex declared in logger.h.
// Every static member variable needs exactly one definition
// like this in a .cpp file, separate from its declaration.
std::mutex Logger::mutex_;

std::string Logger::levelToString(LogLevel level) {
    switch (level) {
        case LogLevel::INFO:  return "INFO";
        case LogLevel::WARN:  return "WARN";
        case LogLevel::ERROR: return "ERROR";
    }
    return "UNKNOWN";
}

void Logger::log(LogLevel level, const std::string& message) {
    std::lock_guard<std::mutex> lock(mutex_);

    // Build a simple HH:MM:SS timestamp
    auto now = std::chrono::system_clock::now();
    std::time_t now_time = std::chrono::system_clock::to_time_t(now);
    std::tm local_tm;
#ifdef _WIN32
    localtime_s(&local_tm, &now_time);
#else
    localtime_r(&now_time, &local_tm);
#endif

    std::cout << "[" << std::put_time(&local_tm, "%H:%M:%S") << "] "
              << "[" << levelToString(level) << "] "
              << message << "\n";
}

void Logger::info(const std::string& message) {
    log(LogLevel::INFO, message);
}

void Logger::warn(const std::string& message) {
    log(LogLevel::WARN, message);
}

void Logger::error(const std::string& message) {
    log(LogLevel::ERROR, message);
}

} // namespace NetGuard