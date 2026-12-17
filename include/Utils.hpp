#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>

#include "Models.hpp"
#include <cstdint>
#include <string>

namespace etd {

class WinsockGuard {
public:
    WinsockGuard();
    ~WinsockGuard();
    WinsockGuard(const WinsockGuard&) = delete;
    WinsockGuard& operator=(const WinsockGuard&) = delete;
    bool ok() const { return ok_; }

private:
    bool ok_ = false;
};

std::string toLower(std::string s);
std::string guidToString(const GUID& g);
std::string ipv4ToString(uint32_t hostOrderIp);
int frequencyKhzToChannel(ULONG freqKhz);
std::string currentTimestampIso();
std::string riskToString(RiskLevel r);
std::string extractJsonString(const std::string& json, const std::string& key);

} // namespace etd
