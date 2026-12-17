#include "Utils.hpp"
#include <ws2tcpip.h>
#include <algorithm>
#include <cstdio>
#include <ctime>

namespace etd {

WinsockGuard::WinsockGuard() {
    WSADATA wsa{};
    ok_ = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
}

WinsockGuard::~WinsockGuard() {
    if (ok_) WSACleanup();
}

std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string guidToString(const GUID& g) {
    char buf[64];
    std::snprintf(buf, sizeof(buf),
                  "{%08lX-%04hX-%04hX-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                  g.Data1, g.Data2, g.Data3,
                  g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                  g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
    return std::string(buf);
}

std::string ipv4ToString(uint32_t hostOrderIp) {
    in_addr addr{};
    addr.S_un.S_addr = htonl(hostOrderIp);
    char buf[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &addr, buf, sizeof(buf));
    return std::string(buf);
}

int frequencyKhzToChannel(ULONG freqKhz) {
    if (freqKhz >= 2412000 && freqKhz <= 2472000) return static_cast<int>((freqKhz - 2407000) / 5000);
    if (freqKhz == 2484000) return 14;
    if (freqKhz >= 5000000 && freqKhz <= 5895000) return static_cast<int>((freqKhz - 5000000) / 5000);
    if (freqKhz >= 5955000 && freqKhz <= 7115000) return static_cast<int>((freqKhz - 5955000) / 5000);
    return 0;
}

std::string currentTimestampIso() {
    std::time_t now = std::time(nullptr);
    std::tm tmBuf{};
    localtime_s(&tmBuf, &now);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmBuf);
    return std::string(buf);
}

std::string riskToString(RiskLevel r) {
    switch (r) {
        case RiskLevel::Low:          return "LOW";
        case RiskLevel::Middle:       return "MIDDLE";
        case RiskLevel::High:         return "HIGH";
        case RiskLevel::Inconclusive: return "INCONCLUSIVE";
    }
    return "UNKNOWN";
}

std::string extractJsonString(const std::string& json, const std::string& key) {
    std::string pattern = "\"" + key + "\"";
    size_t pos = json.find(pattern);
    if (pos == std::string::npos) return "";
    pos = json.find(':', pos + pattern.size());
    if (pos == std::string::npos) return "";
    pos++;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n' || json[pos] == '\r')) {
        pos++;
    }
    if (pos >= json.size() || json[pos] != '"') return "";
    pos++;
    std::string out;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '\\' && pos < json.size()) {
            char next = json[pos++];
            if (next == '"' || next == '\\' || next == '/') out.push_back(next);
            else if (next == 'n') out.push_back('\n');
            else if (next == 't') out.push_back('\t');
            else out.push_back(next);
        } else if (c == '"') {
            break;
        } else {
            out.push_back(c);
        }
    }
    return out;
}

} // namespace etd
