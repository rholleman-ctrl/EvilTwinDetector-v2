#pragma once
#include <array>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace etd {

struct BssidInfo {
    std::string ssid;
    std::array<uint8_t, 6> bssid{};
    int channel = 0;
    long rssi = -100;
    unsigned long signalQuality = 0;
    bool securityEnabled = false;

    std::string bssidString() const {
        char buf[18];
        std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                      bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);
        return std::string(buf);
    }

    // Unieke sleutel: (MAC-adres, Kanaal) zodat gekloonde MAC op ander kanaal zichtbaar blijft
    bool sameKeyAs(const BssidInfo& other) const {
        return bssid == other.bssid && channel == other.channel;
    }

    std::string compositeKey() const {
        return bssidString() + ":" + std::to_string(channel);
    }
};

struct LocalIpData {
    bool valid = false;
    std::string ip;
    std::string subnetMask;
    std::string networkId;
    std::string gateway;
    std::string dhcpServer;
    uint32_t ipHostOrder = 0;
    uint32_t maskHostOrder = 0;
    uint32_t gatewayHostOrder = 0;
    unsigned long ifIndex = 0;

    bool matchesNetwork(const LocalIpData& other) const {
        if (!valid || !other.valid) return true;
        return networkId == other.networkId &&
               subnetMask == other.subnetMask &&
               gateway == other.gateway &&
               (dhcpServer.empty() || other.dhcpServer.empty() || dhcpServer == other.dhcpServer);
    }
};

struct ExternalIpData {
    bool valid = false;
    bool tlsWarning = false;
    std::string publicIp;
    std::string domain;
    std::string organisation;
    std::string country;
    std::string errorNote;
};

struct ApFeatures {
    BssidInfo radio;
    LocalIpData localIp;
    ExternalIpData externalIp;
    int hops = -1;
    int visibleDevices = -1; // Inclusief gateway (1 = geisoleerd, >1 = peer zichtbaar)
    int peerClients = -1;    // Exclusief gateway en eigen apparaat
    bool collectionComplete = false;
};

enum class RiskLevel { Low, Middle, High, Inconclusive };

struct AnalysisResult {
    double probability = 0.0;
    RiskLevel risk = RiskLevel::Low;
    std::string scenario = "Geen Evil Twin gedetecteerd";
    std::vector<std::string> findings;
    bool singleApOnly = false;
};

struct ActiveSession {
    BssidInfo ap;
    std::wstring profileName;
    std::string rawSsidBytes;
};

} // namespace etd
