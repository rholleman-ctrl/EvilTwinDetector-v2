#include "EvilTwinDetector.hpp"
#include <chrono>
#include <iomanip>
#include <iostream>
#include <thread>

namespace etd {

EvilTwinDetector::EvilTwinDetector(IWlanAdapter& wlan,
                                   FeatureCollector& collector,
                                   DetectionEngine& engine,
                                   const Config& cfg,
                                   const std::atomic<bool>& stopFlag)
    : wlan_(wlan), collector_(collector), engine_(engine), cfg_(cfg), stopFlag_(stopFlag) {}

void EvilTwinDetector::addObserver(std::shared_ptr<IReportObserver> observer) {
    observers_.push_back(std::move(observer));
}

void EvilTwinDetector::notifyAnalysis(const ApFeatures& ap1,
                                      const std::optional<ApFeatures>& ap2Opt,
                                      const AnalysisResult& result) {
    for (auto& obs : observers_) {
        obs->onAnalysisComplete(ap1, ap2Opt, result);
    }
}

void EvilTwinDetector::notifyBackgroundPeers(int peerCount) {
    for (auto& obs : observers_) {
        obs->onBackgroundPeerAlert(peerCount);
    }
}

bool EvilTwinDetector::runSingleCycle(const GUID& ifaceGuid, std::string& outLastApKey) {
    ActiveSession session{};
    std::string err;

    if (!wlan_.getCurrentSession(ifaceGuid, session, err)) {
        std::cerr << "[ERROR] " << err << "\n";
        return false;
    }

    const BssidInfo& ap1Info = session.ap;
    outLastApKey = ap1Info.compositeKey();

    std::cout << "[*] Connected to SSID '" << ap1Info.ssid << "' (" << ap1Info.bssidString()
              << ", CH " << ap1Info.channel << ", quality " << ap1Info.signalQuality << "%)\n";

    std::cout << "[*] Scanning for other APs with SSID '" << ap1Info.ssid << "'...\n";
    if (!wlan_.triggerScanAndWait(ifaceGuid, 4000, err)) {
        std::cerr << "[WARN] " << err << " (continuing with cached BSS list)\n";
    }

    std::vector<BssidInfo> sameSsidAps;
    if (!wlan_.listApsForSsid(ifaceGuid, ap1Info.ssid, sameSsidAps, err)) {
        std::cerr << "[ERROR] " << err << "\n";
        return false;
    }

    std::cout << "[*] Found " << sameSsidAps.size() << " AP(s) broadcasting '" << ap1Info.ssid << "':\n";
    for (const auto& ap : sameSsidAps) {
        std::cout << "    - BSSID " << ap.bssidString()
                  << " | CH " << std::setw(3) << ap.channel
                  << " | Quality " << std::setw(3) << ap.signalQuality << "%"
                  << " | RSSI " << ap.rssi << " dBm"
                  << (ap.sameKeyAs(ap1Info) ? "  <-- AP1 (current)" : "") << "\n";
    }

    std::cout << "[*] Collecting network features for AP1...\n";
    ApFeatures ap1Features = collector_.collect(ifaceGuid, ap1Info, false);

    std::optional<BssidInfo> ap2Candidate;
    bool clonedMacSameSsid = false;
    for (const auto& ap : sameSsidAps) {
        if (!ap.sameKeyAs(ap1Info)) {
            if (ap.bssid == ap1Info.bssid && ap.channel != ap1Info.channel) {
                clonedMacSameSsid = true;
            }
            if (!ap2Candidate.has_value()) {
                ap2Candidate = ap;
            }
        }
    }

    std::optional<ApFeatures> ap2Features;
    if (ap2Candidate.has_value() && !stopFlag_.load()) {
        if (ap2Candidate->bssid == ap1Info.bssid) {
            std::cout << "[!] Cloned BSSID detected on another channel (CH "
                      << ap2Candidate->channel << "). Recording AP2 radio fingerprint...\n";
            ApFeatures clonedStub{};
            clonedStub.radio = *ap2Candidate;
            ap2Features = clonedStub;
        } else {
            std::cout << "[*] Switching temporarily to AP2 (" << ap2Candidate->bssidString()
                      << ", CH " << ap2Candidate->channel << ")...\n";
            if (wlan_.switchToBssid(ifaceGuid, session, *ap2Candidate, cfg_.switchTimeoutMs, err)) {
                std::cout << "[*] Connected to AP2. Collecting network features...\n";
                ap2Features = collector_.collect(ifaceGuid, *ap2Candidate, true);
            } else {
                std::cerr << "[WARN] Could not switch to AP2: " << err << "\n";
            }

            std::cout << "[*] Switching back to AP1 (" << ap1Info.bssidString() << ")...\n";
            std::string restoreErr;
            if (!wlan_.switchToBssid(ifaceGuid, session, ap1Info, cfg_.switchTimeoutMs, restoreErr)) {
                std::cerr << "[WARN] Could not restore AP1 automatically: " << restoreErr << "\n";
            }
        }
    }

    AnalysisResult result = engine_.analyze(ap1Features, ap2Features, clonedMacSameSsid);
    notifyAnalysis(ap1Features, ap2Features, result);
    return true;
}

void EvilTwinDetector::runMonitorLoop(const GUID& ifaceGuid, std::string lastApKey) {
    std::cout << "[*] Monitoring mode active (press Ctrl+C to stop)...\n";
    auto lastBgSweep = std::chrono::steady_clock::now();

    while (!stopFlag_.load()) {
        std::this_thread::sleep_for(std::chrono::seconds(2));
        if (stopFlag_.load()) break;

        ActiveSession currSession{};
        std::string queryErr;
        if (wlan_.getCurrentSession(ifaceGuid, currSession, queryErr)) {
            std::string currKey = currSession.ap.compositeKey();
            if (wlan_.consumeRoamNotification() || currKey != lastApKey) {
                std::cout << "\n[*] New AP association detected (" << currKey << "). Re-analyzing...\n";
                runSingleCycle(ifaceGuid, lastApKey);
                lastBgSweep = std::chrono::steady_clock::now();
                continue;
            }

            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - lastBgSweep).count();
            if (elapsed >= cfg_.bgScanIntervalSec) {
                const int peers = collector_.quickClientIsolationScan(ifaceGuid).second;
                if (peers > 0) {
                    notifyBackgroundPeers(peers);
                }
                lastBgSweep = std::chrono::steady_clock::now();
            }
        }
    }
}

} // namespace etd
