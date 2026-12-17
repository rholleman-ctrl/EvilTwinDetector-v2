#pragma once
#include "Config.hpp"
#include "DetectionEngine.hpp"
#include "IWlanAdapter.hpp"
#include "NetworkProbes.hpp"
#include "Reporters.hpp"
#include <atomic>
#include <memory>
#include <string>
#include <vector>

namespace etd {

// Centrale orchestrator (Dependency Injection)
class EvilTwinDetector {
public:
    EvilTwinDetector(IWlanAdapter& wlan,
                     FeatureCollector& collector,
                     DetectionEngine& engine,
                     const Config& cfg,
                     const std::atomic<bool>& stopFlag);

    void addObserver(std::shared_ptr<IReportObserver> observer);

    bool runSingleCycle(const GUID& ifaceGuid, std::string& outLastApKey);
    void runMonitorLoop(const GUID& ifaceGuid, std::string initialApKey);

private:
    void notifyAnalysis(const ApFeatures& ap1,
                        const std::optional<ApFeatures>& ap2Opt,
                        const AnalysisResult& result);
    void notifyBackgroundPeers(int peerCount);

    IWlanAdapter& wlan_;
    FeatureCollector& collector_;
    DetectionEngine& engine_;
    const Config& cfg_;
    const std::atomic<bool>& stopFlag_;
    std::vector<std::shared_ptr<IReportObserver>> observers_;
};

} // namespace etd
