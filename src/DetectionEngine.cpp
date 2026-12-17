#include "DetectionEngine.hpp"
#include "Utils.hpp"
#include <algorithm>

namespace etd {

bool LocalIpMismatchRule::evaluate(const EvaluationContext& ctx, AnalysisResult& result) const {
    if (!ctx.ap1.localIp.matchesNetwork(ctx.ap2.localIp)) {
        result.probability += ctx.config.weightLocalIpMismatch;
        if (result.risk == RiskLevel::Low) result.risk = RiskLevel::Middle;
        result.findings.push_back("Local IP network differs between AP1 (" + ctx.ap1.localIp.networkId +
                                  ", GW " + ctx.ap1.localIp.gateway + ") and AP2 (" + ctx.ap2.localIp.networkId +
                                  ", GW " + ctx.ap2.localIp.gateway + ").");
        return true;
    }
    return false;
}

bool ClientIsolationRule::evaluate(const EvaluationContext& ctx, AnalysisResult& result) const {
    if (ctx.ap1.visibleDevices > 1 || ctx.ap2.visibleDevices > 1) {
        result.probability += ctx.config.weightNoClientIsolation;
        if (result.risk == RiskLevel::Low) result.risk = RiskLevel::Middle;
        result.findings.push_back("No client isolation detected (AP1 peers: " +
                                  std::to_string(std::max(0, ctx.ap1.peerClients)) +
                                  ", AP2 peers: " + std::to_string(std::max(0, ctx.ap2.peerClients)) + ").");
        return true;
    }
    return false;
}

bool ExternalOrgMismatchRule::evaluate(const EvaluationContext& ctx, AnalysisResult& result) const {
    if (!ctx.ap1.externalIp.valid || !ctx.ap2.externalIp.valid) return false;
    if (toLower(ctx.ap1.externalIp.organisation) != toLower(ctx.ap2.externalIp.organisation)) {
        result.probability += ctx.config.weightHighIndicator;
        result.risk = RiskLevel::High;
        result.scenario = "Mobile Evil Twin Setup (different external ISP/organisation)";
        result.findings.push_back("External ISP/organisation mismatch: '" + ctx.ap1.externalIp.organisation +
                                  "' vs '" + ctx.ap2.externalIp.organisation + "'.");
        return true;
    }
    return false;
}

bool ClonedMacRule::evaluate(const EvaluationContext& ctx, AnalysisResult& result) const {
    bool cloned = ctx.clonedMacSameSsid ||
                  (ctx.ap1.radio.bssid == ctx.ap2.radio.bssid &&
                   ctx.ap1.radio.channel != 0 && ctx.ap2.radio.channel != 0 &&
                   ctx.ap1.radio.channel != ctx.ap2.radio.channel);
    if (cloned) {
        result.probability += ctx.config.weightHighIndicator;
        result.risk = RiskLevel::High;
        result.scenario = "Bridge/Relay Evil Twin Setup (cloned MAC address on different channel)";
        result.findings.push_back("Identical BSSID (" + ctx.ap1.radio.bssidString() +
                                  ") detected on two different Wi-Fi channels (CH " +
                                  std::to_string(ctx.ap1.radio.channel) + " vs CH " +
                                  std::to_string(ctx.ap2.radio.channel) + ").");
        return true;
    }
    return false;
}

bool HopCountMismatchRule::evaluate(const EvaluationContext& ctx, AnalysisResult& result) const {
    if (ctx.ap1.hops <= 0 || ctx.ap2.hops <= 0) return false;
    if (ctx.ap1.hops != ctx.ap2.hops) {
        result.probability += ctx.config.weightHighIndicator;
        result.risk = RiskLevel::High;
        result.scenario = "Bridge/Relay Evil Twin Setup (extra network hop detected)";
        result.findings.push_back("Hop count to " + ctx.config.traceTarget + " differs: AP1 = " +
                                  std::to_string(ctx.ap1.hops) + " hops vs AP2 = " +
                                  std::to_string(ctx.ap2.hops) + " hops.");
        return true;
    }
    return false;
}

DetectionEngine::DetectionEngine(const Config& cfg) : cfg_(cfg) {}

void DetectionEngine::addRule(std::unique_ptr<IDetectionRule> rule) {
    rules_.push_back(std::move(rule));
}

AnalysisResult DetectionEngine::analyze(const ApFeatures& ap1,
                                        const std::optional<ApFeatures>& ap2Opt,
                                        bool clonedMacSameSsid) const {
    AnalysisResult res{};

    if (!ap2Opt.has_value()) {
        res.singleApOnly = true;
        if (ap1.visibleDevices > 1) {
            res.probability = cfg_.weightNoClientIsolation;
            res.risk = RiskLevel::Middle;
            res.scenario = "Inconclusive (single AP only; no client isolation detected)";
            res.findings.push_back("Client isolation appears disabled on AP1 (" +
                                   std::to_string(ap1.peerClients) + " peer device(s) visible).");
        } else {
            res.probability = 0.0;
            res.risk = RiskLevel::Inconclusive;
            res.scenario = "Inconclusive (no second AP with same SSID available to compare)";
        }
        if (ap1.externalIp.tlsWarning) {
            res.findings.push_back("WARNING: TLS certificate validation failed during external IP check (possible MITM/captive portal).");
        }
        return res;
    }

    const ApFeatures& ap2 = *ap2Opt;
    EvaluationContext ctx{ap1, ap2, clonedMacSameSsid, cfg_};

    for (const auto& rule : rules_) {
        if (rule->category() == RuleCategory::SoftIndicator) {
            rule->evaluate(ctx, res);
        }
    }

    if (ap1.externalIp.tlsWarning || ap2.externalIp.tlsWarning) {
        res.findings.push_back("WARNING: TLS certificate error during HTTPS lookup (possible MITM or captive portal).");
    }

    bool highTriggered = false;
    for (const auto& rule : rules_) {
        if (rule->category() == RuleCategory::HighConfidence) {
            if (rule->evaluate(ctx, res)) {
                highTriggered = true;
                break;
            }
        }
    }

    if (!highTriggered) {
        if (res.risk == RiskLevel::Middle) {
            res.scenario = "Suspicious network configuration (low-certainty indicators only)";
        } else {
            res.scenario = "No Evil Twin detected";
        }
        if (!ap1.externalIp.valid || !ap2.externalIp.valid) {
            res.findings.push_back("Note: External IP/organisation unavailable on one or both APs (captive portal/offline?).");
        }
        if (ap1.hops <= 0 || ap2.hops <= 0) {
            res.findings.push_back("Note: Traceroute hop count unavailable on one or both APs (ICMP blocked?).");
        }
    }

    res.probability = std::min(1.0, res.probability);
    return res;
}

} // namespace etd
