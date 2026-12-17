#pragma once
#include "Config.hpp"
#include "Models.hpp"
#include <atomic>
#include <guiddef.h>
#include <memory>
#include <utility>
#include <vector>

namespace etd {

// Context die wordt gedeeld door parallelle netwerk-probes
struct ProbeContext {
    GUID ifaceGuid{};
    LocalIpData localIp;
    bool tryFlushArp = false;
    const Config& config;
    const std::atomic<bool>& stopFlag;
};

// Strategy-interface voor losse netwerkmetingen
class IFeatureProbe {
public:
    virtual ~IFeatureProbe() = default;
    virtual void execute(const ProbeContext& ctx, ApFeatures& target) const = 0;
};

class LocalIpInspector {
public:
    LocalIpData query(const GUID& ifaceGuid) const;
    LocalIpData waitUntilReady(const GUID& ifaceGuid, int timeoutMs, const std::atomic<bool>& stopFlag) const;
};

class ExternalIpProbe final : public IFeatureProbe {
public:
    void execute(const ProbeContext& ctx, ApFeatures& target) const override;
};

class TracerouteProbe final : public IFeatureProbe {
public:
    void execute(const ProbeContext& ctx, ApFeatures& target) const override;
};

class SubnetDeviceProbe final : public IFeatureProbe {
public:
    void execute(const ProbeContext& ctx, ApFeatures& target) const override;
    std::pair<int, int> scan(const LocalIpData& local, int maxHosts, bool tryFlushArp,
                             const std::atomic<bool>& stopFlag) const;
};

// Coordineert LocalIpInspector + parallelle uitvoering van alle IFeatureProbes
class FeatureCollector {
public:
    explicit FeatureCollector(const Config& cfg, const std::atomic<bool>& stopFlag);

    void addProbe(std::unique_ptr<IFeatureProbe> probe);
    ApFeatures collect(const GUID& ifaceGuid, const BssidInfo& radioInfo, bool tryFlushArp) const;
    std::pair<int, int> quickClientIsolationScan(const GUID& ifaceGuid) const;

private:
    const Config& cfg_;
    const std::atomic<bool>& stopFlag_;
    LocalIpInspector localIpInspector_;
    SubnetDeviceProbe bgDeviceProbe_;
    std::vector<std::unique_ptr<IFeatureProbe>> probes_;
};

} // namespace etd
