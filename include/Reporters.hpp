#pragma once
#include "Models.hpp"
#include <optional>
#include <string>

namespace etd {

// Observer-interface voor rapportage en logging
class IReportObserver {
public:
    virtual ~IReportObserver() = default;
    virtual void onAnalysisComplete(const ApFeatures& ap1,
                                    const std::optional<ApFeatures>& ap2Opt,
                                    const AnalysisResult& result) = 0;
    virtual void onBackgroundPeerAlert(int peerCount) = 0;
};

class ConsoleReporter final : public IReportObserver {
public:
    void onAnalysisComplete(const ApFeatures& ap1,
                            const std::optional<ApFeatures>& ap2Opt,
                            const AnalysisResult& result) override;
    void onBackgroundPeerAlert(int peerCount) override;
};

class CsvReporter final : public IReportObserver {
public:
    explicit CsvReporter(std::string filePath);

    void onAnalysisComplete(const ApFeatures& ap1,
                            const std::optional<ApFeatures>& ap2Opt,
                            const AnalysisResult& result) override;
    void onBackgroundPeerAlert(int peerCount) override;

private:
    std::string filePath_;
};

} // namespace etd
