#pragma once
#include "Config.hpp"
#include "Models.hpp"
#include <memory>
#include <optional>
#include <vector>

namespace etd {

enum class RuleCategory {
    SoftIndicator,   // Telt altijd op (bijv. +5% local IP / client isolation)
    HighConfidence   // Stopt verdere high-confidence evaluatie bij match (+90%)
};

struct EvaluationContext {
    const ApFeatures& ap1;
    const ApFeatures& ap2;
    bool clonedMacSameSsid = false;
    const Config& config;
};

// Strategy/Rule-interface voor Evil Twin beslisregels
class IDetectionRule {
public:
    virtual ~IDetectionRule() = default;
    virtual RuleCategory category() const = 0;
    virtual bool evaluate(const EvaluationContext& ctx, AnalysisResult& result) const = 0;
};

class LocalIpMismatchRule final : public IDetectionRule {
public:
    RuleCategory category() const override { return RuleCategory::SoftIndicator; }
    bool evaluate(const EvaluationContext& ctx, AnalysisResult& result) const override;
};

class ClientIsolationRule final : public IDetectionRule {
public:
    RuleCategory category() const override { return RuleCategory::SoftIndicator; }
    bool evaluate(const EvaluationContext& ctx, AnalysisResult& result) const override;
};

class ExternalOrgMismatchRule final : public IDetectionRule {
public:
    RuleCategory category() const override { return RuleCategory::HighConfidence; }
    bool evaluate(const EvaluationContext& ctx, AnalysisResult& result) const override;
};

class ClonedMacRule final : public IDetectionRule {
public:
    RuleCategory category() const override { return RuleCategory::HighConfidence; }
    bool evaluate(const EvaluationContext& ctx, AnalysisResult& result) const override;
};

class HopCountMismatchRule final : public IDetectionRule {
public:
    RuleCategory category() const override { return RuleCategory::HighConfidence; }
    bool evaluate(const EvaluationContext& ctx, AnalysisResult& result) const override;
};

// Voert de geregistreerde regels uit volgens Algorithm 2 / Figuur 2
class DetectionEngine {
public:
    explicit DetectionEngine(const Config& cfg);

    void addRule(std::unique_ptr<IDetectionRule> rule);
    AnalysisResult analyze(const ApFeatures& ap1,
                           const std::optional<ApFeatures>& ap2Opt,
                           bool clonedMacSameSsid) const;

private:
    const Config& cfg_;
    std::vector<std::unique_ptr<IDetectionRule>> rules_;
};

} // namespace etd
