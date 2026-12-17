#pragma once
#include <string>

namespace etd {

struct Config {
    bool monitorMode = false;
    std::string traceTarget = "8.8.8.8";
    int switchTimeoutMs = 12000;
    int maxSubnetHosts = 254;
    int maxHops = 30;
    int bgScanIntervalSec = 30;
    std::string csvPath;

    // Configureerbare gewichten uit Algorithm 2 (0.0 - 1.0)
    double weightLocalIpMismatch = 0.05;
    double weightNoClientIsolation = 0.05;
    double weightHighIndicator = 0.90;
};

} // namespace etd
