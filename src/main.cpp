#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>

#include "Config.hpp"
#include "DetectionEngine.hpp"
#include "EvilTwinDetector.hpp"
#include "NetworkProbes.hpp"
#include "Reporters.hpp"
#include "Utils.hpp"
#include "WindowsWlanAdapter.hpp"

#include <algorithm>
#include <atomic>
#include <iostream>
#include <memory>
#include <string>

namespace {

std::atomic<bool> g_stopRequested{false};

BOOL WINAPI ConsoleCtrlHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_CLOSE_EVENT) {
        g_stopRequested.store(true);
        return TRUE;
    }
    return FALSE;
}

void printUsage() {
    std::cout << "Evil Twin Wi-Fi Detector (OO C++17 Windows CLI)\n\n"
              << "Usage: evil_twin_detector.exe [options]\n"
              << "  --once                Run a single detection cycle and exit (default)\n"
              << "  --monitor             Continuously monitor AP roaming & client isolation\n"
              << "  --target <IPv4>       Traceroute destination IP (default: 8.8.8.8)\n"
              << "  --timeout <ms>        AP switch / DHCP timeout in ms (default: 12000)\n"
              << "  --max-hosts <n>       Max subnet hosts to scan (default: 254)\n"
              << "  --csv <filepath>      Append scan results to a CSV file\n"
              << "  -h, --help            Show this help message\n";
}

bool parseArgs(int argc, char* argv[], etd::Config& cfg, bool& showHelpOnly) {
    showHelpOnly = false;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--once") {
            cfg.monitorMode = false;
        } else if (arg == "--monitor") {
            cfg.monitorMode = true;
        } else if (arg == "--target" && i + 1 < argc) {
            cfg.traceTarget = argv[++i];
        } else if (arg == "--timeout" && i + 1 < argc) {
            cfg.switchTimeoutMs = std::max(3000, std::stoi(argv[++i]));
        } else if (arg == "--max-hosts" && i + 1 < argc) {
            cfg.maxSubnetHosts = std::clamp(std::stoi(argv[++i]), 16, 4096);
        } else if (arg == "--csv" && i + 1 < argc) {
            cfg.csvPath = argv[++i];
        } else if (arg == "-h" || arg == "--help") {
            showHelpOnly = true;
            return true;
        } else {
            std::cerr << "Unknown argument: " << arg << "\n";
            return false;
        }
    }
    return true;
}

} // namespace

int main(int argc, char* argv[]) {
    using namespace etd;

    Config cfg{};
    bool helpOnly = false;
    if (!parseArgs(argc, argv, cfg, helpOnly)) {
        printUsage();
        return 1;
    }
    if (helpOnly) {
        printUsage();
        return 0;
    }

    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    WinsockGuard wsa;
    if (!wsa.ok()) {
        std::cerr << "[ERROR] WSAStartup failed.\n";
        return 1;
    }

    WindowsWlanAdapter wlan(g_stopRequested);
    std::string err;
    if (!wlan.open(err)) {
        std::cerr << "[ERROR] " << err << "\n";
        return 1;
    }

    GUID ifaceGuid{};
    std::wstring ifaceDesc;
    if (!wlan.findConnectedInterface(ifaceGuid, ifaceDesc, err)) {
        std::cerr << "[ERROR] " << err << "\n";
        return 1;
    }
    std::wcout << L"[*] Using Wi-Fi adapter: " << ifaceDesc << L"\n";

    FeatureCollector collector(cfg, g_stopRequested);
    collector.addProbe(std::make_unique<ExternalIpProbe>());
    collector.addProbe(std::make_unique<TracerouteProbe>());
    collector.addProbe(std::make_unique<SubnetDeviceProbe>());

    DetectionEngine engine(cfg);
    engine.addRule(std::make_unique<LocalIpMismatchRule>());
    engine.addRule(std::make_unique<ClientIsolationRule>());
    engine.addRule(std::make_unique<ExternalOrgMismatchRule>());
    engine.addRule(std::make_unique<ClonedMacRule>());
    engine.addRule(std::make_unique<HopCountMismatchRule>());

    EvilTwinDetector detector(wlan, collector, engine, cfg, g_stopRequested);
    detector.addObserver(std::make_shared<ConsoleReporter>());
    if (!cfg.csvPath.empty()) {
        detector.addObserver(std::make_shared<CsvReporter>(cfg.csvPath));
    }

    std::string lastApKey;
    detector.runSingleCycle(ifaceGuid, lastApKey);

    if (cfg.monitorMode) {
        detector.runMonitorLoop(ifaceGuid, lastApKey);
    }

    std::cout << "\n[*] Shutting down cleanly.\n";
    return 0;
}
