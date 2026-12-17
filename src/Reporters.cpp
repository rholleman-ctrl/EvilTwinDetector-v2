#include "Reporters.hpp"
#include "Utils.hpp"
#include <algorithm>
#include <fstream>
#include <iomanip>
#include <iostream>

namespace etd {

void ConsoleReporter::onAnalysisComplete(const ApFeatures& ap1,
                                         const std::optional<ApFeatures>& ap2Opt,
                                         const AnalysisResult& res) {
    auto fmtVal = [](const std::string& s) { return s.empty() ? std::string("UNAVAILABLE") : s; };
    auto fmtInt = [](int v) { return v < 0 ? std::string("UNAVAILABLE") : std::to_string(v); };

    auto row = [](const std::string& label, const std::string& v1, const std::string& v2) {
        std::cout << "| " << std::left << std::setw(22) << label
                  << "| " << std::setw(32) << v1.substr(0, 31)
                  << "| " << std::setw(32) << v2.substr(0, 31) << "|\n";
    };

    std::string sep(92, '-');
    std::cout << "\n" << sep << "\n";
    std::cout << " EVIL TWIN DETECTOR RAPPORT  [" << currentTimestampIso() << "]\n";
    std::cout << " SSID: " << ap1.radio.ssid << "\n";
    std::cout << sep << "\n";
    row("Eigenschap", "AP1 (Initieel / Auto)", ap2Opt ? "AP2 (Vergelijking)" : "AP2 (Niet gevonden)");
    std::cout << sep << "\n";

    std::string ap2Bssid = ap2Opt ? ap2Opt->radio.bssidString() : "N/A";
    std::string ap2Chan  = ap2Opt ? ("CH " + std::to_string(ap2Opt->radio.channel) + " (" + std::to_string(ap2Opt->radio.signalQuality) + "%)") : "N/A";
    std::string ap2Ip    = ap2Opt ? fmtVal(ap2Opt->localIp.ip) : "N/A";
    std::string ap2Sub   = ap2Opt ? fmtVal(ap2Opt->localIp.networkId + " / " + ap2Opt->localIp.subnetMask) : "N/A";
    std::string ap2Gw    = ap2Opt ? fmtVal(ap2Opt->localIp.gateway) : "N/A";
    std::string ap2Dhcp  = ap2Opt ? fmtVal(ap2Opt->localIp.dhcpServer) : "N/A";
    std::string ap2Devs  = ap2Opt ? (fmtInt(ap2Opt->visibleDevices) + " (peers: " + fmtInt(ap2Opt->peerClients) + ")") : "N/A";
    std::string ap2Pub   = ap2Opt ? fmtVal(ap2Opt->externalIp.publicIp) : "N/A";
    std::string ap2Org   = ap2Opt ? fmtVal(ap2Opt->externalIp.organisation) : "N/A";
    std::string ap2Hops  = ap2Opt ? fmtInt(ap2Opt->hops) : "N/A";

    row("MAC-adres (BSSID)", ap1.radio.bssidString(), ap2Bssid);
    row("Kanaal / Kwaliteit", "CH " + std::to_string(ap1.radio.channel) + " (" + std::to_string(ap1.radio.signalQuality) + "%)", ap2Chan);
    row("Lokaal IPv4", fmtVal(ap1.localIp.ip), ap2Ip);
    row("Subnet / Mask", fmtVal(ap1.localIp.networkId + " / " + ap1.localIp.subnetMask), ap2Sub);
    row("Default Gateway", fmtVal(ap1.localIp.gateway), ap2Gw);
    row("DHCP-server", fmtVal(ap1.localIp.dhcpServer), ap2Dhcp);
    row("Zichtbare apparaten", fmtInt(ap1.visibleDevices) + " (peers: " + fmtInt(ap1.peerClients) + ")", ap2Devs);
    row("Extern IP", fmtVal(ap1.externalIp.publicIp), ap2Pub);
    row("Externe Org (ISP)", fmtVal(ap1.externalIp.organisation), ap2Org);
    row("Hops naar internet", fmtInt(ap1.hops), ap2Hops);
    std::cout << sep << "\n";

    std::cout << " Evil Twin Kans       : " << std::fixed << std::setprecision(0)
              << (res.probability * 100.0) << "%  [" << riskToString(res.risk) << "]\n";
    std::cout << " Beoordeling          : " << res.scenario << "\n";

    if (!res.findings.empty()) {
        std::cout << " Details:\n";
        for (const auto& f : res.findings) {
            std::cout << "   - " << f << "\n";
        }
    }
    std::cout << sep << "\n";
}

void ConsoleReporter::onBackgroundPeerAlert(int peerCount) {
    std::cout << "[" << currentTimestampIso()
              << "] [ALERT] Achtergrond-scan vond " << peerCount
              << " peer-apparaat/apparaten in het lokale subnet (geen client isolation).\n";
}

CsvReporter::CsvReporter(std::string filePath) : filePath_(std::move(filePath)) {}

void CsvReporter::onAnalysisComplete(const ApFeatures& ap1,
                                     const std::optional<ApFeatures>& ap2Opt,
                                     const AnalysisResult& res) {
    if (filePath_.empty()) return;

    bool writeHeader = false;
    {
        std::ifstream check(filePath_);
        writeHeader = !check.good() || check.peek() == std::ifstream::traits_type::eof();
    }

    std::ofstream out(filePath_, std::ios::app);
    if (!out) return;

    auto esc = [](std::string s) {
        std::replace(s.begin(), s.end(), ',', ';');
        return s;
    };

    if (writeHeader) {
        out << "timestamp,ssid,ap1_bssid,ap1_ch,ap1_ip,ap1_gw,ap1_devs,ap1_ext_ip,ap1_org,ap1_hops,"
               "ap2_bssid,ap2_ch,ap2_ip,ap2_gw,ap2_devs,ap2_ext_ip,ap2_org,ap2_hops,"
               "probability_pct,risk,scenario\n";
    }

    out << currentTimestampIso() << "," << esc(ap1.radio.ssid) << ","
        << ap1.radio.bssidString() << "," << ap1.radio.channel << ","
        << ap1.localIp.ip << "," << ap1.localIp.gateway << "," << ap1.visibleDevices << ","
        << ap1.externalIp.publicIp << "," << esc(ap1.externalIp.organisation) << "," << ap1.hops << ",";

    if (ap2Opt) {
        out << ap2Opt->radio.bssidString() << "," << ap2Opt->radio.channel << ","
            << ap2Opt->localIp.ip << "," << ap2Opt->localIp.gateway << "," << ap2Opt->visibleDevices << ","
            << ap2Opt->externalIp.publicIp << "," << esc(ap2Opt->externalIp.organisation) << "," << ap2Opt->hops << ",";
    } else {
        out << ",,,,,,,,";
    }

    out << static_cast<int>(res.probability * 100.0) << ","
        << riskToString(res.risk) << "," << esc(res.scenario) << "\n";
}

void CsvReporter::onBackgroundPeerAlert(int) {}

} // namespace etd
