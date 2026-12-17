#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <netioapi.h>
#include <winhttp.h>

#include "NetworkProbes.hpp"
#include "Utils.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <future>
#include <mutex>
#include <set>
#include <thread>

namespace etd {

namespace {
bool fetchHttpsJson(const std::wstring& host, const std::wstring& path,
                    std::string& bodyOut, bool& tlsErrorOut, std::string& errOut) {
    tlsErrorOut = false;
    HINTERNET hSession = WinHttpOpen(L"EvilTwinDetector/2.0",
                                     WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                     WINHTTP_NO_PROXY_NAME,
                                     WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        errOut = "WinHttpOpen failed";
        return false;
    }
    WinHttpSetTimeouts(hSession, 3000, 3000, 3000, 4000);

    HINTERNET hConnect = WinHttpConnect(hSession, host.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        errOut = "WinHttpConnect failed";
        return false;
    }

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", path.c_str(),
                                            nullptr, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES,
                                            WINHTTP_FLAG_SECURE);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        errOut = "WinHttpOpenRequest failed";
        return false;
    }

    bool ok = false;
    if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                           WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        WinHttpQueryHeaders(hRequest,
                            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX,
                            &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);

        if (statusCode == 200) {
            bodyOut.clear();
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
                std::string chunk(avail, '\0');
                DWORD read = 0;
                if (WinHttpReadData(hRequest, chunk.data(), avail, &read) && read > 0) {
                    chunk.resize(read);
                    bodyOut += chunk;
                }
                if (bodyOut.size() > 65536) break;
            }
            ok = !bodyOut.empty();
        } else {
            errOut = "HTTP status " + std::to_string(statusCode) + " (captive portal or rate limit?)";
        }
    } else {
        DWORD err = GetLastError();
        if (err == ERROR_WINHTTP_SECURE_FAILURE ||
            err == ERROR_WINHTTP_SECURE_CERT_CN_INVALID ||
            err == ERROR_WINHTTP_SECURE_CERT_DATE_INVALID ||
            err == ERROR_WINHTTP_SECURE_INVALID_CA) {
            tlsErrorOut = true;
            errOut = "TLS certificate validation failed (possible MITM or captive portal)";
        } else {
            errOut = "WinHTTP error " + std::to_string(err);
        }
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok;
}
} // namespace

// ============================================================================
// LocalIpInspector
// ============================================================================
LocalIpData LocalIpInspector::query(const GUID& ifaceGuid) const {
    LocalIpData result{};
    std::string targetGuid = toLower(guidToString(ifaceGuid));

    ULONG bufSize = 16384;
    std::vector<uint8_t> buffer(bufSize);
    DWORD ret = ERROR_BUFFER_OVERFLOW;

    for (int attempt = 0; attempt < 3 && ret == ERROR_BUFFER_OVERFLOW; ++attempt) {
        buffer.resize(bufSize);
        ret = GetAdaptersAddresses(
            AF_INET,
            GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS,
            nullptr,
            reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()),
            &bufSize);
    }
    if (ret != NO_ERROR) return result;

    auto* adapter = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
    while (adapter) {
        if (adapter->AdapterName && toLower(adapter->AdapterName) == targetGuid) {
            result.ifIndex = adapter->IfIndex;

            for (auto* uni = adapter->FirstUnicastAddress; uni; uni = uni->Next) {
                if (uni->Address.lpSockaddr && uni->Address.lpSockaddr->sa_family == AF_INET) {
                    auto* sin = reinterpret_cast<sockaddr_in*>(uni->Address.lpSockaddr);
                    uint32_t ipHost = ntohl(sin->sin_addr.S_un.S_addr);
                    bool isApipa = ((ipHost & 0xFFFF0000u) == 0xA9FE0000u);
                    if (ipHost == 0) continue;

                    if (!result.valid || !isApipa) {
                        uint8_t prefix = uni->OnLinkPrefixLength;
                        uint32_t maskHost = (prefix == 0) ? 0u : (0xFFFFFFFFu << (32 - std::min<uint8_t>(prefix, 32)));
                        result.ipHostOrder = ipHost;
                        result.maskHostOrder = maskHost;
                        result.ip = ipv4ToString(ipHost);
                        result.subnetMask = ipv4ToString(maskHost);
                        result.networkId = ipv4ToString(ipHost & maskHost);
                        result.valid = !isApipa;
                        if (!isApipa) break;
                    }
                }
            }

            for (auto* gw = adapter->FirstGatewayAddress; gw; gw = gw->Next) {
                if (gw->Address.lpSockaddr && gw->Address.lpSockaddr->sa_family == AF_INET) {
                    auto* sin = reinterpret_cast<sockaddr_in*>(gw->Address.lpSockaddr);
                    result.gatewayHostOrder = ntohl(sin->sin_addr.S_un.S_addr);
                    result.gateway = ipv4ToString(result.gatewayHostOrder);
                    break;
                }
            }

            if (adapter->Dhcpv4Server.lpSockaddr &&
                adapter->Dhcpv4Server.lpSockaddr->sa_family == AF_INET) {
                auto* sin = reinterpret_cast<sockaddr_in*>(adapter->Dhcpv4Server.lpSockaddr);
                result.dhcpServer = ipv4ToString(ntohl(sin->sin_addr.S_un.S_addr));
            }
            break;
        }
        adapter = adapter->Next;
    }
    return result;
}

LocalIpData LocalIpInspector::waitUntilReady(const GUID& ifaceGuid, int timeoutMs,
                                             const std::atomic<bool>& stopFlag) const {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    LocalIpData data{};
    while (std::chrono::steady_clock::now() < deadline && !stopFlag.load()) {
        data = query(ifaceGuid);
        if (data.valid && !data.gateway.empty()) return data;
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
    }
    return data;
}

// ============================================================================
// ExternalIpProbe
// ============================================================================
void ExternalIpProbe::execute(const ProbeContext&, ApFeatures& target) const {
    ExternalIpData ext{};
    std::string body;
    bool tlsErr = false;
    std::string err;

    if (fetchHttpsJson(L"ipinfo.io", L"/json", body, tlsErr, err)) {
        ext.publicIp = extractJsonString(body, "ip");
        ext.domain = extractJsonString(body, "hostname");
        ext.organisation = extractJsonString(body, "org");
        ext.country = extractJsonString(body, "country");
        ext.valid = !ext.publicIp.empty() && !ext.organisation.empty();
        if (ext.valid) {
            target.externalIp = ext;
            return;
        }
    }
    ext.tlsWarning = tlsErr;
    ext.errorNote = err;

    if (!tlsErr && fetchHttpsJson(L"ipapi.co", L"/json/", body, tlsErr, err)) {
        ext.publicIp = extractJsonString(body, "ip");
        ext.organisation = extractJsonString(body, "org");
        ext.country = extractJsonString(body, "country_code");
        ext.valid = !ext.publicIp.empty() && !ext.organisation.empty();
        if (ext.valid) {
            ext.errorNote.clear();
            target.externalIp = ext;
            return;
        }
    }
    if (tlsErr) {
        ext.tlsWarning = true;
        ext.errorNote = err;
    }
    target.externalIp = ext;
}

// ============================================================================
// TracerouteProbe
// ============================================================================
void TracerouteProbe::execute(const ProbeContext& ctx, ApFeatures& target) const {
    in_addr destAddr{};
    if (inet_pton(AF_INET, ctx.config.traceTarget.c_str(), &destAddr) != 1) {
        target.hops = -1;
        return;
    }

    HANDLE hIcmp = IcmpCreateFile();
    if (hIcmp == INVALID_HANDLE_VALUE) {
        target.hops = -1;
        return;
    }

    const char sendData[16] = "ETD_HOP_PROBE!!";
    std::array<uint8_t, sizeof(ICMP_ECHO_REPLY) + sizeof(sendData) + 64> replyBuf{};

    auto probeTtl = [&](UCHAR ttl, DWORD timeoutMs) -> ULONG {
        IP_OPTION_INFORMATION ipOpt{};
        ipOpt.Ttl = ttl;
        DWORD replies = IcmpSendEcho(
            hIcmp, destAddr.S_un.S_addr,
            const_cast<char*>(sendData), sizeof(sendData),
            &ipOpt, replyBuf.data(), static_cast<DWORD>(replyBuf.size()), timeoutMs);
        if (replies > 0) {
            auto* reply = reinterpret_cast<PICMP_ECHO_REPLY>(replyBuf.data());
            return reply->Status;
        }
        return IP_REQ_TIMED_OUT;
        };

    // 1. Wacht tot het doel op het (nieuwe) AP daadwerkelijk bereikbaar is via ICMP
    const int waitLimitMs = std::min(ctx.config.switchTimeoutMs, 8000);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(waitLimitMs);
    bool reachable = false;
    while (std::chrono::steady_clock::now() < deadline && !ctx.stopFlag.load()) {
        if (probeTtl(64, 1000) == IP_SUCCESS) {
            reachable = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }

    if (!reachable) {
        IcmpCloseHandle(hIcmp);
        target.hops = -1;
        return;
    }

    // 2. Binary search op TTL 1..maxHops (slechts ~5 stappen, geen ICMP-flood)
    int low = 1;
    int high = std::clamp(ctx.config.maxHops, 1, 64);
    int best = -1;

    while (low <= high && !ctx.stopFlag.load()) {
        int mid = low + (high - low) / 2;
        bool reached = false;

        for (int attempt = 0; attempt < 3 && !ctx.stopFlag.load(); ++attempt) {
            ULONG status = probeTtl(static_cast<UCHAR>(mid), 1000);
            if (status == IP_SUCCESS) {
                reached = true;
                break;
            }
            if (status == IP_TTL_EXPIRED_TRANSIT) {
                reached = false;
                break;
            }
        }

        if (reached) {
            best = mid;
            high = mid - 1;
        }
        else {
            low = mid + 1;
        }
    }

    IcmpCloseHandle(hIcmp);
    target.hops = best;
}

// ============================================================================
// SubnetDeviceProbe
// ============================================================================
std::pair<int, int> SubnetDeviceProbe::scan(const LocalIpData& local, int maxHosts,
                                            bool tryFlushArp, const std::atomic<bool>& stopFlag) const {
    if (!local.valid || local.maskHostOrder == 0) {
        return {-1, -1};
    }

    if (tryFlushArp && local.ifIndex != 0) {
        FlushIpNetTable2(AF_INET, local.ifIndex);
    }

    uint32_t netAddr = local.ipHostOrder & local.maskHostOrder;
    uint32_t bcastAddr = netAddr | (~local.maskHostOrder);
    uint64_t totalHostSpace = (bcastAddr > netAddr + 1) ? (bcastAddr - netAddr - 1) : 0;

    std::vector<uint32_t> targets;
    if (totalHostSpace <= static_cast<uint64_t>(maxHosts)) {
        targets.reserve(static_cast<size_t>(totalHostSpace));
        for (uint32_t ip = netAddr + 1; ip < bcastAddr; ++ip) {
            if (ip != local.ipHostOrder) targets.push_back(ip);
        }
    } else {
        uint32_t local24Base = local.ipHostOrder & 0xFFFFFF00u;
        for (uint32_t offset = 1; offset <= 254 && static_cast<int>(targets.size()) < maxHosts; ++offset) {
            uint32_t candidate = local24Base + offset;
            if (candidate > netAddr && candidate < bcastAddr && candidate != local.ipHostOrder) {
                targets.push_back(candidate);
            }
        }
        if (local.gatewayHostOrder != 0 &&
            std::find(targets.begin(), targets.end(), local.gatewayHostOrder) == targets.end()) {
            targets.push_back(local.gatewayHostOrder);
        }
    }

    std::mutex respMtx;
    std::set<uint32_t> activeHosts;
    std::atomic<size_t> cursor{0};
    const int numThreads = std::min<int>(32, std::max<int>(1, static_cast<int>(targets.size())));
    std::vector<std::thread> workers;

    for (int t = 0; t < numThreads; ++t) {
        workers.emplace_back([&]() {
            HANDLE hIcmp = IcmpCreateFile();
            if (hIcmp == INVALID_HANDLE_VALUE) return;

            const char payload[8] = "ETD_ARP";
            std::array<uint8_t, sizeof(ICMP_ECHO_REPLY) + sizeof(payload) + 16> replyBuf{};

            while (!stopFlag.load()) {
                size_t idx = cursor.fetch_add(1);
                if (idx >= targets.size()) break;

                uint32_t targetHost = targets[idx];
                DWORD replies = IcmpSendEcho(
                    hIcmp, htonl(targetHost),
                    const_cast<char*>(payload), sizeof(payload),
                    nullptr, replyBuf.data(), static_cast<DWORD>(replyBuf.size()), 150);

                if (replies > 0) {
                    auto* reply = reinterpret_cast<PICMP_ECHO_REPLY>(replyBuf.data());
                    if (reply->Status == IP_SUCCESS) {
                        std::lock_guard<std::mutex> lk(respMtx);
                        activeHosts.insert(targetHost);
                    }
                }
            }
            IcmpCloseHandle(hIcmp);
        });
    }
    for (auto& w : workers) w.join();

    PMIB_IPNET_TABLE2 pNetTable = nullptr;
    if (GetIpNetTable2(AF_INET, &pNetTable) == NO_ERROR && pNetTable) {
        for (ULONG i = 0; i < pNetTable->NumEntries; ++i) {
            const auto& row = pNetTable->Table[i];
            if (local.ifIndex != 0 && row.InterfaceIndex != local.ifIndex) continue;
            if (row.Address.si_family != AF_INET || row.PhysicalAddressLength == 0) continue;
            if (row.State != NlnsReachable && row.State != NlnsDelay && row.State != NlnsProbe) continue;

            uint32_t ipHost = ntohl(row.Address.Ipv4.sin_addr.S_un.S_addr);
            if ((ipHost & local.maskHostOrder) != netAddr) continue;
            if (ipHost == local.ipHostOrder || ipHost == netAddr || ipHost == bcastAddr) continue;
            if ((ipHost & 0xF0000000u) == 0xE0000000u) continue;

            activeHosts.insert(ipHost);
        }
        FreeMibTable(pNetTable);
    }

    int peerCount = 0;
    for (uint32_t ip : activeHosts) {
        if (ip != local.gatewayHostOrder) peerCount++;
    }
    int totalVisible = peerCount + ((local.gatewayHostOrder != 0) ? 1 : 0);
    return {totalVisible, peerCount};
}

void SubnetDeviceProbe::execute(const ProbeContext& ctx, ApFeatures& target) const {
    auto [totalDev, peers] = scan(ctx.localIp, ctx.config.maxSubnetHosts, ctx.tryFlushArp, ctx.stopFlag);
    target.visibleDevices = totalDev;
    target.peerClients = peers;
}

// ============================================================================
// FeatureCollector
// ============================================================================
FeatureCollector::FeatureCollector(const Config& cfg, const std::atomic<bool>& stopFlag)
    : cfg_(cfg), stopFlag_(stopFlag) {}

void FeatureCollector::addProbe(std::unique_ptr<IFeatureProbe> probe) {
    probes_.push_back(std::move(probe));
}

ApFeatures FeatureCollector::collect(const GUID& ifaceGuid, const BssidInfo& radioInfo, bool tryFlushArp) const {
    ApFeatures result{};
    result.radio = radioInfo;
    result.localIp = localIpInspector_.waitUntilReady(ifaceGuid, cfg_.switchTimeoutMs, stopFlag_);
    if (!result.localIp.valid) {
        return result;
    }

    ProbeContext ctx{ ifaceGuid, result.localIp, tryFlushArp, cfg_, stopFlag_ };

    auto mergePartial = [&](const ApFeatures& partial) {
        if (partial.externalIp.valid || partial.externalIp.tlsWarning || !partial.externalIp.errorNote.empty()) {
            result.externalIp = partial.externalIp;
        }
        if (partial.hops >= 0) {
            result.hops = partial.hops;
        }
        if (partial.visibleDevices >= 0) {
            result.visibleDevices = partial.visibleDevices;
            result.peerClients = partial.peerClients;
        }
        };

    // Fase 1: Internet-probes parallel (zonder verstoring door ARP-flush / subnet-sweep)
    std::vector<std::future<ApFeatures>> futures;
    for (const auto& probe : probes_) {
        if (dynamic_cast<const SubnetDeviceProbe*>(probe.get()) != nullptr) continue;
        futures.push_back(std::async(std::launch::async, [&probe, &ctx]() {
            ApFeatures partial{};
            probe->execute(ctx, partial);
            return partial;
            }));
    }
    for (auto& fut : futures) {
        mergePartial(fut.get());
    }

    // Fase 2: Lokale subnet- & ARP-scan (client isolation)
    for (const auto& probe : probes_) {
        if (dynamic_cast<const SubnetDeviceProbe*>(probe.get()) == nullptr) continue;
        ApFeatures partial{};
        probe->execute(ctx, partial);
        mergePartial(partial);
    }

    result.collectionComplete = true;
    return result;
}

std::pair<int, int> FeatureCollector::quickClientIsolationScan(const GUID& ifaceGuid) const {
    LocalIpData local = localIpInspector_.query(ifaceGuid);
    return bgDeviceProbe_.scan(local, cfg_.maxSubnetHosts, false, stopFlag_);
}

} // namespace etd
