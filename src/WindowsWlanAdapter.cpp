#include "WindowsWlanAdapter.hpp"
#include "Utils.hpp"
#include <algorithm>
#include <chrono>
#include <cstring>
#include <windot11.h>  

namespace etd {

namespace {
std::string dot11SsidToString(const DOT11_SSID& ssid) {
    return std::string(reinterpret_cast<const char*>(ssid.ucSSID), ssid.uSSIDLength);
}
} // namespace

WindowsWlanAdapter::WindowsWlanAdapter(const std::atomic<bool>& stopFlag)
    : stopFlag_(stopFlag) {}

WindowsWlanAdapter::~WindowsWlanAdapter() {
    close();
}

bool WindowsWlanAdapter::open(std::string& errOut) {
    DWORD negotiatedVersion = 0;
    DWORD res = WlanOpenHandle(2, nullptr, &negotiatedVersion, &handle_);
    if (res != ERROR_SUCCESS) {
        errOut = formatWlanError("WlanOpenHandle", res);
        return false;
    }

    res = WlanRegisterNotification(
        handle_, WLAN_NOTIFICATION_SOURCE_ACM, TRUE,
        &WindowsWlanAdapter::notificationCallback, this, nullptr, nullptr);
    if (res != ERROR_SUCCESS) {
        errOut = formatWlanError("WlanRegisterNotification", res);
        return false;
    }
    return true;
}

void WindowsWlanAdapter::close() {
    if (handle_) {
        WlanRegisterNotification(handle_, WLAN_NOTIFICATION_SOURCE_NONE, TRUE, nullptr, nullptr, nullptr, nullptr);
        WlanCloseHandle(handle_, nullptr);
        handle_ = nullptr;
    }
}

bool WindowsWlanAdapter::findConnectedInterface(GUID& outGuid, std::wstring& outDesc, std::string& errOut) {
    PWLAN_INTERFACE_INFO_LIST pIfList = nullptr;
    DWORD res = WlanEnumInterfaces(handle_, nullptr, &pIfList);
    if (res != ERROR_SUCCESS || !pIfList) {
        errOut = formatWlanError("WlanEnumInterfaces", res);
        return false;
    }

    bool found = false;
    for (DWORD i = 0; i < pIfList->dwNumberOfItems; ++i) {
        const auto& info = pIfList->InterfaceInfo[i];
        if (info.isState == wlan_interface_state_connected) {
            outGuid = info.InterfaceGuid;
            outDesc = info.strInterfaceDescription;
            found = true;
            break;
        }
    }
    WlanFreeMemory(pIfList);

    if (!found) {
        errOut = "Geen verbonden Wi-Fi-interface gevonden. Maak eerst verbinding met een Wi-Fi-netwerk.";
    }
    return found;
}

bool WindowsWlanAdapter::getCurrentSession(const GUID& ifaceGuid, ActiveSession& outSession, std::string& errOut) {
    PWLAN_CONNECTION_ATTRIBUTES pConn = nullptr;
    DWORD dataSize = 0;
    WLAN_OPCODE_VALUE_TYPE opCode = wlan_opcode_value_type_invalid;

    DWORD res = WlanQueryInterface(
        handle_, &ifaceGuid, wlan_intf_opcode_current_connection,
        nullptr, &dataSize, reinterpret_cast<PVOID*>(&pConn), &opCode);
    if (res != ERROR_SUCCESS || !pConn) {
        errOut = formatWlanError("WlanQueryInterface(current_connection)", res);
        return false;
    }

    if (pConn->isState != wlan_interface_state_connected) {
        WlanFreeMemory(pConn);
        errOut = "Wi-Fi-interface is momenteel niet verbonden.";
        return false;
    }

    outSession.profileName = pConn->strProfileName;
    outSession.rawSsidBytes = dot11SsidToString(pConn->wlanAssociationAttributes.dot11Ssid);
    outSession.ap.ssid = outSession.rawSsidBytes;
    std::memcpy(outSession.ap.bssid.data(), pConn->wlanAssociationAttributes.dot11Bssid, 6);
    outSession.ap.signalQuality = pConn->wlanAssociationAttributes.wlanSignalQuality;
    outSession.ap.securityEnabled = (pConn->wlanSecurityAttributes.bSecurityEnabled != FALSE);
    WlanFreeMemory(pConn);

    PULONG pChannel = nullptr;
    DWORD chSize = 0;
    if (WlanQueryInterface(handle_, &ifaceGuid, wlan_intf_opcode_channel_number,
                           nullptr, &chSize, reinterpret_cast<PVOID*>(&pChannel), &opCode) == ERROR_SUCCESS && pChannel) {
        outSession.ap.channel = static_cast<int>(*pChannel);
        WlanFreeMemory(pChannel);
    }
    return true;
}

bool WindowsWlanAdapter::triggerScanAndWait(const GUID& ifaceGuid, int timeoutMs, std::string& errOut) {
    {
        std::lock_guard<std::mutex> lk(notifyMtx_);
        scanDone_ = false;
    }
    DWORD res = WlanScan(handle_, &ifaceGuid, nullptr, nullptr, nullptr);
    if (res != ERROR_SUCCESS) {
        errOut = formatWlanError("WlanScan", res);
        return false;
    }
    std::unique_lock<std::mutex> lk(notifyMtx_);
    notifyCv_.wait_for(lk, std::chrono::milliseconds(timeoutMs),
                       [this]() { return scanDone_ || stopFlag_.load(); });
    return true;
}

bool WindowsWlanAdapter::listApsForSsid(const GUID& ifaceGuid, const std::string& targetSsid,
                                        std::vector<BssidInfo>& outList, std::string& errOut) {
    PWLAN_BSS_LIST pBssList = nullptr;
    DWORD res = WlanGetNetworkBssList(
        handle_, &ifaceGuid, nullptr, dot11_BSS_type_infrastructure, FALSE, nullptr, &pBssList);
    if (res != ERROR_SUCCESS || !pBssList) {
        errOut = formatWlanError("WlanGetNetworkBssList", res);
        return false;
    }

    outList.clear();
    for (DWORD i = 0; i < pBssList->dwNumberOfItems; ++i) {
        const auto& entry = pBssList->wlanBssEntries[i];
        std::string entrySsid = dot11SsidToString(entry.dot11Ssid);
        if (entrySsid != targetSsid) continue;

        BssidInfo ap{};
        ap.ssid = entrySsid;
        std::memcpy(ap.bssid.data(), entry.dot11Bssid, 6);
        ap.channel = frequencyKhzToChannel(entry.ulChCenterFrequency);
        ap.rssi = entry.lRssi;
        ap.signalQuality = entry.uLinkQuality;

        auto it = std::find_if(outList.begin(), outList.end(),
                               [&ap](const BssidInfo& existing) { return existing.sameKeyAs(ap); });
        if (it == outList.end()) {
            outList.push_back(ap);
        } else if (ap.rssi > it->rssi) {
            *it = ap;
        }
    }
    WlanFreeMemory(pBssList);

    std::sort(outList.begin(), outList.end(), [](const BssidInfo& a, const BssidInfo& b) {
        if (a.signalQuality != b.signalQuality) return a.signalQuality > b.signalQuality;
        return a.rssi > b.rssi;
    });
    return true;
}

bool WindowsWlanAdapter::switchToBssid(const GUID& ifaceGuid,
                                       const ActiveSession& baseSession,
                                       const BssidInfo& targetAp,
                                       int timeoutMs,
                                       std::string& errOut) {
    DOT11_BSSID_LIST bssidList{};
    bssidList.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    bssidList.Header.Revision = DOT11_BSSID_LIST_REVISION_1;
    bssidList.Header.Size = sizeof(DOT11_BSSID_LIST);
    bssidList.uNumOfEntries = 1;
    bssidList.uTotalNumOfEntries = 1;
    std::memcpy(bssidList.BSSIDs[0], targetAp.bssid.data(), sizeof(DOT11_MAC_ADDRESS));

    DOT11_SSID dot11Ssid{};
    dot11Ssid.uSSIDLength = static_cast<ULONG>(std::min<size_t>(baseSession.rawSsidBytes.size(), DOT11_SSID_MAX_LENGTH));
    std::memcpy(dot11Ssid.ucSSID, baseSession.rawSsidBytes.data(), dot11Ssid.uSSIDLength);

    WLAN_CONNECTION_PARAMETERS params{};
    params.wlanConnectionMode = wlan_connection_mode_profile;
    params.strProfile = baseSession.profileName.c_str();
    params.pDot11Ssid = &dot11Ssid;
    params.pDesiredBssidList = &bssidList;
    params.dot11BssType = dot11_BSS_type_infrastructure; 

    {
        std::lock_guard<std::mutex> lk(notifyMtx_);
        connectResult_ = 0;
        suppressRoamEvent_ = true;
    }

    DWORD res = WlanConnect(handle_, &ifaceGuid, &params, nullptr);
    if (res != ERROR_SUCCESS) {
        std::lock_guard<std::mutex> lk(notifyMtx_);
        suppressRoamEvent_ = false;
        errOut = formatWlanError("WlanConnect", res);
        return false;
    }

    {
        std::unique_lock<std::mutex> lk(notifyMtx_);
        notifyCv_.wait_for(lk, std::chrono::milliseconds(timeoutMs),
                           [this]() { return connectResult_ != 0 || stopFlag_.load(); });
        suppressRoamEvent_ = false;
        if (connectResult_ != 1) {
            errOut = "Timeout of fout tijdens schakelen naar BSSID " + targetAp.bssidString() + ".";
            return false;
        }
    }

    ActiveSession verify{};
    std::string queryErr;
    if (!getCurrentSession(ifaceGuid, verify, queryErr)) {
        errOut = "Verbindings-event ontvangen, maar verificatie mislukte: " + queryErr;
        return false;
    }
    if (verify.ap.bssid != targetAp.bssid) {
        errOut = "Adapter bleef op " + verify.ap.bssidString() +
                 " in plaats van doel " + targetAp.bssidString() + ".";
        return false;
    }
    return true;
}

bool WindowsWlanAdapter::consumeRoamNotification() {
    std::lock_guard<std::mutex> lk(notifyMtx_);
    bool changed = roamDetected_;
    roamDetected_ = false;
    return changed;
}

void WINAPI WindowsWlanAdapter::notificationCallback(PWLAN_NOTIFICATION_DATA pData, PVOID pContext) {
    if (!pData || !pContext) return;
    auto* self = static_cast<WindowsWlanAdapter*>(pContext);
    if (pData->NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM) return;

    std::lock_guard<std::mutex> lk(self->notifyMtx_);
    switch (pData->NotificationCode) {
        case wlan_notification_acm_scan_complete:
        case wlan_notification_acm_scan_fail:
            self->scanDone_ = true;
            self->notifyCv_.notify_all();
            break;
        case wlan_notification_acm_connection_complete:
            self->connectResult_ = 1;
            if (!self->suppressRoamEvent_) {
                self->roamDetected_ = true;
            }
            self->notifyCv_.notify_all();
            break;
        case wlan_notification_acm_connection_attempt_fail:
            self->connectResult_ = -1;
            self->notifyCv_.notify_all();
            break;
        default:
            break;
    }
}

std::string WindowsWlanAdapter::formatWlanError(const std::string& api, DWORD code) {
    if (code == ERROR_ACCESS_DENIED) {
        return api + " gaf ERROR_ACCESS_DENIED (5).\n"
               "  -> Op Windows 11 (24H2+) vereisen Wi-Fi BSSID/scan-API's locatietoestemming.\n"
               "  -> Schakel in: Instellingen > Privacy en beveiliging > Locatie >\n"
               "     'Locatieservices' EN 'Bureaublad-apps toegang geven tot uw locatie'.";
    }
    return api + " mislukt met Windows-foutcode " + std::to_string(code) + ".";
}

} // namespace etd
