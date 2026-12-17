#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <wlanapi.h>

#include "IWlanAdapter.hpp"
#include <atomic>
#include <condition_variable>
#include <mutex>

namespace etd {

class WindowsWlanAdapter final : public IWlanAdapter {
public:
    explicit WindowsWlanAdapter(const std::atomic<bool>& stopFlag);
    ~WindowsWlanAdapter() override;

    bool open(std::string& errOut) override;
    void close() override;

    bool findConnectedInterface(GUID& outGuid, std::wstring& outDesc, std::string& errOut) override;
    bool getCurrentSession(const GUID& ifaceGuid, ActiveSession& outSession, std::string& errOut) override;
    bool triggerScanAndWait(const GUID& ifaceGuid, int timeoutMs, std::string& errOut) override;
    bool listApsForSsid(const GUID& ifaceGuid, const std::string& targetSsid,
                        std::vector<BssidInfo>& outList, std::string& errOut) override;

    bool switchToBssid(const GUID& ifaceGuid,
                       const ActiveSession& baseSession,
                       const BssidInfo& targetAp,
                       int timeoutMs,
                       std::string& errOut) override;

    bool consumeRoamNotification() override;

private:
    static void WINAPI notificationCallback(PWLAN_NOTIFICATION_DATA pData, PVOID pContext);
    static std::string formatWlanError(const std::string& api, DWORD code);

    const std::atomic<bool>& stopFlag_;
    HANDLE handle_ = nullptr;
    std::mutex notifyMtx_;
    std::condition_variable notifyCv_;
    bool scanDone_ = false;
    int connectResult_ = 0;
    bool suppressRoamEvent_ = false;
    bool roamDetected_ = false;
};

} // namespace etd
