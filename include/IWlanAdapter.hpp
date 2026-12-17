#pragma once
#include "Models.hpp"
#include <guiddef.h>
#include <string>
#include <vector>

namespace etd {

// Adapter/Facade-interface voor Wi-Fi hardware- en OS-operaties
class IWlanAdapter {
public:
    virtual ~IWlanAdapter() = default;

    virtual bool open(std::string& errOut) = 0;
    virtual void close() = 0;

    virtual bool findConnectedInterface(GUID& outGuid, std::wstring& outDesc, std::string& errOut) = 0;
    virtual bool getCurrentSession(const GUID& ifaceGuid, ActiveSession& outSession, std::string& errOut) = 0;
    virtual bool triggerScanAndWait(const GUID& ifaceGuid, int timeoutMs, std::string& errOut) = 0;
    virtual bool listApsForSsid(const GUID& ifaceGuid, const std::string& targetSsid,
                                std::vector<BssidInfo>& outList, std::string& errOut) = 0;

    virtual bool switchToBssid(const GUID& ifaceGuid,
                               const ActiveSession& baseSession,
                               const BssidInfo& targetAp,
                               int timeoutMs,
                               std::string& errOut) = 0;

    virtual bool consumeRoamNotification() = 0;
};

} // namespace etd
