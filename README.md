# Evil Twin Wi-Fi Detector (Visual Studio C++17 Project)

Client-side Evil Twin Access Point detector for Windows 10/11 without extra hardware, monitor mode, or third-party drivers. Built with native Windows SDK APIs (`wlanapi.h`, `iphlpapi.h`, `icmpapi.h`, `netioapi.h`, `winhttp.h`).

## Opening and Building in Visual Studio (Recommended)

1. Extract this archive.
2. Open **`EvilTwinDetector.sln`** by double-clicking it in Visual Studio (2022 or newer with the *Desktop development with C++* workload).
   - *Tip:* Using a newer Visual Studio toolset than v143? Simply select your installed Platform Toolset and Windows SDK when prompted (or right-click the project -> **Retarget Projects**).
3. Select configuration **`Release`** (or `Debug`) and platform **`x64`** in the toolbar.
4. Build and run with **`Ctrl+Shift+B`** (Build) and **`Ctrl+F5`** (Start Without Debugging).
   - The compiled executable is placed in: `bin\x64\Release\EvilTwinDetector.exe`
   - All required include paths (`include\`), C++17 (`/std:c++17`), and Windows libraries (`wlanapi.lib`, `iphlpapi.lib`, `ws2_32.lib`, `winhttp.lib`) are preconfigured in `EvilTwinDetector.vcxproj`.

## Alternative: Building with CMake or CLI

```bat
cmake -B build
cmake --build build --config Release
```

## Usage (Windows Terminal)

```bat
EvilTwinDetector.exe
EvilTwinDetector.exe --monitor --csv scan_log.csv
EvilTwinDetector.exe --target 1.1.1.1 --timeout 8000
```

## Architecture & Design Patterns

- **Adapter / Facade:** `IWlanAdapter` -> `WindowsWlanAdapter`
- **Strategy (Probes):** `IFeatureProbe` -> `ExternalIpProbe`, `TracerouteProbe`, `SubnetDeviceProbe`
- **Strategy / Rule Engine:** `IDetectionRule` -> `DetectionEngine`
- **Observer:** `IReportObserver` -> `ConsoleReporter`, `CsvReporter`
- **Dependency Injection:** `EvilTwinDetector` is assembled in `src/main.cpp`.

See also `docs/class_diagram.mmd` (Mermaid) and `docs/class_diagram.puml` (PlantUML).

```mermaid
classDiagram
    direction TB

    class EvilTwinDetector {
        -IWlanAdapter& wlan_
        -FeatureCollector& collector_
        -DetectionEngine& engine_
        -vector~IReportObserver~ observers_
        +addObserver(observer)
        +runSingleCycle(ifaceGuid, outLastApKey) bool
        +runMonitorLoop(ifaceGuid, initialApKey)
    }

    class IWlanAdapter {
        <<interface>>
        +open(errOut) bool
        +close()
        +findConnectedInterface(outGuid, outDesc, errOut) bool
        +getCurrentSession(ifaceGuid, outSession, errOut) bool
        +triggerScanAndWait(ifaceGuid, timeoutMs, errOut) bool
        +listApsForSsid(ifaceGuid, ssid, outList, errOut) bool
        +switchToBssid(ifaceGuid, session, targetAp, timeoutMs, errOut) bool
        +consumeRoamNotification() bool
    }

    class WindowsWlanAdapter {
        -HANDLE handle_
        +open(errOut) bool
        +switchToBssid(...) bool
        -notificationCallback(...)
    }

    class FeatureCollector {
        -LocalIpInspector localIpInspector_
        -SubnetDeviceProbe bgDeviceProbe_
        -vector~IFeatureProbe~ probes_
        +addProbe(probe)
        +collect(ifaceGuid, radioInfo, tryFlushArp) ApFeatures
        +quickClientIsolationScan(ifaceGuid) pair~int,int~
    }

    class LocalIpInspector {
        +query(ifaceGuid) LocalIpData
        +waitUntilReady(ifaceGuid, timeoutMs, stopFlag) LocalIpData
    }

    class IFeatureProbe {
        <<interface>>
        +execute(ctx, target)
    }

    class ExternalIpProbe {
        +execute(ctx, target)
    }

    class TracerouteProbe {
        +execute(ctx, target)
    }

    class SubnetDeviceProbe {
        +execute(ctx, target)
        +scan(local, maxHosts, tryFlushArp, stopFlag) pair~int,int~
    }

    class DetectionEngine {
        -vector~IDetectionRule~ rules_
        +addRule(rule)
        +analyze(ap1, ap2Opt, clonedMacSameSsid) AnalysisResult
    }

    class IDetectionRule {
        <<interface>>
        +category() RuleCategory
        +evaluate(ctx, result) bool
    }

    class LocalIpMismatchRule
    class ClientIsolationRule
    class ExternalOrgMismatchRule
    class ClonedMacRule
    class HopCountMismatchRule

    class IReportObserver {
        <<interface>>
        +onAnalysisComplete(ap1, ap2Opt, result)
        +onBackgroundPeerAlert(peerCount)
    }

    class ConsoleReporter
    class CsvReporter

    EvilTwinDetector --> IWlanAdapter : uses (Adapter)
    EvilTwinDetector --> FeatureCollector : uses
    EvilTwinDetector --> DetectionEngine : uses
    EvilTwinDetector o-- IReportObserver : notifies (Observer)

    IWlanAdapter <|.. WindowsWlanAdapter
    FeatureCollector *-- LocalIpInspector
    FeatureCollector o-- IFeatureProbe : executes in parallel (Strategy)
    IFeatureProbe <|.. ExternalIpProbe
    IFeatureProbe <|.. TracerouteProbe
    IFeatureProbe <|.. SubnetDeviceProbe

    DetectionEngine o-- IDetectionRule : evaluates (Rule Strategy)
    IDetectionRule <|.. LocalIpMismatchRule
    IDetectionRule <|.. ClientIsolationRule
    IDetectionRule <|.. ExternalOrgMismatchRule
    IDetectionRule <|.. ClonedMacRule
    IDetectionRule <|.. HopCountMismatchRule

    IReportObserver <|.. ConsoleReporter
    IReportObserver <|.. CsvReporter
```

## Windows 11 (24H2+) Location Permission

Starting with Windows 11 24H2, `wlanapi.h` functions that query BSSIDs or scan lists require location permission. If you encounter `ERROR_ACCESS_DENIED (5)`, enable:
**Settings > Privacy & security > Location > Location services** and **Let desktop apps access your location**.
