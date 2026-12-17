# Evil Twin Wi-Fi Detector (Visual Studio C++17 Project)

Client-side Evil Twin Access Point detector voor Windows 10/11 zonder extra hardware, monitor mode of third-party drivers. Gebouwd met native Windows SDK API's (`wlanapi.h`, `iphlpapi.h`, `icmpapi.h`, `netioapi.h`, `winhttp.h`).

## Openen en bouwen in Visual Studio (aanbevolen)

1. Pak dit archief uit.
2. Open **`EvilTwinDetector.sln`** door erop te dubbelklikken in Visual Studio (2022 of nieuwer met de workload *Desktopontwikkeling met C++*).
   - *Tip:* Gebruik je een nieuwere Visual Studio-versie dan v143? Kies bij het openen (of via rechtsklik op het project -> **Retarget Projects**) eenvoudig je geinstalleerde Platform Toolset en Windows SDK.
3. Kies bovenaan configuratie **`Release`** (of `Debug`) en platform **`x64`**.
4. Bouw en start met **`Ctrl+Shift+B`** (Build) en **`Ctrl+F5`** (Start Without Debugging).
   - Het gecompileerde uitvoerbare bestand staat in: `bin\x64\Release\EvilTwinDetector.exe`
   - Alle benodigde include-paden (`include\`), C++17 (`/std:c++17`) en Windows-bibliotheken (`wlanapi.lib`, `iphlpapi.lib`, `ws2_32.lib`, `winhttp.lib`) zijn al vooraf geconfigureerd in `EvilTwinDetector.vcxproj`.

## Alternatief: bouwen met CMake of CLI

```bat
cmake -B build
cmake --build build --config Release
```

## Gebruik (Windows Terminal)

```bat
EvilTwinDetector.exe
EvilTwinDetector.exe --monitor --csv scan_log.csv
EvilTwinDetector.exe --target 1.1.1.1 --timeout 8000
```

## Architectuur & Design Patterns

- **Adapter / Facade:** `IWlanAdapter` -> `WindowsWlanAdapter`
- **Strategy (Probes):** `IFeatureProbe` -> `ExternalIpProbe`, `TracerouteProbe`, `SubnetDeviceProbe`
- **Strategy / Rule Engine:** `IDetectionRule` -> `DetectionEngine`
- **Observer:** `IReportObserver` -> `ConsoleReporter`, `CsvReporter`
- **Dependency Injection:** `EvilTwinDetector` wordt samengesteld in `src/main.cpp`.

Zie ook `docs/class_diagram.mmd` (Mermaid) en `docs/class_diagram.puml` (PlantUML).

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

## Windows 11 (24H2+) locatietoestemming

Vanaf Windows 11 24H2 vereisen `wlanapi.h`-functies die BSSID's of scanlijsten opvragen locatietoestemming. Schakel bij `ERROR_ACCESS_DENIED (5)` het volgende in:
**Instellingen > Privacy en beveiliging > Locatie > Locatieservices** en **Bureaublad-apps toegang geven tot uw locatie**.
