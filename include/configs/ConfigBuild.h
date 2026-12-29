#pragma once
#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

#include <functional>
#include <memory>
#include <optional>

#include "include/configs/HopPath.h"
#include "include/configs/RouteRuleOrigin.h"
#include "include/database/entities/Profile.h"

namespace Configs
{
    class ExtraCoreData
    {
    public:
        QString path;
        QString args;
        QString config;
        bool noLog = false;
    };

    enum class TrafficChainKind { Main, Route, Aux };

    struct TrafficChainGroup {
        QString watchTag;
        QList<std::shared_ptr<Profile>> profiles;
        TrafficChainKind kind = TrafficChainKind::Main;
        int profileId = -1;
        QString name;
        QString passesTag;
    };

    class BuildConfigResult {
    public:
        QString error;
        QJsonObject coreConfig;
        QString tunIPv4CIDR;
        std::shared_ptr<ExtraCoreData> extraCoreData = std::make_shared<ExtraCoreData>();

        QList<TrafficChainGroup> chainGroups;
        QHash<QString, QString> outboundNames;
        QSet<int> involvedProfiles;
        int routeId = -1;
        QString xrayDnsStrategy;
        QList<RouteRuleOrigin> routeRuleOrigins;
    };

    inline constexpr int kFinalMaskTestMinTimeoutMs = 10000;

    class BuildTestConfigResult {
    public:
        QString error;
        QMap<int, QString> fullConfigs;
        QMap<QString, int> tag2entID;
        QJsonObject coreConfig;
        QStringList outboundTags;
        QString xrayDnsStrategy;
        QSet<int> rejected;
    };

    // routeId overrides the routing profile, which otherwise follows ent's group (RouteIdFor).
    std::shared_ptr<BuildConfigResult> BuildXrayConfig(const std::shared_ptr<Profile> &ent, std::optional<int> routeId = std::nullopt);

    // Unanswered: the core did not answer.
    // StartOnly: refused for a missing geo file or dropped env section; starting the profile itself may work.
    enum class Validity { Valid, Invalid, Unanswered, StartOnly };

    Validity CheckProfile(const std::shared_ptr<Profile> &ent);

    struct ProfileChecks {
        QSet<int> invalid;
        QSet<int> unanswered;
        QSet<int> startOnly;
    };

    ProfileChecks CheckProfiles(const QList<int> &ids, bool stopWhenUnanswered);

    class ScopedOfflineValidation {
    public:
        ScopedOfflineValidation();
        ~ScopedOfflineValidation();
        ScopedOfflineValidation(const ScopedOfflineValidation &) = delete;
        ScopedOfflineValidation &operator=(const ScopedOfflineValidation &) = delete;
    };

    struct TestBuildRun {
        std::function<bool()> stopped;
        QHash<int, bool> usableGroups;
    };

    std::shared_ptr<BuildTestConfigResult> BuildTestConfig(const QList<std::shared_ptr<Profile>> &profiles, TestBuildRun *run = nullptr);

    struct ScanTestTarget {
        QString address;
        int port = 0;
    };

    struct ScanTestBuild {
        QString error;
        std::shared_ptr<BuildTestConfigResult> build;
        QHash<QString, int> tag2target;
        QList<int> unsupported;
    };

    QString ValidateScanBase(const std::shared_ptr<Profile> &base);
    ScanTestBuild BuildScanTestConfig(const std::shared_ptr<Profile> &base, const QList<ScanTestTarget> &targets);

    struct ChainStepProbe {
        int hop = -1;
        bool alone = false;
    };

    struct ChainStepTestBuild {
        QString error;
        std::shared_ptr<BuildTestConfigResult> build;
        QHash<QString, ChainStepProbe> tag2probe;
        QSet<int> invalidHops;
        bool hasLanding = false;
    };

    ChainStepTestBuild BuildChainStepTestConfig(const QList<int> &hops, int gid);
}
