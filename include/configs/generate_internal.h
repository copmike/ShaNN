#pragma once

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

#include <map>
#include <memory>
#include <optional>

#include "include/configs/generate.h"
#include "include/configs/common/ResolverSource.h"
#include "include/database/entities/Profile.h"
#include "include/database/entities/RouteProfile.h"
#include "include/global/Utils.hpp"

namespace Configs::gen {

    namespace tags {
        constexpr auto proxy = "proxy";
        constexpr auto direct = "direct";
        constexpr auto block = "block";
        constexpr auto dnsOut = "dns-out";

        constexpr auto mixedIn = "mixed-in";
        constexpr auto tunIn = "tun-in";

        constexpr auto mainChainPrefix = "config";
        constexpr auto routeChainPrefix = "route";
        constexpr auto testChainPrefix = "proxy";
    }

    enum class BuildPurpose { Run, Test };

    struct BuildContext {
        BuildPurpose purpose = BuildPurpose::Run;
        bool tunEnabled = false;
        std::shared_ptr<Profile> ent = std::make_shared<Profile>(nullptr, nullptr);
        int routeId = -1;
        std::shared_ptr<RouteProfile> routeProfile;
        RouteDns dns;
        bool routeOwnsDns = false;
        osType os = getOS();

        QString error;
        QJsonArray outbounds;
        QJsonArray inbounds;
        std::map<int, QString> outboundMap;
        std::shared_ptr<BuildConfigResult> result = std::make_shared<BuildConfigResult>();
    };

    extern thread_local QSet<int> *buildProfileSink;
    extern thread_local const QHash<int, std::shared_ptr<Profile>> *buildProfileOverrides;

    struct GenerateEndpointEntry {
        std::shared_ptr<Profile> live;
        std::shared_ptr<Profile> clone;
    };

    struct GenerateEndpointCache {
        QHash<int, EndpointResolution> lists;
        QHash<int, GenerateEndpointEntry> profiles;
        QSet<int> loggedLists;
    };

    extern thread_local GenerateEndpointCache *generateEndpointCache;

    class GenerateEndpointScope {
    public:
        GenerateEndpointScope() : previous_(generateEndpointCache) {
            if (previous_ == nullptr) generateEndpointCache = &cache_;
        }
        ~GenerateEndpointScope() { generateEndpointCache = previous_; }
        GenerateEndpointScope(const GenerateEndpointScope &) = delete;
        GenerateEndpointScope &operator=(const GenerateEndpointScope &) = delete;

    private:
        GenerateEndpointCache cache_;
        GenerateEndpointCache *previous_;
        const ResolverSourceScope resolvers_;
    };

    enum class GenerateServerless { None, Missing, NoServer };

    struct ChainBuildRequest {
        QList<int> hopIDs; // exit first
        QString prefix;
        bool includeProxy = false;
        bool link = true;
        int startSuffix = 0;
        QSet<QString> addressableTags;
    };

    struct ChainOutput {
        QString ingressTag;
        QJsonArray outbounds;
        std::optional<TrafficChainGroup> traffic;
        QString error;
    };

    QString hopTag(const QString &prefix, int index);
    std::shared_ptr<Profile> generateEndpointLive(const std::shared_ptr<Profile> &ent);
    QString profileDisplayName(const std::shared_ptr<Profile> &ent);
    std::shared_ptr<Profile> getProfile(int id);
    bool isXrayFullConfig(const std::shared_ptr<Profile> &profile);
    std::shared_ptr<Profile> resolveExtraCoreProfile(const std::shared_ptr<Profile> &ent);
    QString scanCloneBlocker(const std::shared_ptr<Profile> &profile);
    std::shared_ptr<Profile> scanDeepClone(const std::shared_ptr<Profile> &base);

    void isolateXrayConfig(QJsonObject &config);
    void buildLogSection(BuildContext &ctx);
    void buildStatsSection(BuildContext &ctx);
    ChainOutput buildOutboundChain(BuildContext &ctx, const ChainBuildRequest &req);
    void buildOutboundsSection(BuildContext &ctx);
    void buildDNSSection(BuildContext &ctx);
    void buildInboundSection(BuildContext &ctx);
    QJsonArray activeProcessBypassEntries();
    void buildRouteSection(BuildContext &ctx);
}
