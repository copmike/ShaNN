#pragma once

#include "include/database/entities/RouteRule.h"
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QStringList>
#include <QUrl>
#include <map>
#include <memory>
#include <optional>

namespace Configs {
    const int INVALID_ID = -99999;

    // The DNS settings a routing profile can override; other settings stay global.
    struct RouteDns {
        QString remote_dns = "https://8.8.8.8/dns-query";
        bool remote_dns_disable_ipv6 = false;
        QString direct_dns = "localhost";
        bool direct_dns_disable_ipv6 = false;
        bool enable_dns_routing = true;

        static RouteDns Global();
        static RouteDns Current(bool* own = nullptr);
        static RouteDns OfRoute(int routeId, bool* own = nullptr);

        [[nodiscard]] QJsonObject ToJson() const;
        static RouteDns FromJson(const QJsonObject& obj);
        [[nodiscard]] QString Problem() const;

        bool operator==(const RouteDns&) const = default;
    };

    inline QString simpleActionToString(simpleAction action)
    {
        if (action == bypass) return {"direct"};
        if (action == block) return {"block"};
        if (action == proxy) return {"proxy"};
        return {"invalid"};
    }

    struct SimpleTarget {
        simpleAction action = proxy;
        int serverID = INVALID_ID;
        [[nodiscard]] bool isServer() const { return serverID >= 0; }
        bool operator==(const SimpleTarget&) const = default;
    };

    class RouteProfile {
    public:
        int id = -1;
        QString name = "";
        QList<std::shared_ptr<RouteRule>> Rules;
        int defaultOutboundID = proxyID;

        bool isRemote = false;
        QString remoteURL = "";
        bool autoUpdate = false;
        qint64 remoteLastUpdate = 0; // epoch seconds
        int source_gid = -1;

        bool customDns = false;
        std::optional<RouteDns> dns;

        [[nodiscard]] std::optional<RouteDns> ActiveDns() const { return customDns ? dns : std::nullopt; }

        RouteProfile() = default;
        RouteProfile(const RouteProfile& other);

        [[nodiscard]] bool SameRouting(const RouteProfile& other) const;

        static QList<std::shared_ptr<RouteRule>> parseJsonArray(const QJsonArray& arr, QString* parseError, QString* warnings = nullptr);

        // sourceIndexes gets each returned rule's index in Rules.
        QJsonArray get_route_rules(bool forView = false, std::map<int, QString> outboundMap = {}, QList<int>* sourceIndexes = nullptr) const;

        QJsonObject ToShareObject(QString* warnings = nullptr) const;
        QString ToShareLink(QString* warnings = nullptr) const;
        static std::shared_ptr<RouteProfile> FromShareInput(const QString& input, QString* fatalError, QString* warnings, bool* wasOldArray);

        static QList<std::shared_ptr<RouteProfile>> FromRemoteRoutesLink(const QString& input, bool* wasRemoteRouteLink, QString* error);

        static std::shared_ptr<RouteProfile> GetDefaultChain();
        static std::shared_ptr<RouteRule> NewSimpleRule(ruleType type);

        std::shared_ptr<QList<int>> get_used_outbounds() const;

        [[nodiscard]] QString RuleLabel(qsizetype index) const;

        struct RoutedSites {
            bool direct;
            QStringList sites; // Xray domain match expressions (full:, domain:, keyword:, regexp:, geosite:)
        };

        QList<RoutedSites> get_routed_sites() const;
        [[nodiscard]] bool ProxiesOnlyListedSites() const;
        QStringList get_direct_ips() const;

        struct TunRanges {
            QStringList hijacked;
            QStringList changed;
        };
        TunRanges get_tun_ranges() const;

        QString GetSimpleRules(simpleAction action) const;
        QString UpdateSimpleRules(const QString& content, simpleAction action, const QString& label = {});
        static RuleIssue CheckSimpleRule(const QString& line);

        bool AppendSimpleRule(const QString& rawRule, const SimpleTarget& target);
        bool IsSimpleListOff(const SimpleTarget& target) const;
        [[nodiscard]] bool IsReplacedByUpdates(const RouteRule& rule) const;
        [[nodiscard]] bool TakesNewLines(const RouteRule& rule) const;
        [[nodiscard]] QString UniqueRuleName(const QString& base) const;
        [[nodiscard]] static QString NumberedRuleName(const QString& base, const QSet<QString>& taken);
        void NumberDownloadedNames();
        bool HasSimpleRule(const QString& rawRule, const SimpleTarget& target) const;
        bool RemoveSimpleRule(const QString& rawRule, const SimpleTarget& target);
        QList<int> ServersHoldingSimpleRule(const QString& rawRule) const;
        QString CoveringSimpleRule(const QString& rawRule, const SimpleTarget& target, SimpleTarget* coveringTarget) const;

    private:
        static bool is_server_rule_for(const RouteRule& rule, SimpleKind kind);
        QList<std::shared_ptr<RouteRule>> rules_for(SimpleKind kind, const SimpleTarget& target) const;
        std::shared_ptr<RouteRule> rule_to_extend(const QList<std::shared_ptr<RouteRule>>& own, bool listOff) const;
        std::shared_ptr<RouteRule> rule_for_new_line(SimpleKind kind, const SimpleTarget& target);
    };
} // namespace Configs
