#include "include/configs/generate_internal.h"
#include "include/database/SettingsRepo.h"
#include "include/global/Configs.hpp"

#include <QHostAddress>
#include <QJsonArray>
#include <QJsonObject>

namespace Configs::gen {
    namespace {
        QString genTunName() {
            return QStringLiteral("throne-tun");
        }

        // Derives a DNS server IP inside the TUN /30 subnet (e.g. 172.19.0.1/30 -> 172.19.0.2).
        QString tunDnsPeer(const QString &cidr) {
            const QString ipPart = cidr.section('/', 0, 0).trimmed();
            const QHostAddress addr(ipPart);
            if (addr.protocol() == QAbstractSocket::IPv4Protocol) {
                return QHostAddress(addr.toIPv4Address() + 1).toString();
            }
            return ipPart;
        }
    }

    void buildInboundSection(BuildContext &ctx) {
        if (ctx.purpose != BuildPurpose::Run) return;
        const auto &settings = *dataManager->settingsRepo;

        if (!settings.disable_mixed_inbound) {
            QJsonObject mixedSettings{{"udp", true}};
            if (settings.inbound_auth && !settings.inbound_user.isEmpty()) {
                mixedSettings["auth"] = QStringLiteral("password");
                mixedSettings["accounts"] = QJsonArray{QJsonObject{
                    {"user", settings.inbound_user},
                    {"pass", settings.inbound_pass},
                }};
            }
            QJsonObject mixed{
                {"tag", tags::mixedIn},
                {"listen", settings.inbound_address.isEmpty() ? QStringLiteral("127.0.0.1") : settings.inbound_address},
                {"port", settings.inbound_socks_port},
                {"protocol", "mixed"},
                {"settings", mixedSettings},
                {"sniffing", QJsonObject{
                    {"enabled", true},
                    {"destOverride", QJsonArray{"http", "tls", "quic"}},
                    {"routeOnly", false},
                }},
            };
            ctx.inbounds.append(mixed);
        }

        if (ctx.tunEnabled) {
            const QString v4Cidr = settings.vpn_tun_ipv4_cidr.isEmpty() ? QStringLiteral("172.19.0.1/30") : settings.vpn_tun_ipv4_cidr;
            ctx.result->tunIPv4CIDR = v4Cidr;

            QJsonArray gateway{v4Cidr};
            QJsonArray dns{tunDnsPeer(v4Cidr)};
            QJsonArray autoRoute{QStringLiteral("0.0.0.0/0")};
            if (settings.vpn_ipv6) {
                const QString v6Cidr = settings.vpn_tun_ipv6_cidr.isEmpty() ? QStringLiteral("fdfe:dcba:9876::1/126") : settings.vpn_tun_ipv6_cidr;
                gateway.append(v6Cidr);
                autoRoute.append(QStringLiteral("::/0"));
            }

            QJsonObject tunSettings{
                {"name", genTunName()},
                {"mtu", settings.vpn_mtu > 0 ? settings.vpn_mtu : 1500},
                {"gateway", gateway},
                {"dns", dns},
                {"autoSystemRoutingTable", autoRoute},
                {"autoSystemDnsToGateway", true},
            };

            const bool fakeDns = settings.dns_fake_enable;
            QJsonArray tunSniffOverride;
            if (fakeDns) tunSniffOverride.append(QStringLiteral("fakedns"));
            tunSniffOverride.append(QStringLiteral("http"));
            tunSniffOverride.append(QStringLiteral("tls"));
            tunSniffOverride.append(QStringLiteral("quic"));

            ctx.inbounds.append(QJsonObject{
                {"tag", tags::tunIn},
                {"protocol", "tun"},
                {"settings", tunSettings},
                {"sniffing", QJsonObject{
                    {"enabled", true},
                    {"destOverride", tunSniffOverride},
                    {"routeOnly", false},
                }},
            });
        }
    }

    QJsonArray activeProcessBypassEntries() {
        const auto &settings = *dataManager->settingsRepo;
        QJsonArray out;
        if (!settings.process_bypass_enable) return out;
        QSet<QString> seen;
        for (const auto &raw : settings.process_bypass_list) {
            const QString entry = raw.trimmed();
            if (entry.isEmpty() || seen.contains(entry)) continue;
            // Reject root slash (matches every Linux process), Xray special tokens, and control chars.
            bool allSlashes = true;
            bool hasControl = false;
            for (const QChar ch : entry) {
                if (ch != QLatin1Char('/')) allSlashes = false;
                if (ch.unicode() < 0x20 || ch.unicode() == 0x7f) {
                    hasControl = true;
                    break;
                }
            }
            const QString lower = entry.toLower();
            if (allSlashes || hasControl || lower == QLatin1String("self/") || lower == QLatin1String("xray/")) {
                continue;
            }
            seen.insert(entry);
            out.append(entry);
        }
        return out;
    }

    void buildRouteSection(BuildContext &ctx) {
        const auto &settings = *dataManager->settingsRepo;
        QJsonArray rules;
        QList<RouteRuleOrigin> origins;

        // Route TUN DNS queries to the dns outbound before any bypass rules.
        if (ctx.tunEnabled) {
            rules.append(QJsonObject{
                {"type", "field"},
                {"inboundTag", QJsonArray{tags::tunIn}},
                {"port", QStringLiteral("53")},
                {"outboundTag", tags::dnsOut},
            });
            origins.append({RouteRuleOriginKind::DnsInbound, -1, QStringLiteral("TUN DNS")});
        }

        // Global process bypass: always route excluded processes directly in every mode.
        if (const QJsonArray bypassed = activeProcessBypassEntries(); !bypassed.isEmpty()) {
            rules.append(QJsonObject{
                {"type", "field"},
                {"ruleTag", QStringLiteral("process-bypass")},
                {"process", bypassed},
                {"outboundTag", tags::direct},
            });
            origins.append({RouteRuleOriginKind::ProcessBypass, -1, QStringLiteral("Process bypass")});
        }

        // Bypass configured private ranges when enabled.
        if (!settings.disable_private_range_bypass && !settings.vpn_private_ranges.isEmpty()) {
            QJsonArray privIps;
            for (const auto &r : settings.vpn_private_ranges) {
                if (const QString t = r.trimmed(); !t.isEmpty()) privIps.append(t);
            }
            if (!privIps.isEmpty()) {
                rules.append(QJsonObject{
                    {"type", "field"},
                    {"ip", privIps},
                    {"outboundTag", tags::direct},
                });
                origins.append({RouteRuleOriginKind::PrivateBypass, -1, QStringLiteral("Private ranges")});
            }
        }

        if (ctx.routeProfile != nullptr) {
            QList<int> sourceIndexes;
            const auto profileRules = ctx.routeProfile->get_route_rules(false, ctx.outboundMap, &sourceIndexes);
            for (qsizetype i = 0; i < profileRules.size(); ++i) {
                rules.append(profileRules[i]);
                const int idx = sourceIndexes.value(i, -1);
                const QString name = idx >= 0 ? ctx.routeProfile->RuleLabel(idx) : QString();
                origins.append({RouteRuleOriginKind::ProfileRule, idx, name});
            }
        }

        // Default outbound rule matching all remaining traffic.
        const int defaultOut = ctx.routeProfile != nullptr ? ctx.routeProfile->defaultOutboundID : proxyID;
        const QString defaultTag = defaultOut == directID ? QString::fromLatin1(tags::direct)
                                 : defaultOut == blockID  ? QString::fromLatin1(tags::block)
                                                          : QString::fromLatin1(tags::proxy);
        rules.append(QJsonObject{
            {"type", "field"},
            {"network", "tcp,udp"},
            {"outboundTag", defaultTag},
        });
        origins.append({RouteRuleOriginKind::DefaultRule, -1, defaultTag});

        ctx.result->routeRuleOrigins = origins;
        ctx.result->coreConfig["routing"] = QJsonObject{
            {"domainStrategy", QStringLiteral("IPIfNonMatch")},
            {"rules", rules},
        };
    }
}
