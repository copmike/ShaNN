#include "include/configs/generate_internal.h"
#include "include/configs/DnsAddress.h"
#include "include/database/SettingsRepo.h"
#include "include/global/Configs.hpp"

#include <QJsonArray>
#include <QJsonObject>

namespace Configs::gen {
    namespace {
        QJsonValue xrayDnsServerValue(const QString &raw, const QJsonArray &domains = {}) {
            DnsAddress parsed;
            if (!ParseDnsAddress(raw.trimmed(), &parsed)) {
                const QString fallback = raw.trimmed();
                if (domains.isEmpty()) return fallback;
                return QJsonObject{{"address", fallback}, {"domains", domains}};
            }
            if (parsed.type == "local" || parsed.type == "localhost" || parsed.type == "dhcp") {
                if (domains.isEmpty()) return QStringLiteral("localhost");
                return QJsonObject{{"address", QStringLiteral("localhost")}, {"domains", domains}};
            }

            QString address;
            if (parsed.type == "udp" || parsed.type.isEmpty()) {
                address = parsed.server;
            } else if (parsed.type == "https" || parsed.type == "h3") {
                const QString host = parsed.server.contains(':') ? QStringLiteral("[%1]").arg(parsed.server) : parsed.server;
                address = QStringLiteral("https://%1").arg(host);
                if (parsed.port > 0 && parsed.port != 443) address += QStringLiteral(":%1").arg(parsed.port);
                address += parsed.path.isEmpty() ? QStringLiteral("/dns-query") : parsed.path;
            } else {
                address = QStringLiteral("%1://%2").arg(parsed.type, parsed.server);
            }

            QJsonObject obj{{"address", address}};
            if (parsed.port > 0 && parsed.type != "https" && parsed.type != "h3") obj["port"] = parsed.port;
            if (!domains.isEmpty()) obj["domains"] = domains;
            if (domains.isEmpty() && parsed.type == "udp" && parsed.port <= 0) return address;
            return obj;
        }

        bool isLocalDnsAddress(const QString &raw) {
            const QString trimmed = raw.trimmed();
            DnsAddress parsed;
            if (!ParseDnsAddress(trimmed, &parsed)) {
                const QString lower = trimmed.toLower();
                return lower == QLatin1String("localhost") || lower == QLatin1String("local") || lower == QLatin1String("dhcp");
            }
            return parsed.type == "local" || parsed.type == "localhost" || parsed.type == "dhcp";
        }

        QString queryStrategy(bool disableV6) {
            if (disableV6) return QStringLiteral("UseIPv4");
            const auto s = dataManager->settingsRepo->resolve_domain_strategy.trimmed().toLower();
            if (s == "ipv4_only") return QStringLiteral("UseIPv4");
            if (s == "ipv6_only") return QStringLiteral("UseIPv6");
            return QStringLiteral("UseIP");
        }
    }

    void buildDNSSection(BuildContext &ctx) {
        const auto remoteList = SplitDnsAddresses(ctx.dns.remote_dns);
        const auto directList = SplitDnsAddresses(ctx.dns.direct_dns);
        QString remoteAddr = remoteList.isEmpty() ? QStringLiteral("https://8.8.8.8/dns-query") : remoteList.first();
        QString directAddr = directList.isEmpty() ? QStringLiteral("localhost") : directList.first();
        if (ctx.tunEnabled) {
            if (isLocalDnsAddress(remoteAddr)) remoteAddr = QStringLiteral("https://8.8.8.8/dns-query");
            if (isLocalDnsAddress(directAddr)) directAddr = remoteAddr;
        }

        QJsonArray servers;
        if (ctx.dns.enable_dns_routing && ctx.routeProfile != nullptr) {
            for (const auto &group : ctx.routeProfile->get_routed_sites()) {
                QJsonArray domains;
                for (const auto &site : group.sites) domains.append(site);
                if (domains.isEmpty()) continue;
                servers.append(xrayDnsServerValue(group.direct ? directAddr : remoteAddr, domains));
            }
        }
        servers.append(xrayDnsServerValue(remoteAddr));
        if (directAddr != remoteAddr) servers.append(xrayDnsServerValue(directAddr));

        QJsonObject dnsObj{
            {"servers", servers},
            {"queryStrategy", queryStrategy(ctx.dns.remote_dns_disable_ipv6)},
        };
        if (dataManager->settingsRepo->dns_use_system_hosts) dnsObj["useSystemHosts"] = true;
        if (dataManager->settingsRepo->dns_skip_hosts_when_fake_enable) dnsObj["skipHostsWhenFakeEnable"] = true;
        ctx.result->coreConfig["dns"] = dnsObj;
    }
}
