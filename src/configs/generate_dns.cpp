#include "include/configs/generate_internal.h"
#include "include/configs/DnsAddress.h"
#include "include/database/SettingsRepo.h"
#include "include/global/Configs.hpp"

#include <QHostAddress>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QUrl>

namespace Configs::gen {
    namespace {
        constexpr auto kDefaultRemoteDns = "https://1.1.1.1/dns-query";
        constexpr auto kDefaultRemoteFallbackDns = "https://8.8.8.8/dns-query";
        constexpr auto kDefaultDirectLocalDns = "https+local://1.1.1.1/dns-query";

        bool isIpLiteral(const QString &host) {
            QString h = host.trimmed();
            if (h.startsWith(u'[') && h.endsWith(u']')) h = h.mid(1, h.size() - 2);
            return !h.isEmpty() && !QHostAddress(h).isNull();
        }

        QString bracketHost(const QString &host) {
            return host.contains(u':') && !host.startsWith(u'[') ? QStringLiteral("[%1]").arg(host) : host;
        }

        bool isLocalSystemResolver(const QString &raw) {
            const QString lower = raw.trimmed().toLower();
            return lower == QLatin1String("localhost") ||
                   lower == QLatin1String("local") ||
                   lower == QLatin1String("dhcp") ||
                   lower.startsWith(QLatin1String("dhcp://"));
        }

        struct NormalizedDnsServer {
            QString address;
            QString host;
            bool isLocalSystem = false;
            bool isDirectLocal = false; // +local scheme (dials via DialSystem, never loops through router/proxy)
        };

        // Translates a user DNS entry into an Xray-core-supported address.
        // Legacy sing-box schemes (tls://, h3://, quic://) are transparently upgraded so saved configs keep working securely.
        NormalizedDnsServer normalizeXrayDnsServer(const QString &raw, bool forceLocalDirect) {
            const QString trimmed = raw.trimmed();
            if (trimmed.isEmpty()) return {};
            if (isLocalSystemResolver(trimmed)) {
                return {QStringLiteral("localhost"), QString(), true, true};
            }

            const bool hasScheme = trimmed.contains(QLatin1String("://"));
            QString urlInput = trimmed;
            if (!hasScheme) {
                const QHostAddress bareIp(trimmed);
                if (!bareIp.isNull() && bareIp.protocol() == QAbstractSocket::IPv6Protocol) {
                    urlInput = QStringLiteral("udp://[%1]").arg(trimmed);
                } else {
                    urlInput = QStringLiteral("udp://") + trimmed;
                }
            }
            const QUrl url(urlInput);
            if (!url.isValid() || url.host().isEmpty()) {
                return {trimmed, QString(), false, false};
            }

            QString scheme = url.scheme().toLower();
            QString host = url.host();
            if (host.startsWith(u'[') && host.endsWith(u']')) host = host.mid(1, host.size() - 2);
            int port = url.port(0);
            QString path = url.path();
            const QString query = url.hasQuery() ? url.query(QUrl::FullyEncoded) : QString();

            // Upgrade legacy sing-box schemes unsupported by Xray-core.
            if (scheme == QLatin1String("tls")) {
                scheme = QStringLiteral("https");
                if (port == 853) port = 0; // DoT default port does not apply to DoH
                if (path.isEmpty() || path == QLatin1String("/")) path = QStringLiteral("/dns-query");
            } else if (scheme == QLatin1String("h3")) {
                scheme = QStringLiteral("https");
            } else if (scheme == QLatin1String("quic")) {
                scheme = QStringLiteral("quic+local");
            }

            if (forceLocalDirect) {
                if (scheme == QLatin1String("https")) scheme = QStringLiteral("https+local");
                else if (scheme == QLatin1String("https+one")) scheme = QStringLiteral("https+local+one");
                else if (scheme == QLatin1String("h2c")) scheme = QStringLiteral("h2c+local");
                else if (scheme == QLatin1String("h2c+one")) scheme = QStringLiteral("h2c+local+one");
                else if (scheme == QLatin1String("tcp")) scheme = QStringLiteral("tcp+local");
                else if (scheme == QLatin1String("udp")) scheme = QStringLiteral("udp+local");
            }

            const bool isDoh = scheme.startsWith(QLatin1String("https")) || scheme.startsWith(QLatin1String("h2c"));
            const bool isDirectLocal = scheme.contains(QLatin1String("+local"));
            const QString formattedHost = bracketHost(host);

            QString address;
            if (isDoh) {
                const int defaultPort = scheme.startsWith(QLatin1String("h2c")) ? 80 : 443;
                address = QStringLiteral("%1://%2").arg(scheme, formattedHost);
                if (port > 0 && port != defaultPort) address += QStringLiteral(":%1").arg(port);
                address += (path.isEmpty() || path == QLatin1String("/")) ? QStringLiteral("/dns-query") : path;
                if (!query.isEmpty()) address += QLatin1Char('?') + query;
            } else if (scheme == QLatin1String("quic+local")) {
                address = QStringLiteral("quic+local://%1").arg(formattedHost);
                if (port > 0 && port != 853) address += QStringLiteral(":%1").arg(port);
            } else if (scheme == QLatin1String("udp") && !hasScheme && (port <= 0 || port == 53)) {
                // Plain IP/host UDP server
                address = host;
            } else {
                address = QStringLiteral("%1://%2").arg(scheme, formattedHost);
                if (port > 0 && port != 53) address += QStringLiteral(":%1").arg(port);
            }

            return {address, host, false, isDirectLocal};
        }

        QJsonValue xrayDnsServerObject(const QString &address, const QJsonArray &domains = {},
                                       bool skipFallback = false, bool finalQuery = false,
                                       const QString &serverQueryStrategy = {}) {
            if (domains.isEmpty() && !skipFallback && !finalQuery && serverQueryStrategy.isEmpty()) return address;
            QJsonObject obj{{"address", address}};
            if (!domains.isEmpty()) obj["domains"] = domains;
            if (skipFallback) obj["skipFallback"] = true;
            if (finalQuery) obj["finalQuery"] = true;
            if (!serverQueryStrategy.isEmpty()) obj["queryStrategy"] = serverQueryStrategy;
            return obj;
        }

        QString globalQueryStrategy() {
            const auto s = dataManager->settingsRepo->resolve_domain_strategy.trimmed().toLower();
            if (s == "ipv4_only") return QStringLiteral("UseIPv4");
            if (s == "ipv6_only") return QStringLiteral("UseIPv6");
            return QStringLiteral("UseIP");
        }

        void collectDomainCandidate(const QString &raw, QSet<QString> &out) {
            QString host = raw.trimmed().toLower();
            if (host.isEmpty()) return;
            // Strip host:port if endpoint-style (e.g. WireGuard peers.endpoint "vpn.example.com:51820")
            if (host.startsWith(u'[')) {
                const int end = host.indexOf(u']');
                if (end > 0) host = host.mid(1, end - 1);
            } else if (host.count(u':') == 1) {
                host = host.section(u':', 0, 0);
            }
            if (host.isEmpty() || host == QLatin1String("localhost") || isIpLiteral(host)) return;
            out.insert(host);
        }

        // Collects domain hostnames dialed by outbounds so TUN mode can bootstrap them via direct encrypted DNS without deadlocking through proxy.
        QSet<QString> collectOutboundServerDomains(const QJsonArray &outbounds) {
            QSet<QString> domains;
            for (const auto &v : outbounds) {
                if (!v.isObject()) continue;
                const QJsonObject ob = v.toObject();
                const QString proto = ob.value("protocol").toString().toLower();
                if (proto == QLatin1String("freedom") || proto == QLatin1String("blackhole") || proto == QLatin1String("dns")) {
                    continue;
                }
                const QJsonObject settings = ob.value("settings").toObject();
                collectDomainCandidate(settings.value("address").toString(), domains);
                for (const auto &item : settings.value("vnext").toArray()) {
                    collectDomainCandidate(item.toObject().value("address").toString(), domains);
                }
                for (const auto &item : settings.value("servers").toArray()) {
                    collectDomainCandidate(item.toObject().value("address").toString(), domains);
                }
                for (const auto &item : settings.value("peers").toArray()) {
                    collectDomainCandidate(item.toObject().value("endpoint").toString(), domains);
                }
            }
            return domains;
        }
    }

    void buildDNSSection(BuildContext &ctx) {
        const auto rawRemoteList = SplitDnsAddresses(ctx.dns.remote_dns);
        const auto rawDirectList = SplitDnsAddresses(ctx.dns.direct_dns);

        QList<NormalizedDnsServer> remoteServers;
        QSet<QString> seenRemote;
        for (const auto &raw : rawRemoteList) {
            auto norm = normalizeXrayDnsServer(raw, false);
            if (norm.address.isEmpty()) continue;
            if (ctx.tunEnabled && norm.isLocalSystem) continue;
            if (seenRemote.contains(norm.address)) continue;
            seenRemote.insert(norm.address);
            remoteServers.append(norm);
        }
        if (remoteServers.isEmpty()) {
            remoteServers.append(normalizeXrayDnsServer(QString::fromLatin1(kDefaultRemoteDns), false));
            remoteServers.append(normalizeXrayDnsServer(QString::fromLatin1(kDefaultRemoteFallbackDns), false));
        }

        // Direct DNS: in TUN mode, never emit "localhost" (which loops through TUN) and ensure +local so direct lookups bypass proxy.
        NormalizedDnsServer directPrimary;
        for (const auto &raw : rawDirectList) {
            auto norm = normalizeXrayDnsServer(raw, ctx.tunEnabled);
            if (norm.address.isEmpty()) continue;
            if (ctx.tunEnabled && norm.isLocalSystem) continue;
            directPrimary = norm;
            break;
        }
        if (directPrimary.address.isEmpty()) {
            directPrimary = normalizeXrayDnsServer(
                QString::fromLatin1(kDefaultDirectLocalDns), true);
        }

        const QString baseStrategy = globalQueryStrategy();
        const bool bothDisableV6 = ctx.dns.remote_dns_disable_ipv6 && ctx.dns.direct_dns_disable_ipv6;
        const QString effectiveGlobalStrategy = (bothDisableV6 && baseStrategy != QLatin1String("UseIPv6"))
                                                    ? QStringLiteral("UseIPv4")
                                                    : baseStrategy;
        const QString remoteStrategy =
            (ctx.dns.remote_dns_disable_ipv6 && effectiveGlobalStrategy != QLatin1String("UseIPv4"))
                ? QStringLiteral("UseIPv4")
                : QString();
        const QString directStrategy =
            (ctx.dns.direct_dns_disable_ipv6 && effectiveGlobalStrategy != QLatin1String("UseIPv4"))
                ? QStringLiteral("UseIPv4")
                : QString();

        // IP-addressed direct encrypted bootstrap server for resolving proxy/DoH server hostnames without circular dependencies.
        const QString bootstrapAddress =
            (directPrimary.isDirectLocal && !directPrimary.isLocalSystem && isIpLiteral(directPrimary.host))
                ? directPrimary.address
                : QString::fromLatin1(kDefaultDirectLocalDns);

        QSet<QString> bootstrapDomains = collectOutboundServerDomains(ctx.outbounds);
        for (const auto &s : remoteServers) {
            if (!s.host.isEmpty() && !isIpLiteral(s.host)) bootstrapDomains.insert(s.host.toLower());
        }
        if (!directPrimary.host.isEmpty() && !isIpLiteral(directPrimary.host)) {
            bootstrapDomains.insert(directPrimary.host.toLower());
        }

        QJsonArray servers;

        // Bootstrap proxy & DoH server hostnames directly over encrypted DoH (+local) so TUN mode never deadlocks.
        // skipFallback + finalQuery ensures normal queries never use this server and bootstrap queries never fall back into proxy.
        if (!bootstrapDomains.isEmpty()) {
            QStringList sorted = bootstrapDomains.values();
            sorted.sort();
            QJsonArray domainRules;
            for (const auto &d : sorted) domainRules.append(QStringLiteral("full:") + d);
            servers.append(xrayDnsServerObject(bootstrapAddress, domainRules, true, true, directStrategy));
        }

        const bool fakeDns = ctx.tunEnabled && dataManager->settingsRepo->dns_fake_enable;
        if (fakeDns) {
            const bool fakeV6 = dataManager->settingsRepo->vpn_ipv6 && !ctx.dns.remote_dns_disable_ipv6 &&
                                effectiveGlobalStrategy != QLatin1String("UseIPv4");
            if (fakeV6) {
                ctx.result->coreConfig["fakedns"] = QJsonArray{
                    QJsonObject{{"ipPool", QStringLiteral("198.18.0.0/15")}, {"poolSize", 32768}},
                    QJsonObject{{"ipPool", QStringLiteral("fc00::/18")}, {"poolSize", 32768}},
                };
            } else {
                ctx.result->coreConfig["fakedns"] = QJsonArray{
                    QJsonObject{{"ipPool", QStringLiteral("198.18.0.0/15")}, {"poolSize", 65535}},
                };
            }
        }

        // Routed domain groups must set skipFallback: true so Xray never treats a direct-domain server as a default fallback ahead of remoteServers.
        if (ctx.dns.enable_dns_routing && ctx.routeProfile != nullptr) {
            for (const auto &group : ctx.routeProfile->get_routed_sites()) {
                QJsonArray domains;
                for (const auto &site : group.sites) domains.append(site);
                if (domains.isEmpty()) continue;
                if (group.direct) {
                    servers.append(xrayDnsServerObject(directPrimary.address, domains, true, false, directStrategy));
                } else if (fakeDns) {
                    servers.append(xrayDnsServerObject(QStringLiteral("fakedns"), domains, true));
                } else {
                    servers.append(xrayDnsServerObject(remoteServers.first().address, domains, true, false, remoteStrategy));
                }
            }
        }

        const bool defaultIsDirect = (ctx.routeProfile != nullptr && ctx.routeProfile->defaultOutboundID == directID);
        QSet<QString> appendedUnscoped;
        if (defaultIsDirect) {
            appendedUnscoped.insert(directPrimary.address);
            servers.append(xrayDnsServerObject(directPrimary.address, {}, false, false, directStrategy));
        } else {
            // In FakeDNS mode, "fakedns" handles FakeEnable:true queries from dns-out immediately (0 ms) so the
            // remote proxy resolves every domain, while remoteServers remain as the real-IP resolver for FakeEnable:false
            // lookups (direct/Process Bypass outbounds, routing IP checks) without leaking outside the proxy.
            if (fakeDns) {
                servers.append(QStringLiteral("fakedns"));
            }
            for (const auto &s : remoteServers) {
                if (appendedUnscoped.contains(s.address)) continue;
                appendedUnscoped.insert(s.address);
                servers.append(xrayDnsServerObject(s.address, {}, false, false, remoteStrategy));
            }
        }

        QJsonObject dnsObj{
            {"servers", servers},
            {"queryStrategy", effectiveGlobalStrategy},
        };
        if (dataManager->settingsRepo->dns_use_system_hosts) dnsObj["useSystemHosts"] = true;
        if (dataManager->settingsRepo->dns_skip_hosts_when_fake_enable) dnsObj["skipHostsWhenFakeEnable"] = true;
        ctx.result->coreConfig["dns"] = dnsObj;
    }
}
