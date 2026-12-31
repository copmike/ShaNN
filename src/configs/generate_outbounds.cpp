#include "include/configs/generate_internal.h"
#include "include/configs/HopPath.h"
#include "include/configs/common/xrayStreamSetting.h"
#include "include/database/GroupsRepo.h"
#include "include/database/SettingsRepo.h"
#include "include/global/Configs.hpp"

#include <QHash>
#include <QSet>

namespace Configs::gen {
    namespace {
        QString directOutboundStrategy(bool forceXrayDns, bool disableV6) {
            const auto &settings = *dataManager->settingsRepo;
            if (!settings.default_domain_strategy.isEmpty()) {
                const QString s = settings.default_domain_strategy.trimmed().toLower();
                if (s == "ipv4_only") return QStringLiteral("UseIPv4");
                if (s == "ipv6_only") return QStringLiteral("UseIPv6");
                if (s == "prefer_ipv4") return QStringLiteral("UseIPv4v6");
                if (s == "prefer_ipv6") return QStringLiteral("UseIPv6v4");
            }
            if (forceXrayDns) {
                return disableV6 ? QStringLiteral("UseIPv4") : QStringLiteral("UseIP");
            }
            return QStringLiteral("AsIs");
        }

        // Ensures outbounds resolve server/target domains through Xray's app/dns (FakeEnable: false) when TUN FakeDNS
        // is enabled, instead of falling back to Go's OS resolver which points at TUN's FakeDNS.
        bool applyFakeDnsOutboundStrategy(QJsonObject &outbound, const QString &strategy) {
            const QString proto = outbound.value("protocol").toString().toLower();
            if (proto == QLatin1String("blackhole") || proto == QLatin1String("dns")) return false;
            auto stream = outbound.value("streamSettings").toObject();
            auto sockopt = stream.value("sockopt").toObject();
            const QString cur = sockopt.value("domainStrategy").toString().trimmed();
            if (!cur.isEmpty() && cur.compare(QLatin1String("AsIs"), Qt::CaseInsensitive) != 0) return false;
            sockopt["domainStrategy"] = strategy;
            stream["sockopt"] = sockopt;
            outbound["streamSettings"] = stream;
            return true;
        }

        bool applyGlobalHappyEyeballs(QJsonObject &outbound) {
            const auto &settings = *dataManager->settingsRepo;
            if (!settings.xray_happy_eyeballs_enable) return false;
            if (outbound.value("protocol").toString() == "blackhole") return false;
            auto stream = outbound.value("streamSettings").toObject();
            auto sockopt = stream.value("sockopt").toObject();
            if (sockopt.contains("happyEyeballs")) return false;
            QJsonObject he{
                {"prioritizeIPv6", settings.xray_happy_eyeballs_prioritize_ipv6},
                {"tryDelayMs", settings.xray_happy_eyeballs_try_delay_ms},
                {"interleave", settings.xray_happy_eyeballs_interleave},
                {"maxConcurrentTry", settings.xray_happy_eyeballs_max_concurrent_try},
                {"successDefinition", settings.xray_happy_eyeballs_success_definition.isEmpty()
                                          ? QStringLiteral("tcpConnected")
                                          : settings.xray_happy_eyeballs_success_definition},
                {"assuranceFirstInterleave", settings.xray_happy_eyeballs_assurance_first_interleave},
            };
            sockopt["happyEyeballs"] = he;
            stream["sockopt"] = sockopt;
            outbound["streamSettings"] = stream;
            return true;
        }
    }

    ChainOutput buildOutboundChain(BuildContext &ctx, const ChainBuildRequest &req) {
        ChainOutput out;
        if (req.hopIDs.isEmpty()) {
            out.error = QObject::tr("The chain has no hops");
            return out;
        }

        const bool useSystemCA = dataManager->settingsRepo->xray_use_system_ca;
        QList<std::shared_ptr<Profile>> trafficProfiles;

        for (qsizetype i = 0; i < req.hopIDs.size(); ++i) {
            const int id = req.hopIDs[i];
            const auto hop = getProfile(id);
            if (hop == nullptr || hop->outbound == nullptr) {
                out.error = QObject::tr("A proxy in the chain can no longer be found.");
                return out;
            }
            if (hop->outbound->IsExtraCore()) {
                // Extra core exposes its own local listener; skip Xray outbound generation for it.
                continue;
            }
            if (hop->outbound->IsXrayFullConfig()) {
                out.error = QObject::tr("A custom config cannot be chained with other outbounds.");
                return out;
            }

            auto [obj, err] = hop->outbound->Build();
            if (!err.isEmpty()) {
                out.error = profileDisplayName(hop) + ": " + err;
                return out;
            }

            const QString tag = (req.includeProxy && i == 0)
                                    ? QString::fromLatin1(tags::proxy)
                                    : hopTag(req.prefix, req.startSuffix + static_cast<int>(i));
            obj["tag"] = tag;

            if (useSystemCA) UseXraySystemCA(obj);

            if (req.link && i + 1 < req.hopIDs.size()) {
                const QString nextTag = hopTag(req.prefix, req.startSuffix + static_cast<int>(i + 1));
                SetXrayDialerProxy(obj, nextTag);
            }

            if (req.addressableTags.contains(tag)) {
                ctx.result->outboundNames.insert(tag, profileDisplayName(hop));
            }
            if (out.ingressTag.isEmpty()) out.ingressTag = tag;
            out.outbounds.append(obj);
            trafficProfiles.append(generateEndpointLive(hop));
        }

        if (out.ingressTag.isEmpty()) {
            out.error = QObject::tr("The chain produced no outbound");
            return out;
        }

        if (ctx.purpose == BuildPurpose::Run && !trafficProfiles.isEmpty()) {
            TrafficChainGroup group;
            group.watchTag = out.ingressTag;
            group.profiles = trafficProfiles;
            group.kind = req.includeProxy ? TrafficChainKind::Main : TrafficChainKind::Route;
            group.profileId = req.hopIDs.first();
            group.name = profileDisplayName(trafficProfiles.first());
            out.traffic = group;
        }
        return out;
    }

    void buildOutboundsSection(BuildContext &ctx) {
        const auto mainHops = WithGroupHops(OwnHops(ctx.ent), dataManager->groupsRepo->GetGroup(ctx.ent->gid));
        if (mainHops.isEmpty()) {
            ctx.error = QObject::tr("The selected profile has no hops");
            return;
        }

        auto mainOut = buildOutboundChain(ctx, {
            .hopIDs = mainHops,
            .prefix = tags::mainChainPrefix,
            .includeProxy = true,
            .link = true,
            .addressableTags = {tags::proxy},
        });
        if (!mainOut.error.isEmpty()) {
            ctx.error = mainOut.error;
            return;
        }
        for (const auto &ob : mainOut.outbounds) ctx.outbounds.append(ob);
        if (mainOut.traffic) ctx.result->chainGroups.append(*mainOut.traffic);

        // Route-referenced custom outbounds.
        if (ctx.routeProfile != nullptr) {
            const auto usedIds = ctx.routeProfile->get_used_outbounds();
            QSet<int> built;
            int routeIdx = 0;
            for (const int id : *usedIds) {
                if (id < 0 || built.contains(id)) continue;
                built.insert(id);
                const auto ent = getProfile(id);
                if (ent == nullptr || ent->outbound == nullptr) continue;
                const auto hops = WithGroupHops(OwnHops(ent), dataManager->groupsRepo->GetGroup(ent->gid));
                const QString prefix = hopTag(tags::routeChainPrefix, routeIdx++);
                auto routeOut = buildOutboundChain(ctx, {
                    .hopIDs = hops,
                    .prefix = prefix,
                    .includeProxy = false,
                    .link = true,
                    .addressableTags = {hopTag(prefix, 0)},
                });
                if (!routeOut.error.isEmpty()) {
                    ctx.error = routeOut.error;
                    return;
                }
                for (const auto &ob : routeOut.outbounds) ctx.outbounds.append(ob);
                ctx.outboundMap[id] = routeOut.ingressTag;
                if (routeOut.traffic) ctx.result->chainGroups.append(*routeOut.traffic);
            }
        }

        // Standard direct and block outbounds.
        const auto &settings = *dataManager->settingsRepo;
        const bool fakeDnsActive = ctx.tunEnabled && settings.dns_fake_enable;
        const QString directStrategy = directOutboundStrategy(fakeDnsActive, ctx.dns.direct_dns_disable_ipv6 || !settings.vpn_ipv6);
        QJsonObject directObj{
            {"tag", tags::direct},
            {"protocol", "freedom"},
            {"settings", QJsonObject{{"domainStrategy", directStrategy}}},
        };
        ctx.outbounds.append(directObj);
        ctx.outbounds.append(QJsonObject{
            {"tag", tags::block},
            {"protocol", "blackhole"},
            {"settings", QJsonObject{{"response", QJsonObject{{"type", "none"}}}}},
        });
        if (ctx.tunEnabled) {
            ctx.outbounds.append(QJsonObject{
                {"tag", tags::dnsOut},
                {"protocol", "dns"},
            });
        }

        // Apply global Happy Eyeballs and resolve "profile:<id>" dial fallbacks transitively.
        QHash<int, QString> fallbackTags;
        int fallbackIdx = 0;
        const auto resolveFallbackTag = [&](const QString &value, QString &outTag) -> bool {
            if (!value.startsWith(QLatin1String("profile:"))) return false;
            bool ok = false;
            const int id = value.mid(8).toInt(&ok);
            if (!ok || id < 0) return false;
            if (auto it = fallbackTags.constFind(id); it != fallbackTags.constEnd()) {
                outTag = it.value();
                return true;
            }
            const auto fbEnt = getProfile(id);
            if (fbEnt == nullptr || fbEnt->outbound == nullptr) {
                outTag.clear();
                return true;
            }
            const auto hops = WithGroupHops(OwnHops(fbEnt), dataManager->groupsRepo->GetGroup(fbEnt->gid));
            if (hops.isEmpty()) {
                outTag.clear();
                return true;
            }
            const QString prefix = QStringLiteral("fallback-%1-").arg(fallbackIdx++);
            auto fbOut = buildOutboundChain(ctx, {
                .hopIDs = hops,
                .prefix = prefix,
                .includeProxy = false,
                .link = true,
                .addressableTags = {hopTag(prefix, 0)},
            });
            if (!fbOut.error.isEmpty()) {
                ctx.error = fbOut.error;
                return false;
            }
            fallbackTags.insert(id, fbOut.ingressTag);
            for (const auto &fbOb : fbOut.outbounds) ctx.outbounds.append(fbOb);
            outTag = fbOut.ingressTag;
            return true;
        };

        const QString fakeDnsDialStrategy = ctx.dns.direct_dns_disable_ipv6 ? QStringLiteral("UseIPv4") : QStringLiteral("UseIP");
        for (qsizetype i = 0; i < ctx.outbounds.size(); ++i) {
            QJsonObject ob = ctx.outbounds[i].toObject();
            bool modified = applyGlobalHappyEyeballs(ob);
            if (fakeDnsActive) {
                const QString strategy = ob.value("tag").toString() == QLatin1String(tags::direct)
                                             ? directStrategy
                                             : fakeDnsDialStrategy;
                if (applyFakeDnsOutboundStrategy(ob, strategy)) modified = true;
            }
            auto stream = ob.value("streamSettings").toObject();
            auto sockopt = stream.value("sockopt").toObject();
            if (sockopt.value("fallback").isObject()) {
                auto fb = sockopt.value("fallback").toObject();
                bool fbChanged = false;
                for (const auto *key : {"failedDialFallbackDialerProxy", "noResponseFallbackDialerProxy", "noIPFallbackDialerProxy"}) {
                    const QString cur = fb.value(QLatin1String(key)).toString().trimmed();
                    QString resolved;
                    if (!resolveFallbackTag(cur, resolved)) {
                        if (!ctx.error.isEmpty()) return;
                        continue;
                    }
                    if (resolved.isEmpty()) fb.remove(QLatin1String(key));
                    else fb[QLatin1String(key)] = resolved;
                    fbChanged = true;
                }
                if (fbChanged) {
                    const bool anyRemaining = !fb.value("failedDialFallbackDialerProxy").toString().isEmpty() ||
                                              !fb.value("noResponseFallbackDialerProxy").toString().isEmpty() ||
                                              !fb.value("noIPFallbackDialerProxy").toString().isEmpty();
                    if (anyRemaining) sockopt["fallback"] = fb;
                    else sockopt.remove("fallback");
                    stream["sockopt"] = sockopt;
                    ob["streamSettings"] = stream;
                    modified = true;
                }
            }
            if (modified) ctx.outbounds[i] = ob;
        }
    }
}
