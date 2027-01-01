#include "include/configs/generate.h"
#include "include/configs/generate_internal.h"
#include "include/api/RPC.h"
#include "include/configs/common/xrayStreamSetting.h"
#include "include/configs/outbounds/custom.h"
#include "include/database/GroupsRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/RoutesRepo.h"
#include "include/global/Configs.hpp"
#include "include/global/RunningProfiles.hpp"

#include <QJsonArray>
#include <QMutex>
#include <QScopeGuard>
#include <QSet>
#include <QThreadPool>

#include <atomic>
#include <optional>

namespace Configs {
    using namespace gen;

    namespace {
        thread_local int offlineValidationDepth = 0;

        void ensureStatsAndPolicy(QJsonObject &config) {
            if (!config.contains("stats")) config["stats"] = QJsonObject{};
            auto policy = config.value("policy").toObject();
            auto system = policy.value("system").toObject();
            system["statsOutboundUplink"] = true;
            system["statsOutboundDownlink"] = true;
            policy["system"] = system;
            auto levels = policy.value("levels").toObject();
            auto level0 = levels.value("0").toObject();
            if (!level0.contains("bufferSize")) {
                // 2 MiB per connection (in KiB); Xray's default 512 KiB is below WireGuard's 1 MiB TCP window.
                level0["bufferSize"] = 2048;
            }
            levels["0"] = level0;
            policy["levels"] = levels;
            config["policy"] = policy;
        }

        QString findKeyCI(const QJsonObject &obj, const QString &name) {
            QString found;
            for (const auto &key : obj.keys()) {
                if (key.compare(name, Qt::CaseInsensitive) == 0) found = key;
            }
            return found;
        }

        QJsonValue takeKeysCI(QJsonObject &obj, const QString &name) {
            QJsonValue last;
            for (const auto &key : obj.keys()) {
                if (key.compare(name, Qt::CaseInsensitive) == 0) last = obj.take(key);
            }
            return last;
        }

        bool isLocalDnsName(const QString &value) {
            const QString lower = value.trimmed().toLower();
            return lower == QLatin1String("localhost") || lower == QLatin1String("local") || lower == QLatin1String("dhcp");
        }

        bool isLocalDnsServer(const QJsonValue &v) {
            if (v.isString()) return isLocalDnsName(v.toString());
            if (v.isObject()) return isLocalDnsName(v.toObject().value("address").toString());
            return false;
        }

        void rewriteRoutingInboundTags(QJsonObject &conf, const QString &origTag, const QString &mixedTag, const QString &tunTag) {
            if (origTag.isEmpty()) return;
            const QString routingKey = findKeyCI(conf, QStringLiteral("routing"));
            if (routingKey.isEmpty() || !conf.value(routingKey).isObject()) return;
            QJsonObject routing = conf.value(routingKey).toObject();
            const QString rulesKey = findKeyCI(routing, QStringLiteral("rules"));
            if (rulesKey.isEmpty() || !routing.value(rulesKey).isArray()) return;

            QJsonArray rules = routing.value(rulesKey).toArray();
            bool edited = false;
            for (qsizetype i = 0; i < rules.size(); ++i) {
                if (!rules[i].isObject()) continue;
                QJsonObject rule = rules[i].toObject();
                const QString inTagKey = findKeyCI(rule, QStringLiteral("inboundTag"));
                if (inTagKey.isEmpty()) continue;

                QJsonArray tagsArr;
                const QJsonValue raw = rule.value(inTagKey);
                if (raw.isArray()) {
                    tagsArr = raw.toArray();
                } else if (raw.isString()) {
                    tagsArr.append(raw.toString());
                } else {
                    continue;
                }

                bool matches = false;
                for (const auto &t : tagsArr) {
                    if (t.toString() == origTag) {
                        matches = true;
                        break;
                    }
                }
                if (!matches) continue;

                const auto appendUnique = [&tagsArr](const QString &tag) {
                    if (tag.isEmpty()) return;
                    for (const auto &existing : tagsArr) {
                        if (existing.toString() == tag) return;
                    }
                    tagsArr.append(tag);
                };
                appendUnique(mixedTag);
                appendUnique(tunTag);
                rule[inTagKey] = tagsArr;
                rules[i] = rule;
                edited = true;
            }
            if (edited) {
                routing[rulesKey] = rules;
                conf[routingKey] = routing;
            }
        }

        void ensureCustomFullConfigTunDns(QJsonObject &conf, BuildContext &ctx, const QString &tunTag) {
            // Expose custom config outbounds to buildDNSSection() so domain-based proxy outbounds get +local bootstrap entries.
            const QString existingOutboundsKey = findKeyCI(conf, QStringLiteral("outbounds"));
            const QJsonArray savedCtxOutbounds = ctx.outbounds;
            if (!existingOutboundsKey.isEmpty() && conf.value(existingOutboundsKey).isArray()) {
                ctx.outbounds = conf.value(existingOutboundsKey).toArray();
            }
            const auto restoreOutbounds = qScopeGuard([&] { ctx.outbounds = savedCtxOutbounds; });

            // Ensure dns exists and contains no local/system resolver entries.
            const QString dnsKey = findKeyCI(conf, QStringLiteral("dns"));
            if (dnsKey.isEmpty() || !conf.value(dnsKey).isObject()) {
                takeKeysCI(conf, QStringLiteral("dns"));
                buildDNSSection(ctx);
                conf["dns"] = ctx.result->coreConfig["dns"];
                if (ctx.result->coreConfig.contains("fakedns") && findKeyCI(conf, QStringLiteral("fakedns")).isEmpty()) {
                    conf["fakedns"] = ctx.result->coreConfig["fakedns"];
                }
            } else {
                QJsonObject dnsObj = conf.value(dnsKey).toObject();
                const QString serversKey = findKeyCI(dnsObj, QStringLiteral("servers"));
                QJsonArray filtered;
                if (!serversKey.isEmpty() && dnsObj.value(serversKey).isArray()) {
                    for (const auto &entry : dnsObj.value(serversKey).toArray()) {
                        if (!isLocalDnsServer(entry)) filtered.append(entry);
                    }
                }
                if (filtered.isEmpty()) {
                    buildDNSSection(ctx);
                    const auto fallbackServers = ctx.result->coreConfig["dns"].toObject().value("servers").toArray();
                    if (!serversKey.isEmpty()) dnsObj.remove(serversKey);
                    dnsObj["servers"] = fallbackServers;
                    if (ctx.result->coreConfig.contains("fakedns") && findKeyCI(conf, QStringLiteral("fakedns")).isEmpty()) {
                        conf["fakedns"] = ctx.result->coreConfig["fakedns"];
                    }
                } else {
                    dnsObj[serversKey] = filtered;
                }
                conf[dnsKey] = dnsObj;
            }

            // Ensure a protocol "dns" outbound exists and capture its tag.
            QString outboundsKey = findKeyCI(conf, QStringLiteral("outbounds"));
            QJsonArray outbounds = (!outboundsKey.isEmpty() && conf.value(outboundsKey).isArray())
                                       ? conf.value(outboundsKey).toArray()
                                       : QJsonArray{};
            QString dnsOutTag;
            QSet<QString> usedTags;
            for (const auto &v : outbounds) {
                if (!v.isObject()) continue;
                const QJsonObject ob = v.toObject();
                const QString tag = ob.value("tag").toString();
                if (!tag.isEmpty()) usedTags.insert(tag);
                if (dnsOutTag.isEmpty() && !tag.isEmpty() && ob.value("protocol").toString().compare("dns", Qt::CaseInsensitive) == 0) {
                    dnsOutTag = tag;
                }
            }
            if (dnsOutTag.isEmpty()) {
                dnsOutTag = usedTags.contains(QLatin1String(tags::dnsOut)) ? QStringLiteral("shann-dns-out")
                                                                           : QString::fromLatin1(tags::dnsOut);
                outbounds.append(QJsonObject{
                    {"tag", dnsOutTag},
                    {"protocol", "dns"},
                });
                if (outboundsKey.isEmpty()) outboundsKey = QStringLiteral("outbounds");
                conf[outboundsKey] = outbounds;
            }

            // Prepend TUN port 53 -> dnsOutTag before any private-range direct bypass rule.
            QString routingKey = findKeyCI(conf, QStringLiteral("routing"));
            QJsonObject routing = (!routingKey.isEmpty() && conf.value(routingKey).isObject())
                                      ? conf.value(routingKey).toObject()
                                      : QJsonObject{};
            QString rulesKey = findKeyCI(routing, QStringLiteral("rules"));
            QJsonArray rules = (!rulesKey.isEmpty() && routing.value(rulesKey).isArray())
                                   ? routing.value(rulesKey).toArray()
                                   : QJsonArray{};
            rules.prepend(QJsonObject{
                {"type", QStringLiteral("field")},
                {"inboundTag", QJsonArray{tunTag}},
                {"port", QStringLiteral("53")},
                {"outboundTag", dnsOutTag},
            });
            if (rulesKey.isEmpty()) rulesKey = QStringLiteral("rules");
            routing[rulesKey] = rules;
            if (routingKey.isEmpty()) routingKey = QStringLiteral("routing");
            conf[routingKey] = routing;
        }

        void ensureCustomFullConfigProcessBypass(QJsonObject &conf, bool hasTunDnsRule) {
            const QJsonArray bypassed = activeProcessBypassEntries();
            if (bypassed.isEmpty()) return;

            QString outboundsKey = findKeyCI(conf, QStringLiteral("outbounds"));
            QJsonArray outbounds = (!outboundsKey.isEmpty() && conf.value(outboundsKey).isArray())
                                       ? conf.value(outboundsKey).toArray()
                                       : QJsonArray{};
            QString directTag;
            QSet<QString> usedTags;
            for (const auto &v : outbounds) {
                if (!v.isObject()) continue;
                const QJsonObject ob = v.toObject();
                const QString tag = ob.value("tag").toString();
                if (!tag.isEmpty()) usedTags.insert(tag);
                if (!tag.isEmpty() && ob.value("protocol").toString().compare("freedom", Qt::CaseInsensitive) == 0) {
                    if (directTag.isEmpty() || tag == QLatin1String(tags::direct)) directTag = tag;
                }
            }
            if (directTag.isEmpty()) {
                directTag = usedTags.contains(QLatin1String(tags::direct)) ? QStringLiteral("shann-direct")
                                                                           : QString::fromLatin1(tags::direct);
                outbounds.append(QJsonObject{
                    {"tag", directTag},
                    {"protocol", QStringLiteral("freedom")},
                });
                if (outboundsKey.isEmpty()) outboundsKey = QStringLiteral("outbounds");
                conf[outboundsKey] = outbounds;
            }

            QString routingKey = findKeyCI(conf, QStringLiteral("routing"));
            QJsonObject routing = (!routingKey.isEmpty() && conf.value(routingKey).isObject())
                                      ? conf.value(routingKey).toObject()
                                      : QJsonObject{};
            QString rulesKey = findKeyCI(routing, QStringLiteral("rules"));
            QJsonArray rules = (!rulesKey.isEmpty() && routing.value(rulesKey).isArray())
                                   ? routing.value(rulesKey).toArray()
                                   : QJsonArray{};
            const QJsonObject rule{
                {"type", QStringLiteral("field")},
                {"ruleTag", QStringLiteral("process-bypass")},
                {"process", bypassed},
                {"outboundTag", directTag},
            };
            const qsizetype insertAt = (hasTunDnsRule && !rules.isEmpty()) ? 1 : 0;
            rules.insert(insertAt, rule);
            if (rulesKey.isEmpty()) rulesKey = QStringLiteral("rules");
            routing[rulesKey] = rules;
            if (routingKey.isEmpty()) routingKey = QStringLiteral("routing");
            conf[routingKey] = routing;
        }
    }

    namespace gen {
        void isolateXrayConfig(QJsonObject &config) {
            static const QSet<QString> shared = {"inbounds", "api", "metrics", "reverse", "env", "geodata"};
            for (const auto &key : config.keys()) {
                if (shared.contains(key.toLower())) config.remove(key);
            }
        }

        void buildLogSection(BuildContext &ctx) {
            const auto &settings = *dataManager->settingsRepo;
            const QString level = !settings.xray_log_level.isEmpty() ? settings.xray_log_level : settings.log_level;
            ctx.result->coreConfig["log"] = QJsonObject{
                {"loglevel", level.isEmpty() ? QStringLiteral("warning") : level},
                {"access", level == QLatin1String("info") || level == QLatin1String("debug") ? QString() : QStringLiteral("none")},
            };
        }

        void buildStatsSection(BuildContext &ctx) {
            ensureStatsAndPolicy(ctx.result->coreConfig);
        }
    } // namespace gen

    std::shared_ptr<BuildConfigResult> BuildXrayConfig(const std::shared_ptr<Profile> &ent, std::optional<int> routeId) {
        auto result = std::make_shared<BuildConfigResult>();
        if (ent == nullptr || ent->outbound == nullptr) {
            result->error = QObject::tr("No profile selected");
            return result;
        }

        const GenerateEndpointScope endpointScope;
        BuildContext ctx;
        ctx.purpose = BuildPurpose::Run;
        ctx.tunEnabled = dataManager->settingsRepo->spmode_vpn;
        ctx.ent = ent;
        ctx.result = result;
        ctx.routeId = routeId.value_or(RouteIdFor(ent->gid));
        result->routeId = ctx.routeId;

        QSet<int> involved;
        auto *prevSink = buildProfileSink;
        buildProfileSink = &involved;
        const auto restoreSink = qScopeGuard([&] {
            buildProfileSink = prevSink;
            result->involvedProfiles = involved;
        });

        const ScopedBuildRoute routeScope(ctx.routeId);
        ctx.routeProfile = dataManager->routesRepo->GetRouteProfile(ctx.routeId);
        ctx.dns = RouteDns::OfRoute(ctx.routeId, &ctx.routeOwnsDns);
        result->xrayDnsStrategy = getXrayOutboundDomainStrategy();

        // Extra-core terminal hop: launch the external binary directly.
        if (const auto extra = resolveExtraCoreProfile(ent); extra != nullptr) {
            if (auto *ec = extra->ExtraCore(); ec != nullptr) {
                result->extraCoreData->path = ec->extraCorePath;
                result->extraCoreData->args = ec->extraCoreArgs;
                result->extraCoreData->config = ec->extraCoreConf;
                result->extraCoreData->noLog = ec->noLogs;
            }
        }

        // Custom Xray full config runs with ShaNN's configured inbounds, stats/policy, and TUN DNS wiring.
        if (isXrayFullConfig(ent)) {
            NoteBuildReads(ent->id);
            involved.insert(ent->id);
            auto *custom = ent->Custom();
            auto conf = QString2QJsonObject(custom->config);
            if (conf.isEmpty()) {
                result->error = QObject::tr("Custom config is not valid JSON");
                return result;
            }
            UpgradeXrayConfig(conf);
            if (dataManager->settingsRepo->xray_use_system_ca) {
                const QString outboundsKey = findKeyCI(conf, QStringLiteral("outbounds"));
                if (!outboundsKey.isEmpty() && conf.value(outboundsKey).isArray()) {
                    QJsonArray outbounds = conf.value(outboundsKey).toArray();
                    for (qsizetype i = 0; i < outbounds.size(); ++i) {
                        if (!outbounds[i].isObject()) continue;
                        QJsonObject outbound = outbounds[i].toObject();
                        UseXraySystemCA(outbound);
                        outbounds[i] = outbound;
                    }
                    conf[outboundsKey] = outbounds;
                }
            }

            buildInboundSection(ctx);
            QString tunTag;
            if (!ctx.inbounds.isEmpty()) {
                const QJsonValue rawUserInbounds = takeKeysCI(conf, QStringLiteral("inbounds"));
                QJsonArray userInbounds = rawUserInbounds.isArray() ? rawUserInbounds.toArray() : QJsonArray{};
                const int listenerAt = XrayClientListenerIndex(userInbounds);
                const QJsonObject userListener = (listenerAt >= 0) ? userInbounds.at(listenerAt).toObject() : QJsonObject{};
                if (listenerAt >= 0) userInbounds.removeAt(listenerAt);

                const auto &settings = *dataManager->settingsRepo;
                for (qsizetype i = userInbounds.size() - 1; i >= 0; --i) {
                    if (!userInbounds[i].isObject()) continue;
                    const QJsonObject ib = userInbounds[i].toObject();
                    const bool isTun = ctx.tunEnabled && ib.value("protocol").toString().compare("tun", Qt::CaseInsensitive) == 0;
                    const bool portCollision = !settings.disable_mixed_inbound &&
                                               ib.value("port").toInt(-1) == settings.inbound_socks_port;
                    if (isTun || portCollision) userInbounds.removeAt(i);
                }

                qsizetype mixedIdx = -1;
                qsizetype tunIdx = -1;
                for (qsizetype i = 0; i < ctx.inbounds.size(); ++i) {
                    const QString tag = ctx.inbounds[i].toObject().value("tag").toString();
                    if (tag == QLatin1String(tags::mixedIn)) mixedIdx = i;
                    else if (tag == QLatin1String(tags::tunIn)) tunIdx = i;
                }

                if (!userListener.isEmpty()) {
                    if (ctx.inbounds.size() == 1) {
                        QJsonObject ib = ctx.inbounds[0].toObject();
                        TakeOverXrayListener(ib, userListener);
                        ctx.inbounds[0] = ib;
                        if (tunIdx == 0) tunTag = ib.value("tag").toString();
                    } else if (mixedIdx >= 0 && tunIdx >= 0) {
                        QJsonObject mixed = ctx.inbounds[mixedIdx].toObject();
                        TakeOverXrayListener(mixed, userListener);
                        if (mixed.value("tag").toString() == QLatin1String(tags::tunIn)) {
                            mixed["tag"] = QString::fromLatin1(tags::mixedIn);
                        }
                        ctx.inbounds[mixedIdx] = mixed;

                        QJsonObject tun = ctx.inbounds[tunIdx].toObject();
                        if (userListener.contains("sniffing")) tun["sniffing"] = userListener.value("sniffing");
                        const QJsonObject listenerSettings = userListener.value("settings").toObject();
                        if (listenerSettings.contains("userLevel")) {
                            QJsonObject tunSettings = tun.value("settings").toObject();
                            tunSettings["userLevel"] = listenerSettings.value("userLevel");
                            tun["settings"] = tunSettings;
                        }
                        tunTag = tun.value("tag").toString();
                        ctx.inbounds[tunIdx] = tun;

                        const QString origTag = userListener.value("tag").toString();
                        if (!origTag.isEmpty()) {
                            rewriteRoutingInboundTags(conf, origTag, mixed.value("tag").toString(), tunTag);
                        }
                    }
                } else if (tunIdx >= 0) {
                    tunTag = ctx.inbounds[tunIdx].toObject().value("tag").toString();
                }

                QSet<QString> shannTags;
                QJsonArray mergedInbounds;
                for (const auto &ibVal : ctx.inbounds) {
                    const QString tag = ibVal.toObject().value("tag").toString();
                    if (!tag.isEmpty()) shannTags.insert(tag);
                    mergedInbounds.append(ibVal);
                }
                for (const auto &ibVal : userInbounds) {
                    if (ibVal.isObject()) {
                        const QString tag = ibVal.toObject().value("tag").toString();
                        if (!tag.isEmpty() && shannTags.contains(tag)) continue;
                    }
                    mergedInbounds.append(ibVal);
                }
                conf["inbounds"] = mergedInbounds;
            }

            const bool hasTunDns = ctx.tunEnabled && !tunTag.isEmpty();
            if (hasTunDns) {
                ensureCustomFullConfigTunDns(conf, ctx, tunTag);
            }
            ensureCustomFullConfigProcessBypass(conf, hasTunDns);

            ensureStatsAndPolicy(conf);
            if (findKeyCI(conf, QStringLiteral("log")).isEmpty()) {
                buildLogSection(ctx);
                conf["log"] = result->coreConfig["log"];
            }

            // Populate traffic and display metadata for the primary outbound.
            const QString outboundsKey = findKeyCI(conf, QStringLiteral("outbounds"));
            if (!outboundsKey.isEmpty() && conf.value(outboundsKey).isArray()) {
                QString mainTag;
                QString fallbackTag;
                for (const auto &v : conf.value(outboundsKey).toArray()) {
                    if (!v.isObject()) continue;
                    const QJsonObject ob = v.toObject();
                    const QString tag = ob.value("tag").toString();
                    if (tag.isEmpty()) continue;
                    if (fallbackTag.isEmpty()) fallbackTag = tag;
                    if (!IsXrayInfraProtocol(ob.value("protocol").toString().toLower())) {
                        mainTag = tag;
                        break;
                    }
                }
                if (mainTag.isEmpty()) mainTag = fallbackTag;
                if (!mainTag.isEmpty()) {
                    const QString displayName = profileDisplayName(ent);
                    TrafficChainGroup group;
                    group.watchTag = mainTag;
                    group.profiles = {ent};
                    group.kind = TrafficChainKind::Main;
                    group.profileId = ent->id;
                    group.name = displayName;
                    result->chainGroups.append(group);
                    result->outboundNames.insert(mainTag, displayName);
                }
            }

            result->coreConfig = conf;
            result->routeId = -1;
            return result;
        }

        buildLogSection(ctx);
        buildStatsSection(ctx);
        buildOutboundsSection(ctx);
        if (!ctx.error.isEmpty()) {
            result->error = ctx.error;
            return result;
        }
        buildDNSSection(ctx);
        buildInboundSection(ctx);
        buildRouteSection(ctx);
        if (!ctx.error.isEmpty()) {
            result->error = ctx.error;
            return result;
        }

        result->coreConfig["inbounds"] = ctx.inbounds;
        result->coreConfig["outbounds"] = ctx.outbounds;
        return result;
    }

    ScopedOfflineValidation::ScopedOfflineValidation() { offlineValidationDepth++; }
    ScopedOfflineValidation::~ScopedOfflineValidation() { offlineValidationDepth--; }

    Validity CheckProfile(const std::shared_ptr<Profile> &ent) {
        if (ent == nullptr || ent->outbound == nullptr) {
            MW_show_log("Null ent in validator");
            return Validity::Invalid;
        }
        if (ent->type == "chain") {
            auto *chain = ent->Chain();
            if (chain == nullptr) {
                MW_show_log("Corrupted data, needed chain ent, got nullptr");
                return Validity::Invalid;
            }
            const QList<int> hops = chain->list;
            for (int eId : hops) {
                auto e = getProfile(eId);
                if (e == nullptr) {
                    MW_show_log("Null ent in validator");
                    return Validity::Invalid;
                }
                if (const auto hop = CheckProfile(e); hop != Validity::Valid) {
                    if (hop == Validity::Invalid) MW_show_log("Invalid ent in chain: ID=" + QString::number(eId));
                    return hop;
                }
            }
            return Validity::Valid;
        }
        if (ent->outbound->IsExtraCore()) return Validity::Valid;

        const bool fullConfig = isXrayFullConfig(ent);
        const auto invalid = [&](const QString &reason) {
            MW_show_log("Invalid Xray ent " + ent->outbound->name + ": " + reason);
            return Validity::Invalid;
        };

        QJsonObject conf;
        bool envDropped = false;
        if (fullConfig) {
            conf = QString2QJsonObject(ent->Custom()->config);
            if (conf.isEmpty()) {
                MW_show_log("Custom config is not valid JSON");
                return Validity::Invalid;
            }
            envDropped = conf.keys().contains("env", Qt::CaseInsensitive);
            isolateXrayConfig(conf);
            UpgradeXrayConfig(conf);
        } else {
            auto [out, err] = ent->outbound->Build();
            if (!err.isEmpty()) return invalid(err);
            conf = {{"outbounds", QJsonArray{out}}};
        }

        if (offlineValidationDepth > 0) return Validity::Valid;
        if (!API::defaultClient->IsConnected()) return Validity::Unanswered;

        bool ok = false;
        const auto refusal = API::defaultClient->CheckConfig(&ok, QJsonObject2QString(conf, true));
        if (!ok) return Validity::Unanswered;
        if (refusal.isEmpty()) return Validity::Valid;
        if (envDropped) {
            MW_show_log(QObject::tr("%1 is left out because the core refuses it without its env section, which is used only when the profile itself is started: %2")
                            .arg(ent->outbound->DisplayTypeAndName(), refusal));
            return Validity::StartOnly;
        }
        if (refusal.contains("geoip.dat") || refusal.contains("geosite.dat")) {
            if (fullConfig) return Validity::Valid;
            MW_show_log(QObject::tr("%1 is left out because a geo file or category it names is missing: %2")
                            .arg(ent->outbound->DisplayTypeAndName(), refusal));
            return Validity::StartOnly;
        }
        return invalid(refusal);
    }

    ProfileChecks CheckProfiles(const QList<int> &ids, bool stopWhenUnanswered) {
        ProfileChecks checks;
        QMutex mu;
        std::atomic<bool> stopped = false;
        QThreadPool pool;
        pool.setMaxThreadCount(10);
        const bool offline = offlineValidationDepth > 0;
        for (int id : ids) {
            pool.start([&, id] {
                if (stopped) return;
                std::optional<ScopedOfflineValidation> offlineScope;
                if (offline) offlineScope.emplace();
                const auto ent = getProfile(id);
                if (ent == nullptr) return;
                const auto validity = CheckProfile(ent);
                if (validity == Validity::Valid) return;
                if (validity == Validity::Unanswered && stopWhenUnanswered) stopped = true;
                QMutexLocker lock(&mu);
                if (validity == Validity::Invalid) checks.invalid.insert(id);
                else if (validity == Validity::StartOnly) checks.startOnly.insert(id);
                else checks.unanswered.insert(id);
            });
        }
        pool.waitForDone();
        return checks;
    }
}
