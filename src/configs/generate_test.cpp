#include "include/configs/generate.h"
#include "include/configs/generate_internal.h"
#include "include/api/RPC.h"
#include "include/configs/HopPath.h"
#include "include/configs/common/xrayStreamSetting.h"
#include "include/database/GroupsRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/SettingsRepo.h"
#include "include/database/entities/Profile.h"
#include "include/global/Configs.hpp"
#include "include/global/RunningProfiles.hpp"

#include <QJsonArray>
#include <QJsonObject>
#include <QScopeGuard>
#include <QSet>

namespace Configs {
    using namespace gen;

    namespace {
        const char *untestableProfile(const std::shared_ptr<Profile> &profile) {
            if (profile->outbound != nullptr && profile->outbound->IsExtraCore())
                return "Skipping extra-core conf";
            if (profile->type == "chain") {
                if (const auto *chain = profile->Chain(); chain != nullptr) {
                    for (int hopID : chain->list) {
                        auto hopEnt = getProfile(hopID);
                        if (hopEnt != nullptr && hopEnt->outbound != nullptr &&
                            (hopEnt->outbound->IsExtraCore() || hopEnt->outbound->IsXrayFullConfig()))
                            return "Skipping chain with terminal (extra-core or Xray full config) hop (cannot test)";
                    }
                }
            }
            return nullptr;
        }

        constexpr int kScanSyntheticIdBase = -1000000;
        constexpr int kChainStepSyntheticIdBase = -2000000;

        QString scanBaseBlocker(const std::shared_ptr<Profile> &base) {
            if (base == nullptr || base->outbound == nullptr) return QObject::tr("The profile no longer exists");
            return scanCloneBlocker(base);
        }

        struct TestBuildOptions {
            QString chainPrefix = tags::testChainPrefix;
            bool validate = true;
            bool groupHops = true;
            TestBuildRun *run = nullptr;
        };

        class ScopedProfileOverrides {
        public:
            explicit ScopedProfileOverrides(const QHash<int, std::shared_ptr<Profile>> *overrides)
                : previous_(buildProfileOverrides) {
                buildProfileOverrides = overrides;
            }
            ~ScopedProfileOverrides() { buildProfileOverrides = previous_; }
            ScopedProfileOverrides(const ScopedProfileOverrides &) = delete;
            ScopedProfileOverrides &operator=(const ScopedProfileOverrides &) = delete;

        private:
            const QHash<int, std::shared_ptr<Profile>> *previous_;
        };

        QString untestableGroup(const Group &group) {
            if (auto problem = GroupProxyProblem(group, getProfile); !problem.isEmpty()) return problem;
            for (const int id : {group.front_proxy_id, group.landing_proxy_id}) {
                if (id < 0) continue;
                const auto proxy = getProfile(id);
                if (HopKindOf(proxy) == HopKind::ExtraCore || HopKindOf(proxy) == HopKind::XrayFullConfig)
                    return QObject::tr("Chains with an extra-core or custom config hop cannot be tested");
                if (const auto validity = CheckProfile(proxy); validity == Validity::Invalid || validity == Validity::StartOnly)
                    return QObject::tr("The group's front or landing proxy is not valid; the log has the details");
            }
            return {};
        }

        std::shared_ptr<BuildTestConfigResult> buildTestConfigImpl(const QList<std::shared_ptr<Profile>> &profiles,
                                                                   const TestBuildOptions &options) {
            auto res = std::make_shared<BuildTestConfigResult>();
            const GenerateEndpointScope endpointScope;

            BuildContext ctx;
            ctx.purpose = BuildPurpose::Test;
            const ScopedBuildRoute routeScope(dataManager->settingsRepo->current_route_id);
            ctx.dns = RouteDns::Current(&ctx.routeOwnsDns);

            buildLogSection(ctx);
            int suffix = 1;

            TestBuildRun ownRun;
            auto &run = options.run != nullptr ? *options.run : ownRun;
            const auto logSkipped = [](const QString &name, const QString &reason) {
                MW_show_log(QObject::tr("Skipped testing %1: %2").arg(name, reason));
            };

            for (const auto &item : profiles) {
                if (run.stopped && run.stopped()) break;
                if (const auto *reason = untestableProfile(item); reason != nullptr) {
                    MW_show_log(reason);
                    continue;
                }
                const auto ownHops = OwnHops(item);
                if (ownHops.isEmpty()) {
                    logSkipped(item->outbound->DisplayTypeAndName(), QObject::tr("The chain has no hops"));
                    continue;
                }
                const auto validity = options.validate ? CheckProfile(item) : Validity::Valid;
                if (validity == Validity::Unanswered) {
                    const auto unreachable = QObject::tr("The profile could not be checked: core unreachable");
                    if (!API::defaultClient->IsConnected()) {
                        res->error = unreachable;
                        return res;
                    }
                    logSkipped(item->outbound->DisplayTypeAndName(), unreachable);
                    continue;
                }
                if (validity == Validity::Invalid) {
                    MW_show_log("Skipping invalid config: " + item->outbound->name);
                    res->rejected.insert(item->id);
                    continue;
                }
                if (validity == Validity::StartOnly) continue;

                if (isXrayFullConfig(item)) {
                    auto obj = QString2QJsonObject(item->Custom()->config);
                    obj["inbounds"] = QJsonArray();
                    UpgradeXrayConfig(obj);
                    res->fullConfigs[item->id] = QJsonObject2QString(obj, true);
                    continue;
                }

                ChainBuildRequest request;
                request.hopIDs = ownHops;
                if (options.groupHops) {
                    const auto group = dataManager->groupsRepo->GetGroup(item->gid);
                    if (group == nullptr) {
                        res->error = "Null group on profile, data is corrupted";
                        return res;
                    }
                    if (!run.usableGroups.contains(group->id)) {
                        const auto problem = untestableGroup(*group);
                        if (!problem.isEmpty()) logSkipped(group->name, problem);
                        run.usableGroups.insert(group->id, problem.isEmpty());
                    }
                    if (!run.usableGroups.value(group->id)) continue;
                    request.hopIDs = WithGroupHops(ownHops, group);
                }
                request.prefix = hopTag(options.chainPrefix, suffix++);
                const auto out = buildOutboundChain(ctx, request);
                if (!out.error.isEmpty()) {
                    if (!options.validate) {
                        res->error = out.error;
                        return res;
                    }
                    const auto problem = GroupPathProblem(item, getProfile);
                    logSkipped(item->outbound->DisplayTypeAndName(), problem.isEmpty() ? out.error : problem);
                    res->rejected.insert(item->id);
                    continue;
                }
                for (const auto &ob : out.outbounds) ctx.outbounds.append(ob);
                res->outboundTags << out.ingressTag;
                res->tag2entID.insert(out.ingressTag, item->id);
            }

            buildDNSSection(ctx);
            ctx.outbounds.append(QJsonObject{{"tag", tags::direct}, {"protocol", "freedom"}});
            ctx.result->coreConfig["outbounds"] = ctx.outbounds;
            ctx.result->coreConfig["routing"] = QJsonObject{{"domainStrategy", QStringLiteral("AsIs")}};
            res->coreConfig = ctx.result->coreConfig;
            res->xrayDnsStrategy = getXrayOutboundDomainStrategy();
            return res;
        }
    } // namespace

    std::shared_ptr<BuildTestConfigResult> BuildTestConfig(const QList<std::shared_ptr<Profile>> &profiles, TestBuildRun *run) {
        return buildTestConfigImpl(profiles, {.run = run});
    }

    QString ValidateScanBase(const std::shared_ptr<Profile> &base) {
        if (auto blocker = scanBaseBlocker(base); !blocker.isEmpty()) return blocker;
        auto clone = scanDeepClone(base);
        if (clone == nullptr) return QObject::tr("The profile could not be copied for the scan");
        clone->id = kScanSyntheticIdBase;
        const QHash<int, std::shared_ptr<Profile>> overrides{{clone->id, clone}};
        const ScopedProfileOverrides scoped(&overrides);
        switch (CheckProfile(clone)) {
            case Validity::Valid: return {};
            case Validity::Unanswered: return QObject::tr("The profile could not be checked: core unreachable");
            case Validity::Invalid:
            case Validity::StartOnly: break;
        }
        return QObject::tr("The profile is not valid; the log has the details");
    }

    ScanTestBuild BuildScanTestConfig(const std::shared_ptr<Profile> &base, const QList<ScanTestTarget> &targets) {
        const GenerateEndpointScope endpointScope;
        ScanTestBuild out;
        if (auto blocker = scanBaseBlocker(base); !blocker.isEmpty()) {
            out.error = blocker;
            return out;
        }

        QHash<int, std::shared_ptr<Profile>> overrides;
        QHash<int, int> synth2target;
        QList<std::shared_ptr<Profile>> items;
        int nextId = kScanSyntheticIdBase;
        for (int i = 0; i < targets.size(); ++i) {
            const auto &target = targets[i];
            auto item = CloneProfileWithServer(base, target.address, target.port);
            if (item == nullptr) {
                out.unsupported << i;
                continue;
            }
            item->id = nextId--;
            overrides.insert(item->id, item);
            synth2target.insert(item->id, i);
            items << item;
        }
        if (items.isEmpty()) {
            if (!targets.isEmpty()) out.error = QObject::tr("The profile cannot be pointed at the scanned addresses");
            return out;
        }

        {
            const ScopedProfileOverrides scoped(&overrides);
            out.build = buildTestConfigImpl(items, {.chainPrefix = QStringLiteral("scan"), .validate = false, .groupHops = false});
        }
        if (!out.build->error.isEmpty()) {
            out.error = out.build->error;
            return out;
        }
        for (auto it = out.build->tag2entID.cbegin(); it != out.build->tag2entID.cend(); ++it)
            out.tag2target.insert(it.key(), synth2target.value(it.value(), -1));
        return out;
    }

    ChainStepTestBuild BuildChainStepTestConfig(const QList<int> &hops, int gid) {
        const GenerateEndpointScope endpointScope;
        ChainStepTestBuild out;
        if (hops.isEmpty()) {
            out.error = QObject::tr("The chain has no hops");
            return out;
        }
        int front = -1;
        int landing = -1;
        const auto group = dataManager->groupsRepo->GetGroup(gid);
        if (group != nullptr) {
            if (out.error = untestableGroup(*group); !out.error.isEmpty()) return out;
            front = group->front_proxy_id;
            landing = group->landing_proxy_id;
        }
        QList<int> involved = hops;
        if (front >= 0) involved << front;
        for (const int id : involved) {
            const auto hop = getProfile(id);
            if (hop == nullptr || hop->outbound == nullptr) {
                out.error = QObject::tr("A hop of the chain no longer exists");
                return out;
            }
            if (hop->outbound->IsExtraCore() || hop->outbound->IsXrayFullConfig()) {
                out.error = QObject::tr("Chains with an extra-core or custom config hop cannot be tested");
                return out;
            }
        }

        const auto checks = CheckProfiles(QSet<int>(hops.cbegin(), hops.cend()).values(), true);
        if (!checks.unanswered.isEmpty()) {
            out.error = QObject::tr("The profile could not be checked: core unreachable");
            return out;
        }
        for (int i = 0; i < hops.size(); ++i) {
            if (checks.invalid.contains(hops[i]) || checks.startOnly.contains(hops[i])) out.invalidHops << i;
        }

        QHash<int, std::shared_ptr<Profile>> overrides;
        QHash<int, ChainStepProbe> synth2probe;
        QList<std::shared_ptr<Profile>> items;
        int nextId = kChainStepSyntheticIdBase;
        const auto addProbe = [&](QList<int> list, const ChainStepProbe &probe) {
            if (front >= 0 && !list.startsWith(front)) list.prepend(front);
            auto item = ProfilesRepo::NewProfile("chain");
            if (item == nullptr || item->Chain() == nullptr) return;
            item->Chain()->list = list;
            item->gid = gid;
            item->id = nextId--;
            overrides.insert(item->id, item);
            synth2probe.insert(item->id, probe);
            items << item;
        };
        bool pathValid = true;
        for (int i = 0; i < hops.size(); ++i) {
            if (out.invalidHops.contains(i)) {
                pathValid = false;
                continue;
            }
            if (i > 0) addProbe({hops[i]}, {i, true});
            if (pathValid) addProbe(hops.mid(0, i + 1), {i, false});
        }
        if (landing >= 0 && !hops.endsWith(landing)) {
            out.hasLanding = true;
            addProbe({landing}, {static_cast<int>(hops.size()), true});
            if (pathValid) addProbe(QList<int>(hops) << landing, {static_cast<int>(hops.size()), false});
        }
        if (items.isEmpty()) return out;

        {
            const ScopedProfileOverrides scoped(&overrides);
            out.build = buildTestConfigImpl(items, {.chainPrefix = QStringLiteral("step"), .validate = false, .groupHops = false});
        }
        if (!out.build->error.isEmpty()) {
            const QList<int> own(hops.crbegin(), hops.crend());
            if (const auto top = getProfile(hops.first()); top != nullptr && group != nullptr)
                out.error = GroupHopsProblem(top->outbound->DisplayName(), own, WithGroupHops(own, group), *group, getProfile);
            if (out.error.isEmpty()) out.error = out.build->error;
            return out;
        }
        for (auto it = out.build->tag2entID.cbegin(); it != out.build->tag2entID.cend(); ++it)
            out.tag2probe.insert(it.key(), synth2probe.value(it.value()));
        return out;
    }
}
