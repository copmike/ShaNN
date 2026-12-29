#include "include/configs/generate.h"
#include "include/configs/generate_internal.h"
#include "include/configs/HopPath.h"
#include "include/configs/common/Protocols.h"
#include "include/configs/common/ResolverSource.h"
#include "include/configs/common/utils.h"
#include "include/configs/common/xrayStreamSetting.h"
#include "include/database/GroupsRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/entities/Profile.h"
#include "include/global/Configs.hpp"
#include "include/global/RunningProfiles.hpp"

#include <QMutex>

namespace Configs {
    using namespace gen;

    namespace gen {
        QString hopTag(const QString &prefix, int index) { return prefix + "-" + Int2String(index); }

        thread_local QSet<int> *buildProfileSink = nullptr;
        thread_local const QHash<int, std::shared_ptr<Profile>> *buildProfileOverrides = nullptr;
        thread_local GenerateEndpointCache *generateEndpointCache = nullptr;
    } // namespace gen

    namespace {
        GenerateServerless generateServerlessReason(const std::shared_ptr<Profile> &profile) {
            if (profile == nullptr || profile->outbound == nullptr) return GenerateServerless::Missing;
            if (profile->type == "direct" || profile->type == "chain" || profile->outbound->IsExtraCore() ||
                profile->outbound->IsXrayFullConfig())
                return GenerateServerless::NoServer;
            return GenerateServerless::None;
        }

        std::shared_ptr<Profile> generateEndpointApply(const std::shared_ptr<Profile> &ent) {
            auto *cache = generateEndpointCache;
            if (cache != nullptr) {
                if (const auto it = cache->profiles.constFind(ent->id); it != cache->profiles.constEnd() && it->live == ent)
                    return it->clone != nullptr ? it->clone : ent;
            }
            std::shared_ptr<Profile> clone;
            if (generateServerlessReason(ent) == GenerateServerless::None) {
                const auto &source = ent->endpoint;
                const auto resolution = ResolveEndpointSource(source);
                if (!resolution.address.isEmpty()) {
                    clone = CloneProfileWithServer(ent, resolution.address, resolution.port);
                    if (clone != nullptr) clone->id = ent->id;
                } else if (!resolution.problem.isEmpty() && cache != nullptr && !cache->loggedLists.contains(source.ipListId)) {
                    cache->loggedLists.insert(source.ipListId);
                    MW_show_log(QObject::tr("%1 dials its own address: %2").arg(ent->outbound->DisplayTypeAndName(), resolution.problem));
                }
            }
            if (cache != nullptr) cache->profiles.insert(ent->id, {ent, clone});
            return clone != nullptr ? clone : ent;
        }
    } // namespace

    namespace gen {
        std::shared_ptr<Profile> generateEndpointLive(const std::shared_ptr<Profile> &ent) {
            const auto *cache = generateEndpointCache;
            if (cache == nullptr || ent == nullptr) return ent;
            const auto it = cache->profiles.constFind(ent->id);
            return it != cache->profiles.constEnd() && it->clone == ent ? it->live : ent;
        }

        QString profileDisplayName(const std::shared_ptr<Profile> &ent) {
            return ent->outbound != nullptr ? ent->outbound->DisplayName() : ent->name;
        }

        std::shared_ptr<Profile> getProfile(int id) {
            if (buildProfileOverrides != nullptr) {
                if (const auto it = buildProfileOverrides->constFind(id); it != buildProfileOverrides->constEnd())
                    return it.value();
            }
            NoteBuildReads(id);
            auto ent = dataManager->profilesRepo->GetProfile(id);
            if (ent == nullptr) return nullptr;
            if (buildProfileSink != nullptr) buildProfileSink->insert(id);
            return generateEndpointApply(ent);
        }

        bool isXrayFullConfig(const std::shared_ptr<Profile> &profile) {
            return profile != nullptr && profile->outbound != nullptr && profile->outbound->IsXrayFullConfig();
        }

        std::shared_ptr<Profile> resolveExtraCoreProfile(const std::shared_ptr<Profile> &ent) {
            const auto path = WithGroupHops(OwnHops(ent), dataManager->groupsRepo->GetGroup(ent->gid));
            const auto hop = path.isEmpty() ? nullptr : getProfile(path.last());
            return HopKindOf(hop) == HopKind::ExtraCore ? hop : nullptr;
        }

        QString scanCloneBlocker(const std::shared_ptr<Profile> &profile) {
            switch (generateServerlessReason(profile)) {
                case GenerateServerless::Missing:
                    return QObject::tr("The profile no longer exists");
                case GenerateServerless::NoServer:
                    return QObject::tr("%1 profiles have no single server to scan").arg(profile->type);
                case GenerateServerless::None:
                    break;
            }
            return {};
        }

        std::shared_ptr<Profile> scanDeepClone(const std::shared_ptr<Profile> &base) {
            auto clone = base == nullptr ? nullptr : ProfilesRepo::CloneProfile(*base);
            if (clone == nullptr) return nullptr;
            clone->id = -1;
            clone->endpoint = {};
            return clone;
        }
    } // namespace gen

    std::shared_ptr<Profile> CloneProfileWithServer(const std::shared_ptr<Profile> &base, const QString &address, int port) {
        if (!scanCloneBlocker(base).isEmpty()) return nullptr;
        auto clone = scanDeepClone(base);
        if (clone == nullptr) return nullptr;
        ReplaceServer(*clone, address, port);
        return clone;
    }

    void ReplaceServer(Profile &profile, const QString &address, int port) {
        auto *out = profile.outbound.get();
        QString original = out->GetAddress().trimmed();
        UnwrapIPV6Host(original);

        if (!original.isEmpty() && !IsIpAddress(original) && out->HasXrayStream()) {
            if (auto stream = out->GetXrayStream(); stream != nullptr && stream->network != "xdrive") {
                if (stream->network == "ws") MoveHostHeader(stream->ws->headers, stream->ws->host);
                QString *name = nullptr;
                if (stream->security == "tls") name = &stream->TLS->serverName;
                else if (stream->security == "reality") name = &stream->reality->serverName;
                else if (stream->network == "ws") name = &stream->ws->host;
                else if (stream->network == "httpupgrade") name = &stream->httpupgrade->host;
                else if (stream->network == "xhttp") name = &stream->xhttp->host;
                else if (stream->network == "grpc") name = &stream->grpc->authority;
                if (name != nullptr && name->isEmpty()) *name = original;
            }
        } else if (!original.isEmpty() && !IsIpAddress(original)) {
            if (auto *hy = profile.Hysteria(); hy != nullptr && hy->tls != nullptr && hy->tls->serverName.isEmpty()) {
                hy->tls->serverName = original;
            }
        }

        QString host = address.trimmed();
        UnwrapIPV6Host(host);
        out->SetAddress(host);
        if (port > 0) out->SetPort(port);
    }

    QString EndpointResolution::DisplayTarget() const {
        return port > 0 ? DisplayAddress(address, port) : address;
    }

    EndpointResolution ResolveEndpointSource(const EndpointSource &) {
        return {};
    }

    QString EndpointOverrideBlocker(const std::shared_ptr<Profile> &profile) {
        switch (generateServerlessReason(profile)) {
            case GenerateServerless::Missing:
                return QObject::tr("The profile no longer exists");
            case GenerateServerless::NoServer:
                return QObject::tr("%1 profiles have no single server address to replace").arg(profile->type);
            case GenerateServerless::None:
                break;
        }
        return {};
    }

    namespace {
        QMutex generateDisplayListsMutex;
        QHash<int, EndpointResolution> generateDisplayLists;

        EndpointResolution generateDisplayEndpoint(const std::shared_ptr<Profile> &profile) {
            if (generateServerlessReason(profile) != GenerateServerless::None) return {};
            const auto &source = profile->endpoint;
            if (source.mode != EndpointSource::Mode::IpList) return {};
            return {};
        }
    } // namespace

    QString EffectiveEndpointHost(const std::shared_ptr<Profile> &profile) {
        return generateDisplayEndpoint(profile).address;
    }

    QString DisplayEffectiveAddress(const std::shared_ptr<Profile> &profile) {
        if (profile == nullptr || profile->outbound == nullptr) return {};
        if (const auto endpoint = generateDisplayEndpoint(profile); !endpoint.address.isEmpty()) {
            if (const auto clone = CloneProfileWithServer(profile, endpoint.address, endpoint.port); clone != nullptr)
                return clone->outbound->DisplayAddress();
        }
        return profile->outbound->DisplayAddress();
    }

    void InvalidateEndpointDisplayCache() {
        QMutexLocker locker(&generateDisplayListsMutex);
        generateDisplayLists.clear();
    }
}
