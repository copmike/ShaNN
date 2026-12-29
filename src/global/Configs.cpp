#include "include/global/Configs.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QStandardPaths>
#include <stdexcept>
#include <utility>
#include <include/api/RPC.h>

#include "include/database/GroupsRepo.h"
#include "include/database/MarkersRepo.h"
#include "include/database/RoutesRepo.h"


#ifdef Q_OS_LINUX
#include <include/sys/linux/LinuxCap.h>
#endif
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>

namespace Configs {
    void initDB(const std::string& dbPath) {
        dataManager = new DatabaseManager(dbPath);

        if (dataManager->groupsRepo->GetAllGroupIds().empty()) {
            auto defaultGroup = GroupsRepo::NewGroup();
            defaultGroup->name = QObject::tr("Default");
            if (!dataManager->groupsRepo->AddGroup(defaultGroup)) throw std::runtime_error("the first group could not be stored");
        }
        // The window repairs this when it lists the groups; without one (headless) imports would target no group.
        if (dataManager->groupsRepo->CurrentGroup() == nullptr) {
            if (const auto order = dataManager->groupsRepo->GetGroupsTabOrder(); !order.isEmpty()) {
                dataManager->settingsRepo->current_group = order.first();
                dataManager->settingsRepo->Save();
            }
        }
        if (dataManager->routesRepo->GetAllRouteProfileIds().empty()) {
            if (!dataManager->routesRepo->AddRouteProfile(RouteProfile::GetDefaultChain()))
                throw std::runtime_error("the first routing profile could not be stored");
        }
        if (!dataManager->routesRepo->HasRouteProfile(dataManager->settingsRepo->current_route_id)) {
            dataManager->settingsRepo->current_route_id = dataManager->routesRepo->GetAllRouteProfileIds().first();
            dataManager->settingsRepo->Save();
        }
    }

    QString FindCoreRealPath() {
#ifdef NKR_CORE_IN_PATH
        // Packaged installs may launch the core through a privilege wrapper on PATH (NixOS security wrappers).
        const auto wrapped = QStandardPaths::findExecutable("ShaNNCore");
        if (!wrapped.isEmpty()) return wrapped;
#endif
        auto path = QCoreApplication::applicationDirPath() + "/ShaNNCore";
        return path;
    }

    short isAdminCache = -1;

    bool isSetuidSet(const std::string& path) {
        Q_UNUSED(path)
        return false;
    }

    // IsAdmin 主要判断：有无权限启动 Tun
    bool IsAdmin(bool forceRenew) {
        if (isAdminCache >= 0 && !forceRenew) return isAdminCache;

        // Unknown until the core answers; caching that would pin "not elevated" for the session.
        if (API::defaultClient == nullptr || !API::defaultClient->IsConnected()) return false;
        bool ok;
        const auto info = API::defaultClient->Privileges(&ok);
        if (!ok) return false;
        SetKnownCapabilities(info);
        isAdminCache = info.privileged;
        return info.privileged;
    }

    std::optional<bool> KnownAdmin() {
        if (isAdminCache >= 0) return isAdminCache != 0;
        return std::nullopt;
    }

    void SetKnownAdmin(bool admin) {
        isAdminCache = admin ? 1 : 0;
    }

    namespace {
        std::optional<API::PrivilegeInfo> configsKnownCapabilities;
    } // namespace

    std::optional<API::PrivilegeInfo> KnownCapabilities() {
        return configsKnownCapabilities;
    }

    void SetKnownCapabilities(const API::PrivilegeInfo &info) {
        configsKnownCapabilities = info;
    }

    void RefreshStaleTunDevice(int timeoutMs) {
        // Only the device can appear later; a running core never gains CAP_NET_ADMIN.
        const auto caps = KnownCapabilities();
        if (!caps || caps->tunDevice != false) return;
        if (API::defaultClient == nullptr || !API::defaultClient->IsConnected()) return;
        bool ok = false;
        const auto info = API::defaultClient->Privileges(&ok, timeoutMs);
        if (!ok) return;
        SetKnownAdmin(info.privileged);
        SetKnownCapabilities(info);
    }

    namespace {
        QString basePathOverride;
    } // namespace

    void SetBasePath(const QString &path) {
        basePathOverride = path;
    }

    QString GetBasePath() {
        if (!basePathOverride.isEmpty()) return basePathOverride;
        if (Configs::dataManager->settingsRepo->flag_use_appdata) return QStandardPaths::writableLocation(
              QStandardPaths::AppConfigLocation);
        return QCoreApplication::applicationDirPath();
    }

    QStringList DataDirArguments() {
        const auto &settings = *Configs::dataManager->settingsRepo;
        if (!settings.flag_use_appdata) return {};
        if (settings.appdataDir.isEmpty()) return {"-appdata"};
        return {"-appdata", GetBasePath()};
    }
} // namespace Configs
