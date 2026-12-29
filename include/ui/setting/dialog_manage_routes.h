#pragma once

#include <QDialog>
#include <QMenu>
#include <QSet>

#include <atomic>

#include "include/database/SettingsValues.h"
#include "include/engine/EditLocks.h"
#include "include/global/Configs.hpp"
#include "include/ui/setting/RouteItem.h"
#include "include/ui/utils/ValidationForm.h"
#include "ui_dialog_manage_routes.h"
#include "include/database/entities/RouteProfile.h"

QT_BEGIN_NAMESPACE
namespace Ui {
    class DialogManageRoutes;
}
QT_END_NAMESPACE

class DialogManageRoutes : public QDialog {
    Q_OBJECT

public:
    explicit DialogManageRoutes(QWidget *parent = nullptr);

    ~DialogManageRoutes() override;

    // For import prompts: those servers would see every query made while the profile is in use.
    static QString DnsNote(const Configs::RouteDns& dns);

private:
    Ui::DialogManageRoutes *ui;

    Validation::Form* form = nullptr;

    Engine::EditLock settingsLock{Engine::EditTarget::Settings};
    Engine::EditLock routesLock{Engine::EditTarget::Routes};

    Configs::SettingsValues snapshot_;

    RouteItem* routeChainWidget;

    void reloadProfileItems();

    void syncRouteChecks(QListWidgetItem *changed);

    void applyImportedProfile(const std::shared_ptr<Configs::RouteProfile>& profile, bool wasOldArray);

    bool tryImportRemoteRoutesLink(const QString& text);

    void updateRemoteProfiles(const QList<std::shared_ptr<Configs::RouteProfile>>& profiles);

    // routeUpdateRunning is UI-thread only; the worker polls the run's cancel flag, which outlives the window.
    bool routeUpdateRunning = false;
    std::shared_ptr<std::atomic<bool>> routeUpdateCancel;

    QList<std::shared_ptr<Configs::RouteProfile>> chainList;

    // Saved profiles removed from the list, deleted on OK.
    QList<int> removedIds;

    // Saved profiles replaced by an edit or a remote update, saved on OK; new ones (id < 0) are saved anyway.
    QSet<int> editedIds;

    std::shared_ptr<Configs::RouteProfile> currentRoute;

    int tooltipID = 0;

    QShortcut* deleteShortcut;
public slots:
    void accept() override;

    void on_new_route_clicked();

    void on_export_route_clicked();

    void on_import_route_clicked();

    void on_clone_route_clicked();

    void on_edit_route_clicked();

    void on_delete_route_clicked();

    void on_update_route_clicked();
};
