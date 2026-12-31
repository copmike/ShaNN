#include "include/ui/mainwindow.h"
#include "NkrVersion.h"

#include <QApplication>
#include <QCryptographicHash>
#include <QDesktopServices>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QJsonArray>
#include <QJsonObject>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QThread>
#include <QUrl>
#include <array>
#include <optional>

#include "include/api/RPC.h"
#include "include/configs/generate.h"
#include "include/engine/EditLocks.h"
#include "include/engine/EngineHost.h"
#include "include/engine/Lifecycle.h"
#include "include/engine/ThreadCheck.h"
#include "include/engine/app/ExitController.h"
#include "include/engine/connection/ConnectionManager.h"
#include "include/engine/services/RouteService.h"
#include "include/engine/supervisor/CoreSupervisor.h"
#include "include/global/Configs.hpp"
#include "include/global/HTTPRequestHelper.hpp"
#include "include/global/LocalNetwork.hpp"
#include "include/global/Logger.hpp"
#include "include/sys/KillSwitch.hpp"
#include "include/sys/SystemProxy.hpp"
#include "include/ui/mainWindow/MainWindowInternal.h"

#include "include/ui/group/dialog_manage_groups.h"
#include "include/ui/setting/dialog_basic_settings.h"
#include "include/ui/setting/dialog_integration.h"
#include "include/ui/setting/dialog_manage_routes.h"
#include "include/ui/setting/dialog_preset_settings.h"
#include "include/ui/setting/dialog_process_bypass.h"
#include "include/ui/setting/dialog_vpn_settings.h"
#include "include/ui/setting/RouteItem.h"
#include "include/database/RoutesRepo.h"

void MainWindow::on_menu_basic_settings_triggered() {
    USE_DIALOG(DialogBasicSettings)
}

void MainWindow::on_menu_manage_groups_triggered() {
    USE_DIALOG(DialogManageGroups)
}

void MainWindow::on_menu_routing_settings_triggered() {
    if (dialog_is_using) return;
    setDialogInUse(true);
    auto dialog = new DialogManageRoutes(this);
    connect(dialog, &QDialog::finished, this, [=,this] {
        dialog->deleteLater();
        setDialogInUse(false);
    });
    dialog->show();
}

void MainWindow::on_menu_process_bypass_triggered() {
    if (dialog_is_using) return;
    setDialogInUse(true);
    auto dialog = new DialogProcessBypass(this);
    connect(dialog, &QDialog::finished, this, [=,this] {
        dialog->deleteLater();
        setDialogInUse(false);
    });
    dialog->show();
}

void MainWindow::openRouteProfileEditor(int routeId) {
    // Also keeps the routing dialog from saving its stale copy over this edit.
    if (dialog_is_using) return;
    const auto profile = Configs::dataManager->routesRepo->GetRouteProfile(routeId);
    if (profile == nullptr) return;
    setDialogInUse(true);

    const auto onSaved = [](const std::shared_ptr<Configs::RouteProfile>& chain) {
        if (const auto error = Engine::RouteService::Save(chain))
            MessageBoxWarning(software_name, SaveRefusalText(*error, QObject::tr("The routing profile no longer exists.")));
    };
    auto* editor = new RouteItem(this, profile);
    connect(editor, &RouteItem::settingsChanged, this, onSaved);
    // The API must not edit what this editor saves back on OK.
    auto routeLock = std::make_shared<Engine::EditLock>(Engine::EditTarget::Routes, routeId);
    connect(editor, &QDialog::finished, this, [this, editor, routeLock]() mutable {
        routeLock.reset();
        editor->deleteLater();
        setDialogInUse(false);
    });
    editor->setWindowModality(Qt::ApplicationModal);
    editor->show();
}

void MainWindow::on_menu_vpn_settings_triggered() {
    USE_DIALOG(DialogVPNSettings)
}

void MainWindow::on_menu_preset_settings_triggered() {
    USE_DIALOG(DialogPresetSettings)
}

void MainWindow::on_menu_integration_settings_triggered() {
    if (dialog_is_using) return;
    setDialogInUse(true);
    auto dialog = new DialogIntegration(this, getActionsForShortcut());
    connect(dialog, &QDialog::finished, this, [=,this]
    {
        dialog->deleteLater();
        setDialogInUse(false);
    });
    dialog->show();
}

void MainWindow::saveWindowState() {
    auto* settings = Configs::dataManager->settingsRepo.get();

    settings->mainWindowGeometry = this->saveGeometry().toBase64(QByteArray::Base64Encoding);
    if (!isMaximized()) {
        auto news = QString("%1x%2").arg(size().width()).arg(size().height());
        if (settings->mw_size != news) settings->mw_size = news;
    }
    settings->splitter_state = ui->splitter->saveState().toBase64();
}

void MainWindow::saveColumnWidths() {
    const auto group = std::exchange(m_columnWidthGroup, nullptr);
    if (group == nullptr) return;
    m_columnWidthSave->stop();
    Configs::dataManager->groupsRepo->SaveView(group);
}

void MainWindow::on_commitDataRequest() {
    saveWindowState();
    saveColumnWidths();
    exitController()->persistSessionState();
}

void MainWindow::on_menu_exit_triggered() {
    // A teardown already running quits on its own; a second request would cut its nested waits short.
    if (Configs::dataManager->settingsRepo->prepare_exit || exitController()->exitInProgress()) return;
    exitController()->setExitInProgress(true);
    // A request made during the teardown below may overwrite exit_reason.
    const auto reason = exit_reason;
    const bool unattended = m_exitUnattended;
    const bool restart = reason == ExitReason::Restart;
    const auto program = QApplication::applicationFilePath();
    QStringList arguments;
    if (restart) {
        arguments = LaunchArgs_WithoutPayload(Configs::dataManager->settingsRepo->argv);
        if (arguments.length() > 0) {
            arguments.removeFirst();
            arguments.removeAll("-tray");
            arguments.removeAll("-flag_restart_tun_on");
        }
        if (unattended && m_exitKeepTray) arguments << "-tray";
    }

    Engine::host()->shutdown(!unattended);
    if (restart) {
        QDir::setCurrent(QApplication::applicationDirPath());
        // Until this process exits it holds the data dir lock and still answers on the instance socket.
        arguments << QString("-wait_pid=%1").arg(QCoreApplication::applicationPid());
        QProcess::startDetached(program, arguments);
    }
    QCoreApplication::quit();
}

void MainWindow::request_unattended_exit(ExitReason reason) {
    if (Configs::dataManager->settingsRepo->prepare_exit || exitController()->exitInProgress()) return;
    m_exitUnattended = true;
    m_exitKeepTray = isHidden();
    exit_reason = reason;
    on_menu_exit_triggered();
}

void MainWindow::toggle_system_proxy() {
    auto currentState = Configs::dataManager->settingsRepo->spmode_system_proxy;
    if (currentState) {
        connection()->setSystemProxy(false);
    } else {
        connection()->setSystemProxy(true);
    }
}

void MainWindow::toggle_tun() {
    const auto state = connection()->connectionState();
    if (state == ConnectionState::Connecting || state == ConnectionState::Stopping) return;
    connection()->setTun(!Configs::dataManager->settingsRepo->spmode_vpn);
}

bool MainWindow::StopVPNProcess() {
    supervisor()->killForPrivilegeChange();
    return true;
}

void MainWindow::show_startstop_menu() {
    const bool running = runningSnapshot() != nullptr;
    const bool killSwitch = Configs::dataManager->settingsRepo->kill_switch;
    if (!running && !killSwitch) return;
    QMenu menu(this);
    if (running) menu.addAction(ui->actionGo_to_Running_Profile);
    if (running && killSwitch) menu.addSeparator();
    if (killSwitch) connect(menu.addAction(tr("Disable kill switch")), &QAction::triggered, this, [this] { confirm_disable_kill_switch(); });
    auto *button = ui->toolButton_startstop;
    menu.exec(button->mapToGlobal(QPoint(0, button->height())));
}

void MainWindow::confirm_disable_kill_switch() {
    auto *box = new QMessageBox(QMessageBox::Warning, tr("Disable kill switch"),
                                tr("Turn off the kill switch? Traffic that does not go through Throne will no longer be blocked."),
                                QMessageBox::NoButton, this);
    box->setAttribute(Qt::WA_DeleteOnClose);
    auto *disable = box->addButton(tr("Disable kill switch"), QMessageBox::DestructiveRole);
    auto *cancel = box->addButton(QMessageBox::Cancel);
    // Cancel is the default, so a stray Enter cannot complete the two-step disable.
    box->setDefaultButton(cancel);
    box->setEscapeButton(cancel);
    connect(box, &QMessageBox::finished, this, [this, box, disable] {
        if (box->clickedButton() == disable) connection()->disableKillSwitch();
    });
    box->open();
}

namespace {

// [END]
} // namespace
