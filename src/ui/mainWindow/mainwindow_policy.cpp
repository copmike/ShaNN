#include "include/ui/mainwindow.h"

#include <QMessageBox>
#include <QPushButton>

#include <memory>
#include <utility>

#include "include/engine/app/ExitController.h"
#include "include/engine/connection/ConnectionManager.h"
#include "include/global/Logger.hpp"
#include "include/sys/KillSwitch.hpp"
#include "include/ui/utils/RestartPrompt.h"

#ifdef Q_OS_LINUX
#include <QProcess>
#include "include/sys/linux/LinuxCap.h"
#endif

namespace {
    using PolicyBoxes = QHash<QString, QPointer<QMessageBox>>;

    // A closed box lingers until its deferred delete, so only a visible one counts as open.
    QMessageBox *policyOpenBox(const PolicyBoxes &boxes, const char *method) {
        const auto box = boxes.value(QString::fromLatin1(method));
        return box && box->isVisible() ? box.data() : nullptr;
    }

    void policyNotice(PolicyBoxes &boxes, const char *method, QWidget *parent, QMessageBox::Icon icon, const QString &title,
                      const QString &text) {
        if (auto *open = policyOpenBox(boxes, method)) {
            if (open->icon() != icon) open->setIcon(icon);
            if (open->windowTitle() != title) open->setWindowTitle(title);
            if (open->text() != text) open->setText(text);
            return;
        }
        auto *box = new QMessageBox(icon, title, text, QMessageBox::Ok, parent);
        box->setAttribute(Qt::WA_DeleteOnClose);
        boxes.insert(QString::fromLatin1(method), box);
        box->open();
    }

    // answered runs exactly once: true when accept was clicked, false however else the box goes away.
    void policyAsk(PolicyBoxes &boxes, const char *method, QMessageBox *box, const QAbstractButton *accept,
                   std::function<void(bool)> answered) {
        const auto pending = std::make_shared<std::function<void(bool)>>(std::move(answered));
        const auto answer = [pending](bool value) {
            if (const auto callback = std::exchange(*pending, {})) callback(value);
        };
        QObject::connect(box, &QMessageBox::finished, box, [box, accept, answer] { answer(box->clickedButton() == accept); });
        // A box deleted with its parent never emits finished.
        QObject::connect(box, &QObject::destroyed, [answer] { answer(false); });
        box->setAttribute(Qt::WA_DeleteOnClose);
        boxes.insert(QString::fromLatin1(method), box);
        box->open();
    }

    // For a window that can close by itself: a message over it is its child, but may live on its caller's stack.
    void policyDeleteAfterMessages(QDialog *dialog) {
        if (auto *message = dialog->findChild<QDialog *>(Qt::FindDirectChildrenOnly)) {
            QObject::connect(message, &QObject::destroyed, dialog, [dialog] { policyDeleteAfterMessages(dialog); }, Qt::QueuedConnection);
        } else {
            dialog->deleteLater();
        }
    }
} // namespace

void MainWindow::geoAssetMissingCategory(const QString &contextName, const QString &needed, const QString &whichFile) {
    policyNotice(m_policyBoxes, __func__, this, QMessageBox::Warning,
        tr("Geo asset missing category"),
        tr("The Xray config \"%1\" needs \"%2\", but the installed %3 does "
           "not contain it.\n\n"
           "Re-downloading from the same source will not fix this — the data "
           "file does not include that category. Set the GeoIP/GeoSite asset "
           "URL in Settings to a source that provides \"%2\", then delete %3 "
           "from the app folder and download it again.")
            .arg(contextName, needed, whichFile));
}

void MainWindow::confirmGeoAssetDownload(const QString &contextName, std::function<void(bool download)> answered) {
    if (policyOpenBox(m_policyBoxes, __func__) != nullptr) {
        answered(false);
        return;
    }
    auto *box = new QMessageBox(QMessageBox::Question, tr("Geo asset files required"),
            tr("The Xray config \"%1\" uses geoip/geosite routing rules, but the "
               "required data files (geoip.dat / geosite.dat) are not installed.\n\n"
               "Download them now?").arg(contextName),
            QMessageBox::Yes | QMessageBox::No, this);
    policyAsk(m_policyBoxes, __func__, box, box->button(QMessageBox::Yes), std::move(answered));
}

void MainWindow::geoAssetDownloadFinished(const QString &error) {
    if (!error.isEmpty()) {
        policyNotice(m_policyBoxes, __func__, this, QMessageBox::Warning, tr("Geo asset download failed"), error);
    } else {
        policyNotice(m_policyBoxes, __func__, this, QMessageBox::Information, tr("Geo assets installed"),
            tr("Geo assets were downloaded successfully.\n\n"
               "Please try again."));
    }
}

void MainWindow::killSwitchProblem() {
    auto *killSwitch = Sys::KillSwitch::instance();
    if (killSwitch->state() != Sys::KillSwitch::State::Failed) return;
    const bool privilege = killSwitch->failedForPrivileges();
    const bool identity = killSwitch->failedForIdentity();
    if (m_killSwitchDialog) {
        if (m_killSwitchDialog->property("privilege").toBool() == privilege && m_killSwitchDialog->property("identity").toBool() == identity) {
            m_killSwitchDialog->setText(killSwitch->failureText());
            return;
        }
        m_killSwitchDialog->close();
    }

    auto *box = new QMessageBox(QMessageBox::Warning, identity ? tr("Kill switch is blocking traffic") : tr("Kill switch is not active"),
                                killSwitch->failureText(), QMessageBox::NoButton, this);
    box->setTextFormat(Qt::PlainText);
    box->setAttribute(Qt::WA_DeleteOnClose);
    box->setProperty("privilege", privilege);
    box->setProperty("identity", identity);
    // The guard still blocks and the core cannot join its group: neither a retry nor more privileges changes that.
    QPushButton *fix = nullptr;
    if (!identity) {
        fix = box->addButton(!privilege ? tr("Retry") : tr("Grant privileges"), QMessageBox::AcceptRole);
    }
    auto *disable = box->addButton(tr("Disable kill switch"), QMessageBox::DestructiveRole);
    auto *cancel = box->addButton(QMessageBox::Cancel);
    box->setDefaultButton(fix != nullptr ? fix : cancel);
    box->setEscapeButton(cancel);
    m_killSwitchDialog = box;

    // Custom-button result codes changed in Qt 6.5, so only the clicked button pointer is trusted.
    connect(box, &QMessageBox::finished, this, [this, box, fix, disable, privilege] {
        const auto *clicked = box->clickedButton();
        if (m_killSwitchDialog == box) m_killSwitchDialog = nullptr;
        if (clicked == disable) {
            connection()->disableKillSwitch();
            return;
        }
        if (fix == nullptr || clicked != fix) return;
        if (!privilege) {
            Sys::KillSwitch::instance()->apply();
            return;
        }
        // Otherwise the core restarts once it is privileged, and onCoreStarted retries.
        if (connection()->ensureTunPrivileges(true, true)) Sys::KillSwitch::instance()->apply();
    });
    box->open();
}

void MainWindow::killSwitchProblemResolved() {
    if (m_killSwitchDialog) m_killSwitchDialog->close();
}

void MainWindow::extraCoreNotPermitted() {
    ShowPassiveWarning(tr("Kill switch"),
                       tr("The kill switch could not be updated to allow this profile's extra core, so the profile was not started. See the log for details."));
}

void MainWindow::startFailed(const StartRequest &, StartOutcome, const QString &title, const QString &error) {
    policyNotice(m_policyBoxes, __func__, this, QMessageBox::Warning, title, error);
}

void MainWindow::offerCoreReset(const QString &error, std::function<void(bool reset)> answered) {
    if (policyOpenBox(m_policyBoxes, __func__) != nullptr) {
        answered(false);
        return;
    }
    auto *msg = new QMessageBox(
        QMessageBox::Information,
        tr("Tun device misbehaving"),
        tr("If you have trouble starting VPN, you can force reset Core process here and then try starting the profile again. The error is %1").arg(error),
        QMessageBox::NoButton,
        this
    );
    auto reset = msg->addButton(tr("Reset"), QMessageBox::ActionRole);
    auto cancel = msg->addButton(tr("Cancel"), QMessageBox::ActionRole);

    msg->setDefaultButton(cancel);
    msg->setEscapeButton(cancel);

    policyAsk(m_policyBoxes, __func__, msg, reset, std::move(answered));
}

Engine::SlowOperation MainWindow::slowOperation(Engine::SlowOperationKind, int delayMs) {
    const QPointer<RestartPrompt> restartPrompt =
        new RestartPrompt(this, tr("If there is no response for a long time, it is recommended to restart the software."), delayMs);
    return Engine::SlowOperation([restartPrompt] { if (restartPrompt) restartPrompt->dismiss(); });
}

bool MainWindow::requestCorePrivileges(bool confirmed) {
#ifdef NKR_ELEVATION_HINT
    MessageBoxWarning(software_name, tr("This installation cannot grant the core privileges by itself.") + "\n\n" + NKR_ELEVATION_HINT);
    return false;
#endif
#ifdef Q_OS_LINUX
    if (!Linux_HavePkexec()) {
        MessageBoxWarning(software_name, "Please install \"pkexec\" (polkit) first.");
        return false;
    }
    if (confirmed || QMessageBox::warning(GetMessageBoxParent(), software_name, tr("Please give the core root privileges"),
                                          QMessageBox::Yes | QMessageBox::No) == QMessageBox::Yes) {
        runOnNewThread([=,this]
        {
            const QString corePath = Configs::FindCoreRealPath();
            const QString chownExec = Linux_FindCapProgsExec("chown");
            const QString chmodExec = Linux_FindCapProgsExec("chmod");
            const int ret = QProcess::execute(
                "pkexec",
                {"sh", "-c", "\"$1\" root:root \"$3\" && \"$2\" u+s \"$3\"", "_", chownExec, chmodExec, corePath});
            if (ret == 0) {
                StopVPNProcess();
            } else {
                MW_show_log(QString("Failed to grant root privileges to %1 (code %2)").arg(corePath).arg(ret));
            }
        });
        return false;
    }
#endif
    return false;
}

void MainWindow::systemProxyNeedsMixedInbound() {
    policyNotice(m_policyBoxes, __func__, this, QMessageBox::Warning, "Invalid Operation",
                 "Cannot set system proxy when mixed inbound is disabled.");
}

void MainWindow::settingsNeedTunRestart() {
    MessageBoxWarning(tr("Tun Settings changed"), tr("Restart Tun to take effect."));
}

bool MainWindow::confirmRestartProgram() {
    return QMessageBox::warning(GetMessageBoxParent(), tr("Settings changed"), tr("Restart the program to take effect."), QMessageBox::Yes | QMessageBox::No) == QMessageBox::Yes;
}

void MainWindow::testSessionBusy(const QString &text) {
    MessageBoxWarning(software_name, text);
}

void MainWindow::exitProgram(ExitReason reason, bool unattended) {
    if (unattended) {
        request_unattended_exit(reason);
        return;
    }
    exit_reason = reason;
    on_menu_exit_triggered();
}
