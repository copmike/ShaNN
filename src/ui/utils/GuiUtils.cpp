#include "include/ui/utils/GuiUtils.hpp"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QCoreApplication>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDevice>
#include <QMessageBox>
#include <QPushButton>
#include <QSaveFile>
#include <QScreen>
#include <QSet>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>

#include "include/database/DatabaseManager.h"
#include "include/database/GroupsRepo.h"
#include "include/engine/EngineHost.h"
#include "include/engine/EngineTr.h"
#include "include/engine/Lifecycle.h"
#include "include/engine/connection/ConnectionManager.h"
#include "include/engine/services/GroupService.h"
#include "include/global/Utils.hpp"
#include "include/ui/widget/json/JsonCodeEdit.h"

void DeleteGroupInteractive(QWidget *parent, std::shared_ptr<Configs::Group> group) {
    const auto title = MainWindowTr::tr("Delete group");
    const auto allowed = [&] {
        const auto refusal = Engine::GroupService::CheckDelete(group->id);
        if (refusal) MessageBoxWarning(title, GroupDeleteRefusalText(*refusal));
        return !refusal;
    };
    // The box has to end before the stop: closing parent in the stop's event loop would delete a box still on the stack.
    const auto confirmed = [&] {
        QMessageBox box(QMessageBox::Question, MainWindowTr::tr("Confirmation"),
                        MainWindowTr::tr("Remove %1?").arg(group->name) + HopReferenceWarning(group->Profiles(), group->id),
                        QMessageBox::Yes | QMessageBox::No, parent);
        // The name can come from a server: AutoText would render a tag-like one as HTML.
        box.setTextFormat(Qt::PlainText);
        return box.exec() == QMessageBox::Yes;
    };
    // Checked again before the stop, so a delete refused by now leaves the running profile alone.
    if (!allowed() || !confirmed() || !allowed()) return;
    const auto members = group->Profiles();
    // The running one also while it stops, so that it is gone before its group.
    const auto held = Engine::Lifecycle::HeldProfileIds() << Engine::Lifecycle::RunningProfileId();
    if (std::any_of(held.cbegin(), held.cend(), [&members](int id) { return members.contains(id); }))
        Engine::Lifecycle::StopRunningProfile(false, true, false, true, members);
    if (const auto refusal = Engine::GroupService::Delete(group->id)) MessageBoxWarning(title, GroupDeleteRefusalText(*refusal));
}

QString ImportTargetRefusalText(const Engine::ServiceError &error) {
    if (error.code == QLatin1String("group_archived")) return QObject::tr("This group is archived. Select another group, then import again.");
    if (error.code == QLatin1String("not_found")) return QObject::tr("This group no longer exists.");
    return error.message;
}

QString SettingsApplyErrorText(const Engine::ServiceError &error) {
    if (error.code == QLatin1String("port_conflict"))
        return QObject::tr("Two of these settings would use the same port. Choose a different port, then try again.");
    if (error.code == QLatin1String("exiting")) return QObject::tr("Throne is shutting down, so the settings were not saved.");
    return error.message;
}

QString HopReferenceWarning(const QList<int> &profileIds, int deletedGroup) {
    const auto refs = Configs::dataManager->groupsRepo->HopReferences(QSet<int>(profileIds.cbegin(), profileIds.cend()), deletedGroup);
    if (refs.isEmpty()) return {};
    constexpr qsizetype shown = 5;
    QString text = QStringLiteral("\n\n") + QObject::tr("These groups use a profile being deleted as their front or landing proxy. It will be removed from them, so they will connect without it:");
    for (qsizetype i = 0; i < std::min(refs.size(), shown); ++i) {
        const auto &ref = refs[i];
        text += QLatin1Char('\n') + (ref.role == Configs::HopRole::Front ? QObject::tr("%1 (front proxy)") : QObject::tr("%1 (landing proxy)")).arg(ref.groupName);
    }
    if (refs.size() > shown) text += QLatin1Char('\n') + QCoreApplication::translate("Validation", "…and %n more", nullptr, static_cast<int>(refs.size() - shown));
    return text;
}

void InspectLastXrayConfig(QWidget *parent) {
    auto *engine = Engine::host();
    const QJsonObject config = engine != nullptr ? engine->connection()->lastCoreConfig() : QJsonObject{};
    if (config.isEmpty()) {
        MessageBoxInfo(QObject::tr("Inspect Xray Config"),
                       QObject::tr("No Xray config has been sent to the core yet. Start a profile first, or use Profile → Share → Export config to preview one."));
        return;
    }
    const QString profileName = engine->connection()->lastCoreConfigName();
    const bool isRunning = engine->connection()->runningSnapshot() != nullptr;
    const QString jsonText = QJsonObject2QString(config, false);

    QDialog dialog(parent);
    const QString title = isRunning
        ? (profileName.isEmpty() ? QObject::tr("Xray Config (Running)") : QObject::tr("Xray Config — %1 (Running)").arg(profileName))
        : (profileName.isEmpty() ? QObject::tr("Xray Config (Last Sent)") : QObject::tr("Xray Config — %1 (Last Sent)").arg(profileName));
    dialog.setWindowTitle(title);

    auto *layout = new QVBoxLayout(&dialog);
    auto *view = new JsonEdit::JsonCodeEdit(&dialog);
    view->setReadOnly(true);
    view->setPlainText(jsonText);
    layout->addWidget(view, 1);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
    const QString copyText = QObject::tr("Copy");
    const QString copiedText = QObject::tr("Copied");
    auto *copy = buttons->addButton(copyText, QDialogButtonBox::ActionRole);
    auto *openExternal = buttons->addButton(QObject::tr("Open in external editor"), QDialogButtonBox::ActionRole);
    buttons->button(QDialogButtonBox::Close)->setDefault(true);
    layout->addWidget(buttons);

    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    QObject::connect(copy, &QPushButton::clicked, &dialog, [view, copy, copyText, copiedText] {
        QApplication::clipboard()->setText(view->toPlainText());
        copy->setText(copiedText);
        QTimer::singleShot(1500, copy, [copy, copyText] { copy->setText(copyText); });
    });
    QObject::connect(openExternal, &QPushButton::clicked, &dialog, [jsonText] {
        const QString path = QDir::temp().filePath(QStringLiteral("shann-xray-config.json"));
        QSaveFile out(path);
        const QByteArray bytes = jsonText.toUtf8();
        const bool ok = out.open(QIODevice::WriteOnly) &&
                        out.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner) &&
                        out.write(bytes) == bytes.size() &&
                        out.commit();
        if (!ok) {
            MessageBoxWarning(QObject::tr("Inspect Xray Config"), QObject::tr("Cannot write to: %1").arg(QDir::toNativeSeparators(path)));
            return;
        }
        if (!QDesktopServices::openUrl(QUrl::fromLocalFile(path))) {
            MessageBoxWarning(QObject::tr("Inspect Xray Config"), QObject::tr("Could not open external editor for: %1").arg(QDir::toNativeSeparators(path)));
        }
    });

    if (const QScreen *scr = dialog.screen() != nullptr ? dialog.screen() : QApplication::primaryScreen())
        dialog.resize(QSize(960, 650).boundedTo(scr->availableGeometry().size()));
    else
        dialog.resize(960, 650);
    dialog.exec();
}
