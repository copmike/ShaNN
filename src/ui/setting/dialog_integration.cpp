#include "include/ui/setting/dialog_integration.h"

#include <include/ui/utils/GuiUtils.hpp>

#include "include/engine/services/SettingsService.h"
#include "include/global/Validation.hpp"
#include "include/ui/mainwindow.h"
#include "include/ui/utils/ValidationForm.h"
#include <QAction>
#include <QLabel>
#include <QMessageBox>
#include <QScreen>

namespace {
    // Mirrors GlobalHotkeys::setActions, which registers only the first chord and refuses keys that would swallow typing.
    QString integrationGlobalHotkeyError(const QKeySequence &key) {
        if (key.isEmpty()) return {};
        if (key.count() > 1) return DialogIntegration::tr("Global hotkeys can only be a single key combination.");
        const QKeyCombination chord = key[0];
        if (!(chord.keyboardModifiers() & (Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier)) && chord.key() < Qt::Key_F1)
            return DialogIntegration::tr("\"%1\" needs Ctrl, Alt or Meta, otherwise it would block typing in other applications.")
                .arg(key.toString(QKeySequence::NativeText));
        return {};
    }

    QString integrationFieldLabel(QFormLayout *layout, QWidget *field) {
        const auto *label = qobject_cast<QLabel *>(layout->labelForField(field));
        return label != nullptr ? label->text() : QString();
    }
}

DialogIntegration::DialogIntegration(QWidget *parent, const QList<QAction*>& actions) : QDialog(parent), ui(new Ui::DialogIntegration) {
    snapshot_ = *Configs::dataManager->settingsRepo;
    ui->setupUi(this);
    form = new Validation::Form(this);
    form->attachStatus(ui->buttonBox);
    ui->show_mainwindow->setKeySequence(snapshot_.hotkey_mainwindow);
    ui->show_groups->setKeySequence(snapshot_.hotkey_group);
    ui->show_routes->setKeySequence(snapshot_.hotkey_route);
    ui->system_proxy->setKeySequence(snapshot_.hotkey_system_proxy_menu);
    ui->toggle_proxy->setKeySequence(snapshot_.hotkey_toggle_system_proxy);
    ui->toggle_connection->setKeySequence(snapshot_.hotkey_toggle_connection);
    ui->toggle_tun->setKeySequence(snapshot_.hotkey_toggle_tun);

    generateShortcutItems(actions);
    bindHotkeyValidation();

    GetMainWindow()->RegisterHotkey(true);
    if (!GetMainWindow()->IsGlobalHotkeySupported()) {
        const bool isWayland = qEnvironmentVariable("XDG_SESSION_TYPE") == QLatin1String("wayland") ||
                               !qEnvironmentVariableIsEmpty("WAYLAND_DISPLAY");
        const QString msg = isWayland
            ? QCoreApplication::translate("GlobalHotkeys",
                "Global hotkeys are not supported directly in this Wayland session. "
                "On Hyprland, bind shortcuts in your Hyprland config (~/.config/hypr/hyprland.lua or legacy bindings.conf) instead.")
            : QCoreApplication::translate("GlobalHotkeys", "Global hotkeys are not supported in this desktop session.");
        auto note = new QLabel(msg, ui->tab);
        note->setWordWrap(true);
        note->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        ui->formLayout->insertRow(0, note);
    }

    const auto *scr = screen() != nullptr ? screen() : QGuiApplication::primaryScreen();
    if (scr != nullptr) {
        const QSize avail = scr->availableGeometry().size();
        const int targetW = qMin(qMax(520, sizeHint().width()), avail.width() - 24);
        const int targetH = hasHeightForWidth() ? heightForWidth(targetW) : sizeHint().height();
        resize(QSize(targetW, qMax(targetH, sizeHint().height())).boundedTo(QSize(avail.width() - 24, avail.height() - 72)));
    }
    form->markAll();
}

void DialogIntegration::generateShortcutItems(const QList<QAction*>& actions)
{
    auto widget = new QWidget(ui->shortcut_area);
    auto layout = new QFormLayout(widget);
    widget->setLayout(layout);
    ui->shortcut_area->setWidget(widget);
    for (auto action : actions)
    {
        auto kseq = new QtExtKeySequenceEdit(widget);
        if (!action->shortcut().isEmpty()) kseq->setKeySequence(action->shortcut());
        seqEdit2ID[kseq] = action->data().toString();
        // Menus share short texts such as "URL test"; the label names the menu path.
        QString label = action->property("shortcutLabel").toString();
        if (label.isEmpty()) label = action->text();
        layout->addRow(label, kseq);
        hotkeyEdits.append({kseq, label, false});
    }
}

void DialogIntegration::bindHotkeyValidation()
{
    QList<HotkeyEdit> globals;
    for (auto *edit : {ui->show_mainwindow, ui->show_groups, ui->show_routes, ui->system_proxy, ui->toggle_proxy, ui->toggle_connection, ui->toggle_tun})
        globals.append({edit, integrationFieldLabel(ui->formLayout, edit), true});
    hotkeyEdits = globals + hotkeyEdits;

    for (const auto &field : std::as_const(hotkeyEdits)) {
        // QKeySequenceEdit is its line edit's focus proxy: the line edit carries the mark, the edit reports when recording ends.
        auto *display = field.edit->findChild<QLineEdit *>();
        QWidget *target = display != nullptr ? static_cast<QWidget *>(display) : field.edit;
        form->addRule({target}, [this, field] {
            const auto key = field.edit->keySequence();
            if (key.isEmpty()) return QString();
            if (field.global) {
                if (auto problem = integrationGlobalHotkeyError(key); !problem.isEmpty()) return problem;
            }
            for (const auto &other : std::as_const(hotkeyEdits)) {
                if (other.edit != field.edit && other.edit->keySequence() == key)
                    return tr("\"%1\" is also assigned to \"%2\".").arg(key.toString(QKeySequence::NativeText), other.label);
            }
            return QString();
        }, this, Validation::Severity::Error, field.label);
        const auto recheck = [this, target] {
            form->revalidate(target);
            form->refresh();
        };
        connect(field.edit, &QKeySequenceEdit::editingFinished, this, recheck);
        connect(field.edit, &QKeySequenceEdit::keySequenceChanged, this, [recheck](const QKeySequence &key) {
            if (key.isEmpty()) recheck();
        });
    }
}

void DialogIntegration::accept()
{
    if (!form->validateAll()) return;

    Configs::SettingsValues proposed = snapshot_;
    proposed.hotkey_mainwindow = ui->show_mainwindow->keySequence().toString();
    proposed.hotkey_group = ui->show_groups->keySequence().toString();
    proposed.hotkey_route = ui->show_routes->keySequence().toString();
    proposed.hotkey_system_proxy_menu = ui->system_proxy->keySequence().toString();
    proposed.hotkey_toggle_system_proxy = ui->toggle_proxy->keySequence().toString();
    proposed.hotkey_toggle_connection = ui->toggle_connection->keySequence().toString();
    proposed.hotkey_toggle_tun = ui->toggle_tun->keySequence().toString();

    auto mp = seqEdit2ID.toStdMap();
    for (const auto& [kseq, actionID] : mp)
    {
        proposed.shortcuts[actionID] = kseq->keySequence();
    }

    if (const auto error = Engine::SettingsService::ApplyEdit(snapshot_, proposed, {.interactive = true})) {
        MessageBoxWarning(windowTitle(), SettingsApplyErrorText(*error));
        return;
    }
    const auto failures = GetMainWindow()->RegisterHotkey(false);
    if (!failures.isEmpty() && GetMainWindow()->IsGlobalHotkeySupported()) {
        QMessageBox box(QMessageBox::Warning, tr("Hotkey"), tr("These global hotkeys could not be registered:") + "\n\n" + failures.join('\n'), QMessageBox::Ok, this);
        box.setTextFormat(Qt::PlainText);
        box.exec();
    }
    QDialog::accept();
}

void DialogIntegration::reject()
{
    GetMainWindow()->RegisterHotkey(false);
    QDialog::reject();
}

DialogIntegration::~DialogIntegration() {
    delete ui;
}
