#include "include/ui/setting/dialog_preset_settings.h"

#include "include/ui/utils/GuiUtils.hpp"
#include "include/global/Configs.hpp"
#include "include/global/Validation.hpp"
#include "include/configs/common/Outbound.h"
#include "include/engine/services/SettingsService.h"
#include "include/ui/utils/ValidationForm.h"

#include <QGuiApplication>
#include <QScreen>

DialogPresetSettings::DialogPresetSettings(QWidget *parent) : QDialog(parent), ui(new Ui::DialogPresetSettings) {
    snapshot_ = *Configs::dataManager->settingsRepo;
    ui->setupUi(this);
    ADD_ASTERISK(this);
    form = new Validation::Form(this);
    form->attachStatus(ui->buttonBox);

    ui->mux_xray->setSettings(Configs::XrayMuxSettings::Preset());
    ui->xray_default_mux->setChecked(snapshot_.xray_mux_default_on);

    ui->utlsFingerprint->addItems(Configs::tlsFingerprints);
    ui->utlsFingerprint->setCurrentText(snapshot_.utlsFingerprint);

    using namespace Validation;
    ui->mux_xray->bindValidation(form, {});
    form->bind(ui->utlsFingerprint, Rules::OneOf(Configs::tlsFingerprints)).label(ui->utlsFingerprint_l->text());
    form->markAll();

    QSize want = sizeHint();
    const QScreen *scr = parent ? parent->screen() : screen();
    if (scr == nullptr) scr = QGuiApplication::primaryScreen();
    if (scr != nullptr) {
        const QRect avail = scr->availableGeometry();
        want = want.boundedTo(QSize(avail.width() - 24, avail.height() - 72));
    }
    resize(want);
}

DialogPresetSettings::~DialogPresetSettings() {
    delete ui;
}

void DialogPresetSettings::accept() {
    if (!form->validateAll()) return;
    Configs::SettingsValues proposed = snapshot_;
    ui->mux_xray->settings().SaveAsPreset(proposed);
    proposed.xray_mux_default_on = ui->xray_default_mux->isChecked();
    proposed.utlsFingerprint = ui->utlsFingerprint->currentText().trimmed();

    if (const auto error = Engine::SettingsService::ApplyEdit(snapshot_, proposed, {.interactive = true})) {
        MessageBoxWarning(windowTitle(), SettingsApplyErrorText(*error));
        return;
    }
    QDialog::accept();
}
