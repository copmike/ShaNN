#include "include/ui/profile/edit_direct.h"

#include "include/configs/common/xrayStreamSetting.h"
#include "include/ui/utils/ValidationForm.h"
#include "include/ui/widget/json/JsonEditorDialog.h"

#include <QCoreApplication>

EditDirect::EditDirect(QWidget *parent)
    : QWidget(parent),
      ui(new Ui::EditDirect) {
    ui->setupUi(this);
    ui->direct_dial_mode->addItems(Configs::XrayDialModePresets);

    connect(ui->direct_finalmask_edit, &QPushButton::clicked, this, [this] {
        auto *editor = new JsonEdit::JsonEditorDialog(m_finalmask, this);
        editor->SetPresets(Configs::XrayFinalMaskPresets());
        m_finalmask = editor->OpenEditor();
        Configs::UpgradeXrayFinalmask(m_finalmask);
        editor->deleteLater();
        updateButtonLabels();
        if (m_form != nullptr) m_form->revalidate(ui->direct_finalmask_edit);
    });

    connect(ui->direct_close_edit, &QPushButton::clicked, this, [this] {
        auto *editor = new JsonEdit::JsonEditorDialog(m_closeSettings, this);
        editor->SetPresets(Configs::XrayFreedomClosePresets());
        m_closeSettings = editor->OpenEditor();
        editor->deleteLater();
        updateButtonLabels();
        if (m_form != nullptr) m_form->revalidate(ui->direct_close_edit);
    });
}

EditDirect::~EditDirect() {
    delete ui;
}

void EditDirect::updateButtonLabels() {
    ui->direct_finalmask_edit->setText(m_finalmask.isEmpty() ? tr("Not set") : tr("Edit (Set)"));
    ui->direct_close_edit->setText(m_closeSettings.isEmpty() ? tr("Not set") : tr("Edit (Set)"));
}

void EditDirect::onStart(std::shared_ptr<Configs::Profile> _ent) {
    this->ent = _ent;
    auto *direct = ent->Direct();
    if (direct == nullptr) return;
    ui->direct_dial_mode->setCurrentText(direct->sockopt.value("dialMode").toString());
    m_finalmask = direct->finalmask;
    m_closeSettings = direct->closeSettings;
    updateButtonLabels();
}

void EditDirect::bindValidation(Validation::Form &form) {
    m_form = &form;
    form.addRule({ui->direct_dial_mode}, [this] {
        return Configs::Checks::XrayDialMode(ui->direct_dial_mode->currentText().trimmed());
    }, this);
    form.addRule({ui->direct_dial_mode, ui->direct_finalmask_edit}, [this] {
        return Configs::Checks::XrayDialModeWarning(ui->direct_dial_mode->currentText().trimmed(),
                                                    QStringLiteral("none"), QString(), m_finalmask);
    }, this, Validation::Severity::Warning);
    form.addRule({ui->direct_finalmask_edit}, [this] {
        Validation::Issues issues;
        Configs::Checks::XrayFinalmask(issues, {}, m_finalmask, false);
        for (const auto &issue : issues) {
            if (issue.severity == Validation::Severity::Error) {
                return QCoreApplication::translate("Validation", "%1: %2").arg(issue.field, issue.message);
            }
        }
        return QString();
    }, this);
    form.addRule({ui->direct_close_edit}, [this] {
        return Configs::Checks::XrayFreedomClose(m_closeSettings);
    }, this);
}

bool EditDirect::onEnd() {
    auto *direct = ent->Direct();
    if (direct == nullptr) return true;
    const auto dialMode = ui->direct_dial_mode->currentText().trimmed();
    if (dialMode.isEmpty()) direct->sockopt.remove("dialMode");
    else direct->sockopt["dialMode"] = dialMode;
    direct->finalmask = m_finalmask;
    direct->closeSettings = m_closeSettings;
    return true;
}