#include "include/ui/profile/edit_shadowsocks.h"

#include "include/ui/utils/ValidationForm.h"

EditShadowSocks::EditShadowSocks(QWidget *parent) : QWidget(parent),
                                                    ui(new Ui::EditShadowSocks) {
    ui->setupUi(this);
    ui->method->addItems(Configs::shadowsocksMethods);
    connect(ui->uot, &QCheckBox::toggled, this, [this] {
        if (editor_state_changed) editor_state_changed();
    });
}

EditShadowSocks::~EditShadowSocks() {
    delete ui;
}

void EditShadowSocks::onStart(std::shared_ptr<Configs::Profile> _ent) {
    this->ent = _ent;
    auto outbound = this->ent->ShadowSocks();

    ui->method->setCurrentText(outbound->method);
    ui->uot->setChecked(outbound->uot);
    ui->password->setText(outbound->password);
}

bool EditShadowSocks::onEnd() {
    auto outbound = this->ent->ShadowSocks();

    outbound->method = ui->method->currentText().trimmed();
    outbound->password = ui->password->text();
    outbound->uot = ui->uot->isChecked();

    return true;
}

bool EditShadowSocks::blocksMultiplex() {
    return ui->uot->isChecked();
}

void EditShadowSocks::bindValidation(Validation::Form &form) {
    form.bind(ui->method, Validation::Rules::OneOf(Configs::shadowsocksMethods, Validation::Empty::Required), this);
    form.addRule({ui->password, ui->method}, [this] {
        return Configs::Checks::ShadowsocksPassword(ui->method->currentText().trimmed(), ui->password->text());
    }, this);
}
