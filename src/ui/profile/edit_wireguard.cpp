#include "include/ui/profile/edit_wireguard.h"

#include <limits>

#include "include/configs/common/utils.h"
#include "include/ui/utils/ValidationForm.h"

EditWireguard::EditWireguard(QWidget *parent) : QWidget(parent), ui(new Ui::EditWireguard) {
    ui->setupUi(this);
}

EditWireguard::~EditWireguard() {
    delete ui;
}

void EditWireguard::onStart(std::shared_ptr<Configs::Profile> _ent) {
    this->ent = _ent;
    auto outbound = this->ent->Wireguard();

    ui->private_key->setText(outbound->private_key);
    ui->public_key->setText(outbound->peer->public_key);
    ui->preshared_key->setText(outbound->peer->pre_shared_key);
    ui->reserved->setText(QListInt2QListString(outbound->peer->reserved).join(","));
    ui->persistent_keepalive->setText(outbound->peer->persistent_keepalive);
    ui->mtu->setText(Int2String(outbound->mtu));
    ui->local_addr->setText(outbound->address.join(","));
    ui->workers->setText(Int2String(outbound->workers));
}

bool EditWireguard::onEnd() {
    auto outbound = this->ent->Wireguard();

    outbound->private_key = ui->private_key->text().trimmed();
    outbound->peer->public_key = ui->public_key->text().trimmed();
    outbound->peer->pre_shared_key = ui->preshared_key->text().trimmed();
    Configs::Checks::WireguardReserved(ui->reserved->text(), &outbound->peer->reserved);
    outbound->peer->persistent_keepalive = ui->persistent_keepalive->text().trimmed();
    outbound->mtu = ui->mtu->text().trimmed().toInt();
    outbound->address = SplitAndTrim(ui->local_addr->text(), ",", false);
    outbound->address = Configs::HostPrefixed(outbound->address);
    outbound->workers = ui->workers->text().trimmed().toInt();
    return true;
}

void EditWireguard::bindValidation(Validation::Form &form) {
    using namespace Validation;
    this->form = &form;
    constexpr qint64 kIntMax = std::numeric_limits<int>::max();

    form.bind(ui->private_key, Rules::Base64Key(32), this);
    form.bind(ui->public_key, Rules::Base64Key(32), this);
    form.bind(ui->preshared_key, Rules::Base64Key(32, false, true, Empty::Allowed), this);
    form.bind(ui->reserved, [](const QString &text) { return Configs::Checks::WireguardReserved(text); }, this);
    form.bind(ui->persistent_keepalive, Configs::Checks::WireguardKeepalive, this);
    form.bind(ui->local_addr, Rules::List(Split::Comma, Rules::Cidr(Family::Any, true), Empty::Required), this);
    form.bind(ui->mtu, Rules::Int(0, kIntMax), this);
    form.bind(ui->workers, Rules::Int(0, kIntMax), this);
}
