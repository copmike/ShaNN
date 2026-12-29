#include "include/ui/profile/edit_hysteria.h"

#include <QIntValidator>

#include <climits>

#include "include/configs/common/utils.h"
#include "include/configs/outbounds/hysteria.h"
#include "include/ui/utils/ValidationForm.h"

EditHysteria::EditHysteria(QWidget *parent)
    : QWidget(parent),
      ui(new Ui::EditHysteria) {
    ui->setupUi(this);
    ui->obfs_type->addItem(QString());
    ui->obfs_type->addItems(Configs::hysteriaObfsTypes);
    ui->bbr_profile->addItem(QString());
    ui->bbr_profile->addItems(Configs::hysteriaBBRProfiles);
    ui->min_packet_size->setValidator(new QIntValidator(0, 2048, this));
    ui->max_packet_size->setValidator(new QIntValidator(0, 2048, this));
    ui->up_mbps->setValidator(new QIntValidator(0, INT_MAX, this));
    ui->down_mbps->setValidator(new QIntValidator(0, INT_MAX, this));

    connect(ui->obfs_type, &QComboBox::currentTextChanged, this, [this] {
        updateGeckoVisibility();
        if (editor_state_changed) editor_state_changed();
    });
    connect(ui->server_ports, &QLineEdit::textChanged, this, [this] {
        if (editor_state_changed) editor_state_changed();
    });
}

EditHysteria::~EditHysteria() {
    delete ui;
}

void EditHysteria::updateGeckoVisibility() {
    const bool gecko = ui->obfs_type->currentText().trimmed().toLower() == QLatin1String("gecko");
    ui->gecko_size_l->setVisible(gecko);
    ui->gecko_size_w->setVisible(gecko);
}

bool EditHysteria::serverPortOptional() {
    return !ui->server_ports->text().trimmed().isEmpty();
}

void EditHysteria::onStart(std::shared_ptr<Configs::Profile> _ent) {
    this->ent = _ent;
    auto *hy = ent->Hysteria();

    ui->password->setText(hy->password);
    const auto obfsType = hy->obfs_type.trimmed().toLower();
    if (!obfsType.isEmpty() && ui->obfs_type->findText(obfsType) < 0) ui->obfs_type->addItem(obfsType);
    ui->obfs_type->setCurrentIndex(qMax(0, ui->obfs_type->findText(obfsType)));
    ui->obfs->setText(hy->obfs);
    ui->min_packet_size->setText(hy->min_packet_size > 0 ? QString::number(hy->min_packet_size) : QString());
    ui->max_packet_size->setText(hy->max_packet_size > 0 ? QString::number(hy->max_packet_size) : QString());
    ui->server_ports->setText(hy->server_ports.join(u','));
    ui->hop_interval->setText(hy->hop_interval);
    ui->hop_interval_max->setText(hy->hop_interval_max);
    ui->up_mbps->setText(hy->up_mbps > 0 ? QString::number(hy->up_mbps) : QString());
    ui->down_mbps->setText(hy->down_mbps > 0 ? QString::number(hy->down_mbps) : QString());
    if (!hy->bbr_profile.isEmpty() && ui->bbr_profile->findText(hy->bbr_profile) < 0) ui->bbr_profile->addItem(hy->bbr_profile);
    ui->bbr_profile->setCurrentIndex(qMax(0, ui->bbr_profile->findText(hy->bbr_profile)));
    ui->disable_chrome_parrot->setChecked(hy->disable_chrome_parrot);

    ui->sni->setText(hy->tls->serverName);
    ui->alpn->setText(hy->tls->alpn.join(u','));
    ui->pin_sha256->setText(hy->tls->pinnedPeerCertSha256);
    ui->verify_name->setText(hy->tls->verifyPeerCertByName);
    ui->ech_config_list->setText(hy->tls->echConfigList);

    updateGeckoVisibility();
}

bool EditHysteria::onEnd() {
    auto *hy = ent->Hysteria();

    hy->password = ui->password->text();
    hy->obfs_type = ui->obfs_type->currentText().trimmed().toLower();
    hy->obfs = ui->obfs->text();
    hy->min_packet_size = ui->min_packet_size->text().trimmed().toInt();
    hy->max_packet_size = ui->max_packet_size->text().trimmed().toInt();
    hy->server_ports = SplitAndTrim(ui->server_ports->text(), QStringLiteral(","), false);
    hy->hop_interval = ui->hop_interval->text().trimmed();
    hy->hop_interval_max = ui->hop_interval_max->text().trimmed();
    hy->up_mbps = ui->up_mbps->text().trimmed().toInt();
    hy->down_mbps = ui->down_mbps->text().trimmed().toInt();
    hy->bbr_profile = ui->bbr_profile->currentText().trimmed().toLower();
    hy->disable_chrome_parrot = ui->disable_chrome_parrot->isChecked();

    hy->tls->serverName = ui->sni->text().trimmed();
    hy->tls->alpn = SplitAndTrim(ui->alpn->text(), QStringLiteral(","), false);
    hy->tls->pinnedPeerCertSha256 = ui->pin_sha256->text().trimmed();
    hy->tls->verifyPeerCertByName = ui->verify_name->text().trimmed();
    hy->tls->echConfigList = ui->ech_config_list->text().trimmed();
    return true;
}

void EditHysteria::bindValidation(Validation::Form &form) {
    using namespace Validation;
    namespace Checks = Configs::Checks;
    this->form = &form;

    const auto hopping = [this] { return !ui->server_ports->text().trimmed().isEmpty(); };
    const auto gecko = [this] { return ui->obfs_type->currentText().trimmed().toLower() == QLatin1String("gecko"); };
    const auto effectiveSni = [this] {
        const auto sni = ui->sni->text().trimmed();
        if (!sni.isEmpty()) return sni;
        return get_edit_text_serverAddress ? get_edit_text_serverAddress().remove(u' ') : QString();
    };

    form.bind(ui->obfs_type, Rules::OneOf(Configs::hysteriaObfsTypes), this);
    form.bind(ui->min_packet_size, Rules::Int(0, 2048), this).when(gecko);
    form.bind(ui->max_packet_size, Rules::Int(0, 2048), this).when(gecko);
    form.addRule({ui->min_packet_size, ui->max_packet_size, ui->obfs_type}, [this, gecko] {
        if (!gecko()) return QString();
        return Checks::HysteriaGeckoSizes(ui->min_packet_size->text().trimmed().toInt(),
                                          ui->max_packet_size->text().trimmed().toInt());
    }, this);

    form.bind(ui->server_ports, Rules::List(Split::Comma, Checks::HysteriaPortItem, Empty::Allowed), this);
    form.bind(ui->server_ports, Rules::List(Split::Comma, Checks::HysteriaPortItemOrder, Empty::Allowed), this).warning();
    form.bind(ui->hop_interval, Checks::HysteriaHopInterval, this);
    form.addRule({ui->hop_interval, ui->server_ports}, [this, hopping] {
        return Checks::HysteriaHopMinimum(hopping(), ui->hop_interval->text());
    }, this);
    form.bind(ui->hop_interval_max, Checks::HysteriaHopInterval, this);
    form.addRule({ui->hop_interval_max, ui->hop_interval, ui->server_ports}, [this, hopping] {
        return Checks::HysteriaHopMaximum(hopping(), ui->hop_interval->text(), ui->hop_interval_max->text());
    }, this);

    form.bind(ui->up_mbps, Rules::Int(0, INT_MAX), this);
    form.bind(ui->down_mbps, Rules::Int(0, INT_MAX), this);
    form.bind(ui->bbr_profile, Rules::OneOf(Configs::hysteriaBBRProfiles), this);

    form.bind(ui->sni, Checks::ServerName, this).warning();
    form.bind(ui->pin_sha256, Checks::XrayPinnedSha256, this);
    form.bind(ui->ech_config_list, [effectiveSni](const QString &text) {
        return Checks::XrayEchConfigList(text, effectiveSni());
    }, this).warning();
}
