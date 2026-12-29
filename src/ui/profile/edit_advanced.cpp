#include "include/ui/profile/edit_advanced.h"

#include "include/ui/utils/GuiUtils.hpp"

#include <QGuiApplication>
#include <QIntValidator>
#include <QNetworkInterface>
#include <QScreen>
#include <QScrollBar>
#include <QStandardItemModel>

#include <climits>

#include "include/configs/generate.h"
#include "include/database/DatabaseManager.h"
#include "include/database/ProfilesRepo.h"

EditAdvanced::EditAdvanced(QWidget *parent, const std::shared_ptr<Configs::Profile> &_ent)
    : QDialog(parent)
    , ui(new Ui::EditAdvanced)
{
    ui->setupUi(this);
    ent = _ent;

    for (const auto& ifc : QNetworkInterface::allInterfaces())
        m_systemInterfaces << ifc.humanReadableName();

    auto* repo = Configs::dataManager->settingsRepo.get();
    ui->bind_interface->addItem("");
    ui->bind_interface->addItems(m_systemInterfaces);
    for (const auto& h : repo->dial_bind_interface_history) {
        if (!m_systemInterfaces.contains(h))
            ui->bind_interface->addItem(h);
    }
    ui->bind_interface->setCurrentText(ent->outbound->bind_interface);

    if (Configs::EndpointOverrideBlocker(ent).isEmpty()) {
        loadEndpoint();
    } else {
        ui->endpoint_box->hide();
    }

    if (targetSockopt() != nullptr) {
        loadSockopt();
    } else {
        ui->sockopt_box->hide();
        ui->fallback_box->hide();
    }

    ADD_ASTERISK(this)

    // QScrollArea::sizeHint() caps at 36x24 font cells, so size the window off the content instead.
    for (auto *nested: ui->scroll_content->findChildren<QLayout *>()) nested->activate();
    const auto margins = layout()->contentsMargins();
    const auto frame = 2 * ui->scroll->frameWidth();
    const auto wanted = ui->scroll->widget()->sizeHint() +
                        QSize(frame + ui->scroll->verticalScrollBar()->sizeHint().width() + margins.left() + margins.right(),
                              frame + margins.top() + margins.bottom() + ui->buttonBox->sizeHint().height() + layout()->spacing());
    const auto *scr = screen() != nullptr ? screen() : QGuiApplication::primaryScreen();
    resize(scr != nullptr ? wanted.boundedTo(scr->availableGeometry().size()) : wanted);
}

EditAdvanced::~EditAdvanced()
{
    delete ui;
}

void EditAdvanced::loadEndpoint() {
    using Mode = Configs::EndpointSource::Mode;
    // Own is stored as Inherit, the default; a stored Own falls back to index 0 below.
    ui->endpoint_mode->addItem(tr("Own address"), static_cast<int>(Mode::Inherit));
    ui->endpoint_list->setVisible(false);
    ui->endpoint_mode->setCurrentIndex(0);

    connect(ui->endpoint_mode, &QComboBox::currentIndexChanged, this, [this] { syncEndpoint(); });
    syncEndpoint();
    loadedEndpoint = endpointFromUi();
}

Configs::EndpointSource EditAdvanced::endpointFromUi() const {
    Configs::EndpointSource source;
    source.mode = Configs::EndpointSource::Mode::Inherit;
    return source;
}

void EditAdvanced::syncEndpoint() {
    ui->endpoint_list->setVisible(false);
    ui->endpoint_hint->clear();
    ui->endpoint_hint->setHidden(true);
}

void EditAdvanced::accept() {
    ent->outbound->bind_interface = ui->bind_interface->currentText().trimmed();

    if (!ent->outbound->bind_interface.isEmpty() && !m_systemInterfaces.contains(ent->outbound->bind_interface)) {
        auto* repo = Configs::dataManager->settingsRepo.get();
        repo->dial_bind_interface_history.removeAll(ent->outbound->bind_interface);
        repo->dial_bind_interface_history.prepend(ent->outbound->bind_interface);
        if (repo->dial_bind_interface_history.size() > 5)
            repo->dial_bind_interface_history = repo->dial_bind_interface_history.mid(0, 5);
        repo->Save();
    }

    if (const auto source = endpointFromUi(); source != loadedEndpoint) ent->endpoint = source;
    saveSockopt();
    QDialog::accept();
}

QJsonObject *EditAdvanced::targetSockopt() {
    if (ent->outbound == nullptr) return nullptr;
    if (ent->outbound->HasXrayStream()) return &ent->outbound->GetXrayStream()->sockopt;
    if (auto *hy = ent->Hysteria(); hy != nullptr) return &hy->sockopt;
    if (auto *direct = ent->Direct(); direct != nullptr) return &direct->sockopt;
    return nullptr;
}

void EditAdvanced::loadSockopt() {
    auto *sockopt = targetSockopt();
    if (sockopt == nullptr) return;
    auto *intVal = new QIntValidator(0, INT_MAX, this);
    for (auto *edit : {ui->tcp_handshake_timeout, ui->tcp_keep_alive_count, ui->tcp_user_timeout,
                       ui->fallback_wait_ms, ui->fallback_max_buffer_size}) {
        edit->setValidator(intVal);
    }
    const auto loadPositive = [&](QLineEdit *edit, const QJsonObject &obj, const char *key) {
        const int v = obj.value(QLatin1String(key)).toInt();
        edit->setText(v > 0 ? QString::number(v) : QString());
    };
    loadPositive(ui->tcp_handshake_timeout, *sockopt, "tcpHandshakeTimeout");
    loadPositive(ui->tcp_keep_alive_count, *sockopt, "tcpKeepAliveCount");
    loadPositive(ui->tcp_user_timeout, *sockopt, "tcpUserTimeout");

    const auto *repo = Configs::dataManager->profilesRepo.get();
    const auto briefs = repo->GetProfileBriefs(repo->GetAllProfileIds());
    const auto fb = sockopt->value("fallback").toObject();
    const auto populate = [&](QComboBox *combo, const char *key) {
        combo->addItem(QString(), QString());
        combo->addItem(QStringLiteral("direct"), QStringLiteral("direct"));
        for (const auto &p : briefs) {
            if (p.id == ent->id) continue;
            const QString data = QStringLiteral("profile:%1").arg(p.id);
            const QString label = QStringLiteral("[%1] %2").arg(p.type, p.name);
            combo->addItem(label, data);
        }
        const QString saved = fb.value(QLatin1String(key)).toString().trimmed();
        const int idx = combo->findData(saved);
        if (idx >= 0) combo->setCurrentIndex(idx);
        else combo->setCurrentText(saved);
    };
    populate(ui->fallback_failed_dial, "failedDialFallbackDialerProxy");
    populate(ui->fallback_no_response, "noResponseFallbackDialerProxy");
    populate(ui->fallback_no_ip, "noIPFallbackDialerProxy");
    loadPositive(ui->fallback_wait_ms, fb, "waitMs");
    loadPositive(ui->fallback_max_buffer_size, fb, "maxBufferSize");
    ui->fallback_pass_primary_addr->setChecked(fb.value("passPrimaryConnAddress").toBool());
}

void EditAdvanced::saveSockopt() {
    auto *sockopt = targetSockopt();
    if (sockopt == nullptr) return;
    const auto savePositive = [](QJsonObject &obj, const char *key, const QLineEdit *edit) {
        const int v = edit->text().trimmed().toInt();
        if (v > 0) obj[QLatin1String(key)] = v;
        else obj.remove(QLatin1String(key));
    };
    savePositive(*sockopt, "tcpHandshakeTimeout", ui->tcp_handshake_timeout);
    savePositive(*sockopt, "tcpKeepAliveCount", ui->tcp_keep_alive_count);
    savePositive(*sockopt, "tcpUserTimeout", ui->tcp_user_timeout);

    const auto comboValue = [](const QComboBox *combo) {
        const int idx = combo->currentIndex();
        if (idx >= 0 && combo->itemText(idx) == combo->currentText()) {
            return combo->itemData(idx).toString().trimmed();
        }
        return combo->currentText().trimmed();
    };
    QJsonObject fb;
    const QString failedDial = comboValue(ui->fallback_failed_dial);
    const QString noResp = comboValue(ui->fallback_no_response);
    const QString noIp = comboValue(ui->fallback_no_ip);
    if (!failedDial.isEmpty()) fb["failedDialFallbackDialerProxy"] = failedDial;
    if (!noResp.isEmpty()) fb["noResponseFallbackDialerProxy"] = noResp;
    if (!noIp.isEmpty()) fb["noIPFallbackDialerProxy"] = noIp;
    if (!fb.isEmpty()) {
        savePositive(fb, "waitMs", ui->fallback_wait_ms);
        savePositive(fb, "maxBufferSize", ui->fallback_max_buffer_size);
        if (ui->fallback_pass_primary_addr->isChecked()) fb["passPrimaryConnAddress"] = true;
        (*sockopt)["fallback"] = fb;
    } else {
        sockopt->remove("fallback");
    }
}
