#include "include/ui/profile/dialog_edit_profile.h"

#include "include/configs/common/utils.h"
#include "include/configs/outbounds/xrayVless.h"
#include "include/database/DatabaseManager.h"
#include "include/global/Utils.hpp"
#include "include/ui/utils/ValidationForm.h"
#include "include/ui/widget/MuxSettingsWidget.h"
#include "include/ui/widget/ResolverSourceWidget.h"
#include "include/ui/widget/json/JsonEditorDialog.h"

#include <QIntValidator>
#include <QMenu>
#include <QSignalBlocker>

#include <climits>

namespace {
constexpr int kXrayPanelNetworkMinWidth = 560;
}

// A stored value the combo does not offer is shown, and flagged by its rule, instead of being rewritten on save.
void DialogEditProfile::keepXrayComboValue(QComboBox *combo, const QString &value) {
    if (!value.isEmpty() && combo->findText(value) < 0) combo->addItem(value);
}

void DialogEditProfile::setupXrayStream() {
    ui->xray_network->addItems(Configs::XrayNetworks);
    ui->xray_security->addItems({"", "tls", "reality"});
    ui->xray_fp->addItems(Configs::tlsFingerprints);
    ui->xray_dial_mode->addItems(Configs::XrayDialModePresets);
    ui->xray_curve_preferences->addItems(Configs::XrayCurvePreferencesPresets);
    ui->xray_tls_handshake_timeout->setValidator(new QIntValidator(0, INT_MAX, this));
    ui->xray_ed_length->setValidator(new QIntValidator(0, INT_MAX, this));
    connect(ui->xray_cipher_suites_preset, &QPushButton::clicked, this, [this] {
        QMenu menu(this);
        for (const auto &[label, value] : Configs::XrayCipherSuitePresets()) {
            auto *act = menu.addAction(label);
            connect(act, &QAction::triggered, this, [this, value] {
                ui->xray_cipher_suites->setText(value);
            });
        }
        menu.exec(ui->xray_cipher_suites_preset->mapToGlobal(QPoint(0, ui->xray_cipher_suites_preset->height())));
    });
    setupXrayXHTTPControls();
    setupXrayXDriveControls();
    setupXrayKCPControls();

    int maxSecLabelW = 0;
    for (QGridLayout *g : {ui->gridLayout_5, ui->gridLayout_6, ui->gridLayout_7}) {
        for (int r = 0; r < g->rowCount(); ++r) {
            if (auto *it = g->itemAtPosition(r, 0); it && qobject_cast<QLabel *>(it->widget())) {
                maxSecLabelW = qMax(maxSecLabelW, it->widget()->sizeHint().width());
            }
        }
    }
    for (QGridLayout *g : {ui->gridLayout_5, ui->gridLayout_6, ui->gridLayout_7}) {
        g->setColumnMinimumWidth(0, maxSecLabelW);
    }

    connect(ui->xray_network, &QComboBox::currentTextChanged, this, [this](const QString &network) {
        loadXrayNetwork(network);
        relayout();
    });
    connect(ui->xray_security, &QComboBox::currentTextChanged, this, [this] { relayout(); });
    connect(ui->xray_mode, &QComboBox::currentTextChanged, this, [this] {
        setCacheButtonText(ui->xray_xhttp_extra_edit, !shownXrayXHTTPExtra().isEmpty());
    });
    connect(ui->xray_mux, &QComboBox::currentIndexChanged, this, [this] { relayout(); });
    connect(ui->xray_mux_custom, &QPushButton::clicked, this, [this] {
        XrayMuxSettingsWidget::openDialog(this, CACHE.xrayMux, [this](const Configs::XrayMuxSettings &settings) {
            CACHE.xrayMux = settings;
            form->revalidate(ui->xray_mux);
        });
    });
    bindXrayStream();
}

void DialogEditProfile::bindXrayStream() {
    using Validation::Severity;
    namespace Checks = Configs::Checks;
    const auto reality = [this] { return ui->xray_security->currentText() == "reality"; };
    const auto effectiveSni = [this] {
        const auto sni = ui->xray_sni->text().trimmed();
        return sni.isEmpty() ? ui->address->text().remove(' ') : sni;
    };

    form->addRule({ui->xray_network}, [this] { return Checks::XrayNetwork(ui->xray_network->currentText()); });
    form->addRule({ui->xray_dial_mode}, [this] {
        return Checks::XrayDialMode(ui->xray_dial_mode->currentText().trimmed());
    });
    form->addRule({ui->xray_dial_mode, ui->xray_security, ui->xray_fp, ui->xray_finalmask_edit}, [this] {
        const auto sec = ui->xray_security->currentText();
        auto fp = ui->xray_fp->currentText().trimmed();
        if (fp.isEmpty()) fp = Configs::dataManager->settingsRepo->utlsFingerprint;
        return Checks::XrayDialModeWarning(ui->xray_dial_mode->currentText().trimmed(), sec, fp, CACHE.XrayFinalmask);
    }, nullptr, Severity::Warning);
    form->bind(ui->xray_tls_handshake_timeout, Validation::Rules::Int(0, INT_MAX));
    form->addRule({ui->xray_security}, [this] { return Checks::XraySecurity(ui->xray_security->currentText()); });
    form->addRule({ui->xray_security, ui->xray_network}, [this] {
        return Checks::XrayRealityNetwork(ui->xray_security->currentText(), ui->xray_network->currentText());
    });
    form->addRule({ui->xray_mux, ui->xray_network}, [this] {
        return Checks::XrayXDriveMux(ui->xray_mux->currentIndex(), ui->xray_network->currentText());
    }, nullptr, Severity::Warning);
    form->addRule({ui->xray_mux, ui->xray_network}, [this] {
        const int state = ui->xray_mux->currentIndex();
        if (state != 1 && state != Configs::kXrayMuxCustom) return QString();
        const auto settings = state == Configs::kXrayMuxCustom ? CACHE.xrayMux : Configs::XrayMuxSettings::Preset();
        return Checks::XrayXHTTPMux(settings.Build(), ui->xray_network->currentText());
    }, nullptr, Severity::Warning);

    form->bind(ui->xray_sni, Checks::ServerName).warning();
    form->addRule({ui->xray_fp}, [this, reality] { return Checks::XrayFingerprint(ui->xray_fp->currentText(), reality()); });
    form->bind(ui->xray_cipher_suites, Checks::XrayCipherSuites).warning();
    form->addRule({ui->xray_cipher_suites, ui->xray_fp}, [this] {
        if (ui->xray_security->currentText() != "tls") return QString();
        auto fingerprint = ui->xray_fp->currentText().trimmed();
        if (fingerprint.isEmpty()) fingerprint = Configs::dataManager->settingsRepo->utlsFingerprint;
        return Checks::XrayCipherSuitesNeedUnsafe(ui->xray_cipher_suites->text(), fingerprint);
    }, nullptr, Severity::Warning);
    form->bind(ui->xray_pinned_peer_cert_sha256, Checks::XrayPinnedSha256);
    form->bind(ui->xray_ech_config_list, [effectiveSni](const QString &text) { return Checks::XrayEchConfigList(text, effectiveSni()); }).warning();
    form->bind(ui->xray_reality_pbk, [](const QString &text) { return Checks::RealityPublicKey(text, true); }).when(reality);
    form->bind(ui->xray_reality_sid, Checks::RealityShortId);
    form->bind(ui->xray_reality_spiderx, Checks::XraySpiderX);

    form->bind(ui->xray_host, [](const QString &text) { return Checks::HostHeader(text, false); }).warning();
    form->bind(ui->xray_headers, Checks::HeaderPairs);
    form->addRule({ui->xray_headers}, [this] {
        const auto network = ui->xray_network->currentText();
        if (network != "xhttp" && network != "httpupgrade") return QString();
        return Checks::XrayHeadersHost(Configs::parseHeaderPairs(ui->xray_headers->text()));
    });
    form->bind(ui->xray_ed_length, Validation::Rules::Int(0, INT_MAX));
    bindXrayXHTTP();
    bindXrayXDrive();
    bindXrayKCP();
}

void DialogEditProfile::loadXrayStream() {
    if (!ent->outbound->HasXrayStream()) return;
    const auto stream = ent->outbound->GetXrayStream();

    loadXrayXHTTP(*stream->xhttp);
    CACHE.XrayFinalmask = stream->finalmask;
    Configs::UpgradeXrayFinalmask(CACHE.XrayFinalmask);
    CACHE.XrayXDriveTemplate = stream->xdrive->templateSpec;
    loadXrayXDrive(*stream->xdrive);
    loadXrayKCP(*stream->kcp);
    xdnsResolvers->load(stream->xdnsResolvers);
    xdnsResolvers->setProfileId(ent->id);
    {
        const QSignalBlocker blocker(ui->xray_network);
        const auto network = Configs::NormalizeXrayNetwork(stream->network);
        keepXrayComboValue(ui->xray_network, network);
        selectComboText(ui->xray_network, network);
    }
    loadXrayNetwork(ui->xray_network->currentText());
    if (const auto security = stream->security.toLower(); security != "none") keepXrayComboValue(ui->xray_security, security);
    selectComboText(ui->xray_security, stream->security.toLower());
    const auto mux = ent->outbound->GetXrayMultiplex();
    ui->xray_mux->setCurrentIndex(mux->getMuxState());
    CACHE.xrayMux = mux->CustomSettings();

    const bool tls = stream->security == "tls";
    ui->xray_sni->setText(tls ? stream->TLS->serverName : stream->reality->serverName);
    // Keep a fingerprint the list does not offer, or saving would silently reset it to Xray's default.
    const auto fingerprint = tls ? stream->TLS->fingerprint : stream->reality->fingerprint;
    if (ui->xray_fp->findText(fingerprint) < 0) ui->xray_fp->addItem(fingerprint);
    selectComboText(ui->xray_fp, fingerprint);
    ui->xray_alpn->setText(stream->TLS->alpn.join(","));
    ui->xray_cipher_suites->setText(stream->TLS->cipherSuites);
    ui->xray_curve_preferences->setCurrentText(stream->TLS->curvePreferences.join(","));
    ui->xray_enable_session_resumption->setChecked(stream->TLS->enableSessionResumption);
    const int hsTimeout = tls ? stream->TLS->tlsHandshakeTimeout : stream->reality->tlsHandshakeTimeout;
    ui->xray_tls_handshake_timeout->setText(hsTimeout > 0 ? QString::number(hsTimeout) : QString());
    ui->xray_dial_mode->setCurrentText(stream->sockopt.value("dialMode").toString());
    ui->xray_pinned_peer_cert_sha256->setText(stream->TLS->pinnedPeerCertSha256);
    ui->xray_verify_peer_cert_by_name->setText(stream->TLS->verifyPeerCertByName);
    ui->xray_ech_config_list->setText(stream->TLS->echConfigList);
    ui->xray_reality_pbk->setText(stream->reality->password);
    ui->xray_reality_sid->setText(stream->reality->shortId);
    ui->xray_reality_spiderx->setText(stream->reality->spiderX);
}

void DialogEditProfile::loadXrayNetwork(const QString &network) {
    if (ent == nullptr || !ent->outbound->HasXrayStream()) return;
    const auto stream = ent->outbound->GetXrayStream();

    if (network == "xhttp") {
        ui->xray_host->setText(stream->xhttp->host);
        ui->xray_path->setText(stream->xhttp->path);
        selectComboText(ui->xray_mode, stream->xhttp->mode);
        ui->xray_headers->setText(Configs::getHeadersString(stream->xhttp->headers));
    } else if (network == "grpc") {
        ui->xray_host->setText(stream->grpc->authority);
        ui->xray_path->setText(stream->grpc->serviceName);
        ui->xray_multi_mode->setChecked(stream->grpc->multiMode);
    } else if (network == "ws" || network == "httpupgrade") {
        const Configs::xrayHttpUpgrade &upgrade = network == "ws" ? *stream->ws : *stream->httpupgrade;
        ui->xray_host->setText(upgrade.host);
        ui->xray_path->setText(upgrade.path);
        ui->xray_ed_length->setText(QString::number(upgrade.ed));
        ui->xray_headers->setText(Configs::getHeadersString(upgrade.headers));
    }
}

void DialogEditProfile::saveXrayStream() {
    if (!ent->outbound->HasXrayStream()) return;
    auto stream = ent->outbound->GetXrayStream();

    stream->network = ui->xray_network->currentText().trimmed();
    stream->security = ui->xray_security->currentText().trimmed();
    stream->finalmask = CACHE.XrayFinalmask;
    stream->xdnsResolvers = xdnsResolvers->save();
    const auto mux = ent->outbound->GetXrayMultiplex();
    const int muxState = ui->xray_mux->currentIndex();
    mux->saveMuxState(muxState);
    if (muxState == Configs::kXrayMuxCustom) mux->SetCustomSettings(CACHE.xrayMux);

    const auto sni = ui->xray_sni->text().trimmed();
    const auto fingerprint = ui->xray_fp->currentText().trimmed();
    const int hsTimeout = ui->xray_tls_handshake_timeout->text().trimmed().toInt();
    if (stream->security == "tls") {
        stream->TLS->serverName = sni;
        stream->TLS->fingerprint = fingerprint;
        stream->TLS->tlsHandshakeTimeout = qMax(0, hsTimeout);
    } else if (stream->security == "reality") {
        stream->reality->serverName = sni;
        stream->reality->fingerprint = fingerprint;
        stream->reality->tlsHandshakeTimeout = qMax(0, hsTimeout);
    }
    const auto dialMode = ui->xray_dial_mode->currentText().trimmed();
    if (dialMode.isEmpty()) stream->sockopt.remove("dialMode");
    else stream->sockopt["dialMode"] = dialMode;
    stream->TLS->alpn = SplitAndTrim(ui->xray_alpn->text(), ",", false);
    stream->TLS->curvePreferences = SplitAndTrim(ui->xray_curve_preferences->currentText(), ",", false);
    stream->TLS->enableSessionResumption = ui->xray_enable_session_resumption->isChecked();
    stream->TLS->pinnedPeerCertSha256 = ui->xray_pinned_peer_cert_sha256->text().trimmed();
    stream->TLS->verifyPeerCertByName = ui->xray_verify_peer_cert_by_name->text().trimmed();
    stream->TLS->echConfigList = ui->xray_ech_config_list->text().trimmed();
    stream->TLS->cipherSuites = Configs::splitCipherSuites(ui->xray_cipher_suites->text()).join(':');
    stream->reality->password = ui->xray_reality_pbk->text().trimmed();
    stream->reality->shortId = ui->xray_reality_sid->text().trimmed();
    stream->reality->spiderX = ui->xray_reality_spiderx->text().trimmed();

    const auto host = ui->xray_host->text().trimmed();
    const auto path = ui->xray_path->text().trimmed();
    if (stream->network == "xhttp") {
        stream->xhttp->host = host;
        stream->xhttp->path = path;
        stream->xhttp->mode = ui->xray_mode->currentText().trimmed();
        stream->xhttp->headers = Configs::parseHeaderPairs(ui->xray_headers->text());
        saveXrayXHTTP(*stream->xhttp);
    } else if (stream->network == "grpc") {
        stream->grpc->authority = host;
        stream->grpc->serviceName = path;
        stream->grpc->multiMode = ui->xray_multi_mode->isChecked();
    } else if (stream->network == "ws" || stream->network == "httpupgrade") {
        Configs::xrayHttpUpgrade &upgrade = stream->network == "ws" ? *stream->ws : *stream->httpupgrade;
        upgrade.host = host;
        upgrade.path = path;
        upgrade.ed = ui->xray_ed_length->text().trimmed().toInt();
        upgrade.headers = Configs::parseHeaderPairs(ui->xray_headers->text());
    } else if (stream->network == "xdrive") {
        saveXrayXDrive(*stream->xdrive);
    } else if (stream->network == "kcp") {
        saveXrayKCP(*stream->kcp);
    }
}

void DialogEditProfile::updateXrayRows() {
    const bool hasStream = ent->outbound->HasXrayStream();
    ui->xray_settings_box->setVisible(hasStream);

    const auto security = ui->xray_security->currentText();
    const bool tls = security == "tls";
    const bool reality = security == "reality";
    const bool securityBox = hasStream && (tls || reality);
    ui->xray_security_box->setVisible(securityBox);
    ui->xray_tls_only->setVisible(tls);
    ui->xray_reality_box->setVisible(reality);

    const auto network = ui->xray_network->currentText();
    const bool xhttp = network == "xhttp";
    const bool grpc = network == "grpc";
    const bool xdrive = network == "xdrive";
    const bool kcp = network == "kcp";
    const bool networkBox = hasStream && network != "raw";
    ui->xray_network_box->setVisible(networkBox);
    ui->xray_common_box->setVisible(!xdrive && !kcp);
    ui->xray_xdrive_box->setVisible(xdrive);
    ui->xray_kcp_box->setVisible(kcp);
    setRowVisible(xdnsResolversLabel, xdnsResolvers, kcp && Configs::XrayFinalmaskHasXdns(CACHE.XrayFinalmask));
    ui->xray_network_scroll->setMinimumWidth(xdrive ? kXrayPanelNetworkMinWidth : 0);
    setRowVisible(ui->xray_ed_label, ui->xray_ed_length, !xhttp && !grpc);
    setRowVisible(ui->xray_headers_l, ui->xray_headers, !grpc);
    setRowVisible(ui->xray_mode_l, ui->xray_mode, xhttp);
    setRowVisible(ui->xray_xhttp_extra_l, ui->xray_xhttp_extra_edit, xhttp);
    ui->xray_multi_mode->setVisible(grpc);
    ui->xray_mux_custom->setVisible(ui->xray_mux->currentIndex() == Configs::kXrayMuxCustom);
    updateXrayXDriveControls();

    ui->verticalLayout_5->setStretch(1, networkBox ? 1 : 0);
    ui->verticalLayout_5->setStretch(2, networkBox ? 0 : 1);
    const bool xrayVisible = securityBox || networkBox;
    ui->xray_widget->setVisible(xrayVisible);
    ui->dialog_layout->setStretch(0, xrayVisible ? 0 : 1);
    ui->dialog_layout->setStretch(1, xrayVisible ? 1 : 0);
}

void DialogEditProfile::on_xray_finalmask_edit_clicked() {
    const bool xdns = Configs::XrayFinalmaskHasXdns(CACHE.XrayFinalmask);
    auto editor = new JsonEdit::JsonEditorDialog(CACHE.XrayFinalmask, this);
    editor->SetPresets(Configs::XrayFinalMaskPresets());
    CACHE.XrayFinalmask = editor->OpenEditor();
    Configs::UpgradeXrayFinalmask(CACHE.XrayFinalmask);
    editor->deleteLater();
    editor_cache_updated_impl();
    form->revalidate(ui->xray_finalmask_edit);
    if (Configs::XrayFinalmaskHasXdns(CACHE.XrayFinalmask) != xdns) relayout();
}
