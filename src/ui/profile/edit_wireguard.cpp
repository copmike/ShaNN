#include "include/ui/profile/edit_wireguard.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QSignalBlocker>
#include <limits>

#include "include/configs/common/utils.h"
#include "include/configs/common/xrayStreamSetting.h"
#include "include/global/Utils.hpp"
#include "include/ui/utils/ValidationForm.h"
#include "include/ui/widget/json/JsonEditorDialog.h"

namespace {
    QString maskTypeLower(const QJsonObject &obj) {
        return obj.value(QStringLiteral("type")).toString().trimmed().toLower();
    }

    bool isDialerUdpMask(const QString &type) {
        return type == QLatin1String("udphop") || type == QLatin1String("xdns") ||
               type == QLatin1String("turn") || type == QLatin1String("realm") ||
               type == QLatin1String("xicmp");
    }

    QJsonObject extractPresetNoiseMask(const QJsonObject &preset) {
        const auto udp = preset.value(QStringLiteral("udp")).toArray();
        for (const auto &entry : udp) {
            const auto obj = entry.toObject();
            if (maskTypeLower(obj) == QLatin1String("noise")) {
                return obj;
            }
        }
        return {};
    }

    QJsonObject makeLocalUdpHopMask() {
        return QJsonObject{
            {QStringLiteral("type"), QStringLiteral("udphop")},
            {QStringLiteral("settings"), QJsonObject{
                {QStringLiteral("mode"), QStringLiteral("intervalLocal")},
                {QStringLiteral("interval"), QStringLiteral("15-25")},
            }},
        };
    }

    bool isLocalUdpHopMask(const QJsonObject &obj) {
        if (maskTypeLower(obj) != QLatin1String("udphop")) return false;
        const auto mode = obj.value(QStringLiteral("settings")).toObject()
                              .value(QStringLiteral("mode")).toString().trimmed().toLower();
        for (const auto &part : mode.split(u',', Qt::SkipEmptyParts)) {
            if (part.trimmed() == QLatin1String("intervallocal")) return true;
        }
        return false;
    }

    // Rebuilds finalmask.udp in canonical Xray order:
    //   [non-noise/non-dialer masks (e.g. salamander), noise (optional), dialer masks (e.g. udphop)].
    void rebuildUdpMasks(QJsonObject &finalmask, const QJsonArray &inner, const QJsonObject &noiseMask, const QJsonArray &dialers) {
        QJsonArray out = inner;
        if (!noiseMask.isEmpty()) out.append(noiseMask);
        for (const auto &d : dialers) out.append(d);
        if (out.isEmpty()) finalmask.remove(QStringLiteral("udp"));
        else finalmask[QStringLiteral("udp")] = out;
    }

    // Preserves non-noise UDP masks (e.g. salamander, udphop) and inserts/replaces the noise mask before any dialer mask.
    void setNoiseMaskInFinalmask(QJsonObject &finalmask, const QJsonObject &noiseMask) {
        QJsonArray inner;
        QJsonArray dialers;
        for (const auto &entry : finalmask.value(QStringLiteral("udp")).toArray()) {
            const auto obj = entry.toObject();
            const auto type = maskTypeLower(obj);
            if (type == QLatin1String("noise")) continue;
            if (isDialerUdpMask(type)) dialers.append(entry);
            else inner.append(entry);
        }
        rebuildUdpMasks(finalmask, inner, noiseMask, dialers);
    }

    // Preserves other UDP masks (e.g. salamander, noise) and toggles the trailing intervalLocal udphop mask.
    void setLocalUdpHopInFinalmask(QJsonObject &finalmask, bool enabled) {
        QJsonArray inner;
        QJsonArray dialers;
        for (const auto &entry : finalmask.value(QStringLiteral("udp")).toArray()) {
            const auto obj = entry.toObject();
            const auto type = maskTypeLower(obj);
            if (type == QLatin1String("udphop")) continue;
            if (isDialerUdpMask(type)) dialers.append(entry);
            else inner.append(entry);
        }
        if (enabled) dialers.append(makeLocalUdpHopMask());
        rebuildUdpMasks(finalmask, inner, {}, dialers);
    }
}

EditWireguard::EditWireguard(QWidget *parent) : QWidget(parent), ui(new Ui::EditWireguard) {
    ui->setupUi(this);

    ui->obfuscation->addItem(tr("Off"));
    for (const auto &[label, jsonText] : Configs::XrayAetherNoizePresets()) {
        auto presetObj = QString2QJsonObject(jsonText);
        Configs::UpgradeXrayFinalmask(presetObj);
        m_obfPresets.append(extractPresetNoiseMask(presetObj));
        ui->obfuscation->addItem(label);
    }
    ui->obfuscation->addItem(tr("Custom"));

    connect(ui->obfuscation, &QComboBox::currentIndexChanged, this, [this](int index) {
        if (index <= 0) {
            setNoiseMaskInFinalmask(m_finalmask, {});
            syncFinalmaskUi();
            if (form != nullptr) form->revalidate(ui->finalmask_edit);
            return;
        }
        const int presetIdx = index - 1;
        if (presetIdx >= 0 && presetIdx < m_obfPresets.size()) {
            // finalmask.udp cannot be combined with udp4/udp6 in Xray.
            m_finalmask.remove(QStringLiteral("udp4"));
            m_finalmask.remove(QStringLiteral("udp6"));
            setNoiseMaskInFinalmask(m_finalmask, m_obfPresets[presetIdx]);
            syncFinalmaskUi();
            if (form != nullptr) form->revalidate(ui->finalmask_edit);
            return;
        }
        openFinalmaskEditor();
    });

    connect(ui->rotate_local_port, &QCheckBox::toggled, this, [this](bool checked) {
        if (checked) {
            m_finalmask.remove(QStringLiteral("udp4"));
            m_finalmask.remove(QStringLiteral("udp6"));
        }
        setLocalUdpHopInFinalmask(m_finalmask, checked);
        syncFinalmaskUi();
        if (form != nullptr) form->revalidate(ui->finalmask_edit);
    });

    connect(ui->finalmask_edit, &QPushButton::clicked, this, [this] {
        openFinalmaskEditor();
    });
}

EditWireguard::~EditWireguard() {
    delete ui;
}

void EditWireguard::openFinalmaskEditor() {
    auto *editor = new JsonEdit::JsonEditorDialog(m_finalmask, this);
    editor->SetPresets(Configs::XrayFinalMaskPresets());
    m_finalmask = editor->OpenEditor();
    Configs::UpgradeXrayFinalmask(m_finalmask);
    editor->deleteLater();
    syncFinalmaskUi();
    if (form != nullptr) form->revalidate(ui->finalmask_edit);
}

void EditWireguard::syncFinalmaskUi() {
    ui->finalmask_edit->setText(m_finalmask.isEmpty() ? tr("Not set") : tr("Edit (Set)"));
    const QSignalBlocker obfBlocker(ui->obfuscation);
    const QSignalBlocker hopBlocker(ui->rotate_local_port);
    if (!m_finalmask.value(QStringLiteral("udp4")).toArray().isEmpty() ||
        !m_finalmask.value(QStringLiteral("udp6")).toArray().isEmpty()) {
        ui->obfuscation->setCurrentIndex(m_obfPresets.size() + 1);
        ui->rotate_local_port->setChecked(false);
        return;
    }
    const auto udp = m_finalmask.value(QStringLiteral("udp")).toArray();
    QList<QJsonObject> noiseMasks;
    int lastNoiseIdx = -1;
    int firstDialerIdx = udp.size();
    bool hasLocalUdpHop = false;
    for (int i = 0; i < udp.size(); ++i) {
        const auto obj = udp.at(i).toObject();
        const auto type = maskTypeLower(obj);
        if (type == QLatin1String("noise")) {
            noiseMasks.append(obj);
            lastNoiseIdx = i;
        }
        if (isDialerUdpMask(type) && firstDialerIdx == udp.size()) {
            firstDialerIdx = i;
        }
        if (isLocalUdpHopMask(obj)) {
            hasLocalUdpHop = true;
        }
    }
    ui->rotate_local_port->setChecked(hasLocalUdpHop);
    if (noiseMasks.isEmpty()) {
        ui->obfuscation->setCurrentIndex(0);
        return;
    }
    if (noiseMasks.size() == 1 && lastNoiseIdx == firstDialerIdx - 1) {
        for (int i = 0; i < m_obfPresets.size(); ++i) {
            if (noiseMasks.first() == m_obfPresets[i]) {
                ui->obfuscation->setCurrentIndex(i + 1);
                return;
            }
        }
    }
    ui->obfuscation->setCurrentIndex(m_obfPresets.size() + 1);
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
    m_finalmask = outbound->finalmask;
    Configs::UpgradeXrayFinalmask(m_finalmask);
    syncFinalmaskUi();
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
    outbound->finalmask = m_finalmask;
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
    form.addRule({ui->finalmask_edit}, [this] {
        Validation::Issues issues;
        Configs::Checks::XrayFinalmask(issues, {}, m_finalmask, false);
        for (const auto &issue : issues) {
            if (issue.severity == Severity::Error) {
                return QCoreApplication::translate("Validation", "%1: %2").arg(issue.field, issue.message);
            }
        }
        return QString();
    }, this);
}
