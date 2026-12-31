#include "include/ui/setting/RouteDnsEditor.h"

#include "include/configs/generate.h"
#include "include/global/Configs.hpp"
#include "include/ui/utils/ValidationForm.h"
#include "include/ui/widget/DnsServerListEdit.h"

#include <QCheckBox>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QRadioButton>
#include <QVBoxLayout>

namespace DnsServerHistory {
    constexpr int maxEntries = 8;

    const QStringList& RemotePresets() {
        static const QStringList presets = {
            "https://1.1.1.1/dns-query, https://8.8.8.8/dns-query",
            "https://1.1.1.1/dns-query",
            "https://8.8.8.8/dns-query",
            "https://9.9.9.9/dns-query",
            "https+local://1.1.1.1/dns-query",
            "quic+local://dns.adguard-dns.com",
        };
        return presets;
    }

    const QStringList& DirectPresets() {
        static const QStringList presets = {
            "https+local://1.1.1.1/dns-query",
            "https+local://8.8.8.8/dns-query",
            "https+local://9.9.9.9/dns-query",
            "https+local://223.5.5.5/dns-query",
            "localhost",
            "udp+local://1.1.1.1",
        };
        return presets;
    }

    bool Remember(QStringList& history, const QStringList& presets, const QString& server) {
        const auto value = server.trimmed();
        if (value.isEmpty() || presets.contains(value)) return false;
        if (!history.isEmpty() && history.first() == value) return false;
        history.removeAll(value);
        history.prepend(value);
        while (history.size() > maxEntries) history.removeLast();
        return true;
    }
}

RouteDnsEditor::RouteDnsEditor(const Configs::RouteProfile& profile, QWidget* parent) : QWidget(parent) {
    customDraft = profile.dns.value_or(Configs::RouteDns::Global());
    opened = customDraft;

    auto* layout = new QVBoxLayout(this);

    auto* modeRow = new QHBoxLayout();
    globalRadio = new QRadioButton(tr("Use the global DNS settings"), this);
    globalRadio->setToolTip(tr("The servers set in Network Settings > DNS."));
    customRadio = new QRadioButton(tr("Use custom DNS settings"), this);
    customRadio->setToolTip(tr("These servers replace the global ones while this routing profile is in use."));
    modeRow->addWidget(globalRadio);
    modeRow->addWidget(customRadio);
    modeRow->addStretch();
    layout->addLayout(modeRow);

    fields = new QWidget(this);
    auto* grid = new QGridLayout(fields);
    grid->setContentsMargins(0, 0, 0, 0);

    const QString serverHint = tr("DNS servers, e.g. https://1.1.1.1/dns-query, https+local://1.1.1.1/dns-query, or quic+local://dns.adguard-dns.com.");
    const auto& settings = *Configs::dataManager->settingsRepo;

    auto* remoteLabel = new QLabel(tr("Remote DNS"), fields);
    remoteLabel->setToolTip(serverHint);
    remoteDns = new DnsServerListEdit(fields);
    remoteDns->setPresets(DnsServerHistory::RemotePresets());
    remoteDns->setRecent(settings.remote_dns_history);
    remoteLabel->setBuddy(remoteDns);
    remoteDisableIPv6 = new QCheckBox(tr("Disable IPv6"), fields);
    remoteDisableIPv6->setToolTip(tr("Answer AAAA queries sent to this server with an empty result."));
    auto* remoteColumn = new QVBoxLayout();
    remoteColumn->addWidget(remoteDns);
    remoteColumn->addWidget(remoteDisableIPv6);
    grid->addWidget(remoteLabel, 0, 0, Qt::AlignTop);
    grid->addLayout(remoteColumn, 0, 1);

    auto* directLabel = new QLabel(tr("Direct DNS"), fields);
    directLabel->setToolTip(serverHint);
    directDns = new DnsServerListEdit(fields);
    directDns->setPresets(DnsServerHistory::DirectPresets());
    directDns->setRecent(settings.direct_dns_history);
    directDns->setPrimaryNote(true);
    directLabel->setBuddy(directDns);
    directDisableIPv6 = new QCheckBox(tr("Disable IPv6"), fields);
    directDisableIPv6->setToolTip(remoteDisableIPv6->toolTip());
    auto* directColumn = new QVBoxLayout();
    directColumn->addWidget(directDns);
    directColumn->addWidget(directDisableIPv6);
    grid->addWidget(directLabel, 1, 0, Qt::AlignTop);
    grid->addLayout(directColumn, 1, 1);
    // A top-aligned label beside a tall field: 7/4 of its own height centers its text on the first row.
    for (auto* label : {remoteLabel, directLabel}) {
        label->ensurePolished();
        label->setMinimumHeight(label->sizeHint().height() * 7 / 4);
    }

    dnsRouting = new QCheckBox(tr("Enable DNS routing"), fields);
    dnsRouting->setToolTip(tr("Domains this profile sends direct are resolved with the direct DNS too."));
    grid->addWidget(dnsRouting, 2, 1);
    grid->setColumnStretch(1, 1);
    fields->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);
    layout->addWidget(fields);
    layout->addStretch(1);

    showDns(profile.customDns ? customDraft : Configs::RouteDns::Global());
    (profile.customDns ? customRadio : globalRadio)->setChecked(true);
    syncState();

    connect(customRadio, &QRadioButton::toggled, this, [this](bool custom) {
        if (custom) {
            showDns(customDraft);
        } else {
            customDraft = shownDns();
            showDns(Configs::RouteDns::Global());
        }
        syncState();
    });
}

void RouteDnsEditor::bindTo(Validation::Form* form) {
    remoteDns->bindTo(form, tr("Remote DNS"));
    directDns->bindTo(form, tr("Direct DNS"));
    connect(customRadio, &QRadioButton::toggled, form, [form] { form->refresh(); });
}

void RouteDnsEditor::applyTo(Configs::RouteProfile& profile) const {
    writeTo(profile);
    if (!profile.dns) return;
    const auto& values = *profile.dns;

    auto& settings = *Configs::dataManager->settingsRepo;
    bool remembered = false;
    if (values.remote_dns != opened.remote_dns &&
        DnsServerHistory::Remember(settings.remote_dns_history, DnsServerHistory::RemotePresets(), values.remote_dns))
        remembered = true;
    if (values.direct_dns != opened.direct_dns &&
        DnsServerHistory::Remember(settings.direct_dns_history, DnsServerHistory::DirectPresets(), values.direct_dns))
        remembered = true;
    if (remembered) settings.Save();
}

void RouteDnsEditor::writeTo(Configs::RouteProfile& profile) const {
    profile.customDns = customRadio->isChecked();
    const auto values = profile.customDns ? shownDns() : customDraft;
    // Untouched seed values stay unstored, so a later switch to custom starts from the global settings of that time.
    if (!profile.customDns && !profile.dns && values == opened) return;
    profile.dns = values;
}

void RouteDnsEditor::showDns(const Configs::RouteDns& dns) const {
    remoteDns->setServers(dns.remote_dns);
    remoteDisableIPv6->setChecked(dns.remote_dns_disable_ipv6);
    directDns->setServers(dns.direct_dns);
    directDisableIPv6->setChecked(dns.direct_dns_disable_ipv6);
    dnsRouting->setChecked(dns.enable_dns_routing);
}

Configs::RouteDns RouteDnsEditor::shownDns() const {
    Configs::RouteDns dns;
    dns.remote_dns = remoteDns->servers();
    dns.remote_dns_disable_ipv6 = remoteDisableIPv6->isChecked();
    dns.direct_dns = directDns->servers();
    dns.direct_dns_disable_ipv6 = directDisableIPv6->isChecked();
    dns.enable_dns_routing = dnsRouting->isChecked();
    return dns;
}

void RouteDnsEditor::syncState() const {
    fields->setEnabled(customRadio->isChecked());
}
