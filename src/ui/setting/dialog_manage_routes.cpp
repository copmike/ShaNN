#include "include/ui/setting/dialog_manage_routes.h"

#include <QClipboard>

#include "include/ui/utils/GuiUtils.hpp"

#include <QFile>
#include <QHostAddress>
#include <QMessageBox>
#include <QPointer>
#include <QShortcut>
#include <QTimer>
#include <QToolTip>
#include <QDialog>
#include <QTextEdit>
#include <QPlainTextEdit>
#include <QCheckBox>
#include <QScreen>
#include <QStyle>
#include <QGridLayout>
#include <QFormLayout>
#include <QGroupBox>
#include <QLineEdit>
#include <QVBoxLayout>
#include <QLabel>
#include <QRegularExpression>
#include <QDialogButtonBox>
#include <QApplication>
#include <QGuiApplication>
#include <QPainter>
#include <QRadioButton>
#include <QStyledItemDelegate>

#include <algorithm>
#include <climits>

#include "include/configs/generate.h"
#include "include/configs/common/xrayStreamSetting.h"
#include "include/configs/sub/RouteUpdater.hpp"

#include "include/database/GroupsRepo.h"
#include "include/database/RoutesRepo.h"
#include "include/engine/services/ImportService.h"
#include "include/engine/services/RouteService.h"
#include "include/engine/services/SettingsService.h"
#include "include/ui/mainwindow.h"
#include "include/ui/setting/RouteDnsEditor.h"

namespace {
    // Names and notes from shared or fetched profiles must not render as rich text.
    void manageRoutesPlainBox(QWidget *parent, QMessageBox::Icon icon, const QString &title, const QString &text, const QString &details = {}) {
        QMessageBox box(icon, title, text, QMessageBox::Ok, parent);
        box.setTextFormat(Qt::PlainText);
        if (!details.isEmpty()) box.setDetailedText(details);
        box.exec();
    }

    // Only one profile is in use, so its mark is the theme's own radio button, drawn where the style puts the check box:
    // that keeps the stock hit area, Space toggling and the text's place.
    class ManageRoutesRadioDelegate : public QStyledItemDelegate {
    public:
        // The hidden button lets style sheet QRadioButton::indicator rules match.
        explicit ManageRoutesRadioDelegate(QAbstractItemView *view) : QStyledItemDelegate(view), radio(new QRadioButton(view->viewport())) {
            radio->hide();
        }

        void paint(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const override {
            QStyleOptionViewItem item(option);
            initStyleOption(&item, index);
            if (!(item.features & QStyleOptionViewItem::HasCheckIndicator) || (item.features & QStyleOptionViewItem::HasDecoration)) {
                QStyledItemDelegate::paint(painter, option, index);
                return;
            }
            const QWidget *widget = item.widget;
            QStyle *style = widget != nullptr ? widget->style() : QApplication::style();
            const QRect slot = style->subElementRect(QStyle::SE_ItemViewItemCheckIndicator, &item, widget);
            const bool checked = item.checkState == Qt::Checked;
            item.features &= ~QStyleOptionViewItem::HasCheckIndicator;
            item.features |= QStyleOptionViewItem::HasDecoration;
            item.decorationSize = QSize(style->pixelMetric(QStyle::PM_IndicatorWidth, &item, widget), style->pixelMetric(QStyle::PM_IndicatorHeight, &item, widget));
            item.icon = QIcon();
            style->drawControl(QStyle::CE_ItemViewItem, &item, painter, widget);

            QStyle *radioStyle = radio->style();
            QStyleOptionButton button;
            button.initFrom(radio);
            // One button stands in for every row: through styleObject, windows11/vista would animate between rows' states.
            button.styleObject = nullptr;
            // The button's own class palette can differ from the list's (Fusion dark fills it with the accent).
            button.palette = item.palette;
            button.direction = item.direction;
            button.state = (item.state & (QStyle::State_Enabled | QStyle::State_Active | QStyle::State_MouseOver)) | (checked ? QStyle::State_On : QStyle::State_Off);
            const QSize size(radioStyle->pixelMetric(QStyle::PM_ExclusiveIndicatorWidth, &button, radio),
                             radioStyle->pixelMetric(QStyle::PM_ExclusiveIndicatorHeight, &button, radio));
            // Centred on the check box's own rect: that is where a click toggles.
            button.rect = QStyle::alignedRect(item.direction, Qt::AlignCenter, size, slot);
            radioStyle->drawPrimitive(QStyle::PE_IndicatorRadioButton, &button, painter, radio);
        }

    private:
        QRadioButton *radio;
    };
}

void DialogManageRoutes::reloadProfileItems() {
    if (chainList.empty()) {
        MessageBoxWarning(tr("Invalid state"), tr("The list of routing profiles is empty, this should be an unreachable state, crashes may occur now"));
        return;
    }

    if (!chainList.contains(currentRoute)) currentRoute = chainList[0];
    // Or itemChanged would see the half-built list.
    const QSignalBlocker blocker(ui->route_profiles);
    ui->route_profiles->clear();
    for (const auto &item: chainList) {
        QListWidgetItem *row = nullptr;
        if (const auto owner = Configs::dataManager->groupsRepo->GetGroup(item->source_gid); owner != nullptr && owner->import_sub_route) {
            row = new QListWidgetItem(tr("%1 (updated by subscription \"%2\")").arg(item->name, owner->name), ui->route_profiles);
            row->setToolTip(tr("Each update of \"%1\" overwrites this profile's rules.").arg(owner->name));
        } else {
            row = new QListWidgetItem(item->name, ui->route_profiles);
        }
        row->setFlags(row->flags() | Qt::ItemIsUserCheckable);
        row->setCheckState(item == currentRoute ? Qt::Checked : Qt::Unchecked);
    }
}

// The checked profile is the one in use, so checking another moves the mark and unchecking it puts it back.
void DialogManageRoutes::syncRouteChecks(QListWidgetItem *changed) {
    const int row = ui->route_profiles->row(changed);
    if (row < 0 || row >= chainList.size()) return;
    if (changed->checkState() == Qt::Checked) currentRoute = chainList[row];
    const QSignalBlocker blocker(ui->route_profiles);
    for (int i = 0; i < ui->route_profiles->count() && i < chainList.size(); ++i) {
        ui->route_profiles->item(i)->setCheckState(chainList[i] == currentRoute ? Qt::Checked : Qt::Unchecked);
    }
}

DialogManageRoutes::DialogManageRoutes(QWidget *parent) : QDialog(parent), ui(new Ui::DialogManageRoutes) {
    snapshot_ = *Configs::dataManager->settingsRepo;
    ui->setupUi(this);
    form = new Validation::Form(this);
    form->attachStatus(ui->buttonBox);
    auto profiles =Configs::dataManager->routesRepo->GetAllRouteProfiles();
    for (const auto &item: profiles) {
        chainList << item;
    }
    if (chainList.empty()) {
        auto defaultChain = Configs::RouteProfile::GetDefaultChain();
        if (const auto error = Engine::RouteService::Add(defaultChain)) MW_show_log(error->message);
        chainList.append(defaultChain);
    }
    currentRoute = Configs::dataManager->routesRepo->GetRouteProfile(snapshot_.current_route_id);
    if (currentRoute == nullptr) currentRoute = chainList[0];

    // Both strategy pickers must stay on one shared item order.
    ui->default_domain_strategy->addItems(Configs::DomainStrategy::DomainStrategy);
    ui->domainStrategyCombo->addItems(Configs::DomainStrategy::DomainStrategy);
    S_LOAD_INT_ENABLE(route_auto_update, route_auto_update_enable)
    S_LOAD_COMBO_STRING(default_domain_strategy)
    ui->domainStrategyCombo->setCurrentText(snapshot_.resolve_domain_strategy);
    ui->remote_dns->setPresets(DnsServerHistory::RemotePresets());
    ui->remote_dns->setRecent(snapshot_.remote_dns_history);
    ui->remote_dns->setServers(snapshot_.remote_dns);
    S_LOAD_BOOL(remote_dns_disable_ipv6)
    ui->direct_dns->setPresets(DnsServerHistory::DirectPresets());
    ui->direct_dns->setRecent(snapshot_.direct_dns_history);
    ui->direct_dns->setPrimaryNote(true);
    ui->direct_dns->setServers(snapshot_.direct_dns);
    S_LOAD_BOOL(direct_dns_disable_ipv6)
    // A top-aligned label beside a tall field: 7/4 of its own height centers its text on the first row.
    for (auto *label : {ui->label_9, ui->label_8}) {
        label->ensurePolished();
        label->setMinimumHeight(label->sizeHint().height() * 7 / 4);
    }
    S_LOAD_BOOL(enable_dns_routing)
    S_LOAD_BOOL(dns_fake_enable)
    S_LOAD_BOOL(dns_use_system_hosts)
    S_LOAD_BOOL(dns_skip_hosts_when_fake_enable)
    const auto syncFakeDns = [this](bool enabled) {
        ui->dns_skip_hosts_when_fake_enable->setEnabled(enabled);
    };
    syncFakeDns(ui->dns_fake_enable->isChecked());
    connect(ui->dns_fake_enable, &QCheckBox::toggled, this, syncFakeDns);
    ui->xray_happy_eyeballs_success_definition->addItems(Configs::XrayHappyEyeballsSuccessDefinitions);
    S_LOAD_BOOL(xray_happy_eyeballs_enable)
    S_LOAD_BOOL(xray_happy_eyeballs_prioritize_ipv6)
    ui->xray_happy_eyeballs_try_delay_ms->setValue(snapshot_.xray_happy_eyeballs_try_delay_ms);
    ui->xray_happy_eyeballs_interleave->setValue(snapshot_.xray_happy_eyeballs_interleave);
    ui->xray_happy_eyeballs_max_concurrent_try->setValue(snapshot_.xray_happy_eyeballs_max_concurrent_try);
    ui->xray_happy_eyeballs_success_definition->setCurrentText(snapshot_.xray_happy_eyeballs_success_definition);
    S_LOAD_BOOL(xray_happy_eyeballs_assurance_first_interleave)
    const auto syncHappyEyeballs = [this](bool enabled) {
        ui->xray_happy_eyeballs_prioritize_ipv6->setEnabled(enabled);
        ui->label_he_try_delay->setEnabled(enabled);
        ui->xray_happy_eyeballs_try_delay_ms->setEnabled(enabled);
        ui->label_he_interleave->setEnabled(enabled);
        ui->xray_happy_eyeballs_interleave->setEnabled(enabled);
        ui->label_he_max_concurrent->setEnabled(enabled);
        ui->xray_happy_eyeballs_max_concurrent_try->setEnabled(enabled);
        ui->label_he_success->setEnabled(enabled);
        ui->xray_happy_eyeballs_success_definition->setEnabled(enabled);
        ui->xray_happy_eyeballs_assurance_first_interleave->setEnabled(enabled);
    };
    syncHappyEyeballs(ui->xray_happy_eyeballs_enable->isChecked());
    connect(ui->xray_happy_eyeballs_enable, &QCheckBox::toggled, this, syncHappyEyeballs);
    ui->route_profiles->setItemDelegate(new ManageRoutesRadioDelegate(ui->route_profiles));
    // The order is saved on OK, with the rest of the window.
    connect(ui->route_profiles, &ReorderListWidget::reorderRequested, this, [this](int from, int to) {
        if (from < 0 || from >= chainList.size() || to < 0 || to >= chainList.size()) return;
        chainList.move(from, to);
        reloadProfileItems();
        ui->route_profiles->setCurrentRow(to);
    });
    reloadProfileItems();

    connect(ui->route_profiles, &QListWidget::itemDoubleClicked, this, [=,this](const QListWidgetItem* item){
        on_edit_route_clicked();
    });

    connect(ui->route_profiles, &QListWidget::itemChanged, this, &DialogManageRoutes::syncRouteChecks);
    ui->ip_lists_box->hide();

    deleteShortcut = new QShortcut(QKeySequence(Qt::Key_Delete), ui->route_profiles);
    deleteShortcut->setContext(Qt::WidgetWithChildrenShortcut);

    connect(deleteShortcut, &QShortcut::activated, this, [=,this]{
        on_delete_route_clicked();
    });

    // Scoped to the list, or these would hijack copy/paste in the dialog's text fields.
    auto exportShortcut = new QShortcut(QKeySequence::Copy, ui->route_profiles);
    exportShortcut->setContext(Qt::WidgetWithChildrenShortcut);
    connect(exportShortcut, &QShortcut::activated, this, [=,this]{
        on_export_route_clicked();
    });

    auto importShortcut = new QShortcut(QKeySequence::Paste, ui->route_profiles);
    importShortcut->setContext(Qt::WidgetWithChildrenShortcut);
    connect(importShortcut, &QShortcut::activated, this, [=,this]{
        on_import_route_clicked();
    });

    ui->remote_dns->bindTo(form, ui->label_9->text());
    ui->direct_dns->bindTo(form, ui->label_8->text());
    form->bind(ui->route_auto_update, Validation::Rules::Int(30, 525600, Validation::Empty::Required))
        .when([this] { return ui->route_auto_update_enable->isChecked(); });
    connect(ui->route_auto_update_enable, &QAbstractButton::toggled, form, [this] { form->refresh(); });
    form->markAll();

    ADD_ASTERISK(this)
    // The size it was last closed at, which the layout still grows to its minimum; else the .ui geometry, grown once a translation outgrows it.
    const QStringList savedSize = snapshot_.routing_settings_size.split('x');
    QSize initialSize = savedSize.size() == 2 ? QSize(savedSize[0].toInt(), savedSize[1].toInt()) : QSize();
    if (initialSize.isEmpty()) initialSize = sizeHint().expandedTo(size());
    if (const QScreen *scr = screen() != nullptr ? screen() : QGuiApplication::primaryScreen())
        resize(initialSize.boundedTo(scr->availableGeometry().size()));
    else
        resize(initialSize);
    connect(this, &QDialog::finished, this, [this] {
        if (windowState() & (Qt::WindowMaximized | Qt::WindowFullScreen)) return;
        const auto &settings = Configs::dataManager->settingsRepo;
        settings->routing_settings_size = QStringLiteral("%1x%2").arg(width()).arg(height());
        settings->Save();
    });
}

DialogManageRoutes::~DialogManageRoutes() {
    if (routeUpdateCancel) *routeUpdateCancel = true;
    delete ui;
}

void DialogManageRoutes::accept() {
    if (!form->validateAll()) return;
    if (chainList.empty()) {
        MessageBoxInfo(tr("Invalid settings"), tr("Routing profile cannot be empty"));
        return;
    }

    Configs::SettingsValues proposed = snapshot_;
    S_SAVE_INT_ENABLE(route_auto_update, route_auto_update_enable)
    proposed.resolve_domain_strategy = ui->domainStrategyCombo->currentText();
    S_SAVE_COMBO_STRING(default_domain_strategy)
    const auto remoteDns = ui->remote_dns->servers();
    const auto directDns = ui->direct_dns->servers();
    if (remoteDns != snapshot_.remote_dns)
        DnsServerHistory::Remember(proposed.remote_dns_history, DnsServerHistory::RemotePresets(), remoteDns);
    if (directDns != snapshot_.direct_dns)
        DnsServerHistory::Remember(proposed.direct_dns_history, DnsServerHistory::DirectPresets(), directDns);
    proposed.remote_dns = remoteDns;
    S_SAVE_BOOL(remote_dns_disable_ipv6)
    proposed.direct_dns = directDns;
    S_SAVE_BOOL(direct_dns_disable_ipv6)
    S_SAVE_BOOL(enable_dns_routing)
    S_SAVE_BOOL(dns_fake_enable)
    S_SAVE_BOOL(dns_use_system_hosts)
    S_SAVE_BOOL(dns_skip_hosts_when_fake_enable)
    S_SAVE_BOOL(xray_happy_eyeballs_enable)
    S_SAVE_BOOL(xray_happy_eyeballs_prioritize_ipv6)
    proposed.xray_happy_eyeballs_try_delay_ms = ui->xray_happy_eyeballs_try_delay_ms->value();
    proposed.xray_happy_eyeballs_interleave = ui->xray_happy_eyeballs_interleave->value();
    proposed.xray_happy_eyeballs_max_concurrent_try = ui->xray_happy_eyeballs_max_concurrent_try->value();
    proposed.xray_happy_eyeballs_success_definition = ui->xray_happy_eyeballs_success_definition->currentText();
    S_SAVE_BOOL(xray_happy_eyeballs_assurance_first_interleave)

    QList<std::shared_ptr<Configs::RouteProfile>> changed;
    for (const auto &route : chainList) {
        if (route->id < 0 || editedIds.contains(route->id)) changed << route;
    }
    if (const auto error = Engine::RouteService::Commit(changed, removedIds, chainList)) {
        MessageBoxWarning(windowTitle(), SaveRefusalText(*error));
        return;
    }
    editedIds.clear();
    removedIds.clear();
    // After Commit: the selected profile may be a new one, which only now has an id.
    proposed.current_route_id = currentRoute->id;
    if (const auto error = Engine::SettingsService::ApplyEdit(snapshot_, proposed, {.interactive = true})) {
        MessageBoxWarning(windowTitle(), SettingsApplyErrorText(*error));
        return;
    }

    QDialog::accept();
}

void DialogManageRoutes::on_new_route_clicked() {
    QMenu menu(this);
    menu.addAction(tr("Structured profile"));
    auto* remoteAct = menu.addAction(tr("Remote profile"));
    auto* chosen = menu.exec(ui->new_route->mapToGlobal(QPoint(0, ui->new_route->height())));
    if (chosen == nullptr) return;

    auto newProfile = Configs::dataManager->routesRepo->NewRouteProfile();
    auto onCreated = [=, this](const std::shared_ptr<Configs::RouteProfile>& chain) {
        chainList << chain;
        // Saved at once: Cancel here must not undo the editor's Save.
        if (const auto error = Engine::RouteService::Commit({chain}, {})) MessageBoxWarning(windowTitle(), SaveRefusalText(*error));
        reloadProfileItems();
    };
    if (chosen == remoteAct) newProfile->isRemote = true;
    routeChainWidget = new RouteItem(this, newProfile);
    routeChainWidget->setAttribute(Qt::WA_DeleteOnClose);
    routeChainWidget->setWindowModality(Qt::ApplicationModal);
    routeChainWidget->show();
    connect(routeChainWidget, &RouteItem::settingsChanged, this, onCreated);
}

void DialogManageRoutes::on_export_route_clicked()
{
    auto idx = ui->route_profiles->currentRow();
    if (idx < 0) return;

    QString warnings;
    QApplication::clipboard()->setText(chainList[idx]->ToShareLink(&warnings));
    if (!warnings.isEmpty()) manageRoutesPlainBox(this, QMessageBox::Information, tr("Exported with warnings"), warnings.trimmed());

    QToolTip::showText(QCursor::pos(), tr("Copied!"), this);
    int r = ++tooltipID;
    QTimer::singleShot(1500, [=,this] {
        if (tooltipID != r) return;
        QToolTip::hideText();
    });
}

QString DialogManageRoutes::DnsNote(const Configs::RouteDns& dns)
{
    return tr("It uses its own DNS servers: remote %1, direct %2.").arg(dns.remote_dns, dns.direct_dns);
}

void DialogManageRoutes::applyImportedProfile(const std::shared_ptr<Configs::RouteProfile>& profile, bool wasOldArray)
{
    if (wasOldArray) {
        // A legacy rule array carries no name / default outbound, so it cannot be saved unedited.
        auto shell = Configs::dataManager->routesRepo->NewRouteProfile();
        shell->Rules = profile->Rules;
        routeChainWidget = new RouteItem(this, shell);
        routeChainWidget->setAttribute(Qt::WA_DeleteOnClose);
        routeChainWidget->setWindowModality(Qt::ApplicationModal);
        routeChainWidget->show();
        connect(routeChainWidget, &RouteItem::settingsChanged, this, [=, this](const std::shared_ptr<Configs::RouteProfile>& chain) {
            chainList << chain;
            // Saved at once: Cancel here must not undo the editor's Save.
            if (const auto error = Engine::RouteService::Commit({chain}, {})) MessageBoxWarning(windowTitle(), SaveRefusalText(*error));
            reloadProfileItems();
        });
    } else {
        chainList << profile;
        currentRoute = profile;
        reloadProfileItems();
    }
}

bool DialogManageRoutes::tryImportRemoteRoutesLink(const QString& text)
{
    bool wasRemoteRouteLink = false;
    QString error;
    auto profiles = Configs::RouteProfile::FromRemoteRoutesLink(text, &wasRemoteRouteLink, &error);
    if (!wasRemoteRouteLink) return false;

    if (profiles.isEmpty()) {
        MessageBoxWarning(tr("Add remote routing profiles"),
                          error.isEmpty() ? tr("No valid remote routing profiles in the link.") : error);
        return true;
    }

    QString prompt = tr("Add these remote routing profiles?") + "\n";
    for (int i = 0; i < profiles.size(); ++i) {
        prompt += QString("\n%1. %2  (%3: %4)")
                      .arg(i + 1)
                      .arg(profiles[i]->remoteURL, tr("auto update"), profiles[i]->autoUpdate ? tr("On") : tr("Off"));
    }
    QMessageBox box(QMessageBox::Question, tr("Add remote routing profiles"), prompt, QMessageBox::Yes | QMessageBox::No, this);
    box.setTextFormat(Qt::PlainText);
    if (box.exec() != QMessageBox::Yes) {
        return true; // it was a remoteRoute link; the user declined
    }

    for (const auto& p : profiles) chainList << p;
    reloadProfileItems();
    updateRemoteProfiles(profiles);
    return true;
}

void DialogManageRoutes::on_import_route_clicked()
{
    const QString clip = QApplication::clipboard()->text().trimmed();
    if (tryImportRemoteRoutesLink(clip)) return;
    if (!clip.isEmpty()) {
        QString fatal, warnings;
        bool wasOldArray = false;
        if (auto profile = Configs::RouteProfile::FromShareInput(clip, &fatal, &warnings, &wasOldArray)) {
            const QString what = wasOldArray ? tr("a routing rule list")
                                             : tr("routing profile \"%1\"").arg(profile->name);
            QString prompt = tr("Import %1 from the clipboard?").arg(what);
            if (const auto dns = profile->ActiveDns()) prompt += "\n\n" + DnsNote(*dns);
            if (!warnings.isEmpty()) prompt += "\n\n" + tr("Note:") + "\n" + warnings.trimmed();
            QMessageBox box(QMessageBox::Question, tr("Import from clipboard"), prompt,
                            QMessageBox::Yes | QMessageBox::No, this);
            box.setTextFormat(Qt::PlainText);
            if (box.exec() == QMessageBox::Yes) {
                applyImportedProfile(profile, wasOldArray);
                return;
            }
        }
    }

    auto w = new QDialog(this);
    w->setWindowTitle(tr("Import Routing Profile"));
    w->setWindowModality(Qt::ApplicationModal);

    auto layout = new QGridLayout(w);
    auto tEdit = new QTextEdit(w);
    tEdit->setPlaceholderText(tr("Paste a Throne route link, a remoteRoute link, a base64 blob, or a JSON rule array"));
    layout->addWidget(tEdit, 0, 0);

    auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, Qt::Horizontal, w);
    layout->addWidget(buttons, 1, 0);

    connect(buttons, &QDialogButtonBox::accepted, w, [=, this] {
        if (tryImportRemoteRoutesLink(tEdit->toPlainText())) { w->accept(); return; }
        QString fatal, warnings;
        bool wasOldArray = false;
        auto profile = Configs::RouteProfile::FromShareInput(tEdit->toPlainText(), &fatal, &warnings, &wasOldArray);
        if (!profile) {
            MessageBoxWarning(tr("Invalid input"), tr("Could not import this routing profile:\n") + fatal);
            return;
        }
        if (const auto dns = profile->ActiveDns()) warnings.prepend(DnsNote(*dns) + "\n");
        if (!warnings.isEmpty()) manageRoutesPlainBox(w, QMessageBox::Information, tr("Imported with warnings"), warnings.trimmed());
        applyImportedProfile(profile, wasOldArray);
        w->accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, w, &QDialog::reject);

    if (const QScreen *scr = screen() != nullptr ? screen() : QGuiApplication::primaryScreen())
        w->resize(QSize(520, 260).boundedTo(scr->availableGeometry().size()));
    else
        w->resize(520, 260);
    w->exec();
    w->deleteLater();
}

void DialogManageRoutes::on_clone_route_clicked() {
    auto idx = ui->route_profiles->currentRow();
    if (idx < 0) return;

    auto chainCopy = std::make_shared<Configs::RouteProfile>(*chainList[idx]);
    chainCopy->name = chainCopy->name + " clone";
    chainCopy->id = -1;
    // The clone is the user's own: the subscription keeps updating only the original.
    chainCopy->source_gid = -1;
    chainList.append(chainCopy);
    reloadProfileItems();
}

void DialogManageRoutes::on_edit_route_clicked() {
    auto idx = ui->route_profiles->currentRow();
    if (idx < 0) return;

    auto onEdited = [=, this](const std::shared_ptr<Configs::RouteProfile>& chain) {
        if (currentRoute == chainList[idx]) currentRoute = chain;
        chainList[idx] = chain;
        // Saved at once: Cancel here must not undo the editor's Save.
        if (const auto error = Engine::RouteService::Commit({chain}, {})) {
            editedIds.insert(chain->id);
            MessageBoxWarning(windowTitle(), SaveRefusalText(*error));
        } else {
            editedIds.remove(chain->id);
        }
        reloadProfileItems();
    };

    routeChainWidget = new RouteItem(this, chainList[idx]);
    routeChainWidget->setAttribute(Qt::WA_DeleteOnClose);
    routeChainWidget->setWindowModality(Qt::ApplicationModal);
    routeChainWidget->show();
    connect(routeChainWidget, &RouteItem::settingsChanged, this, onEdited);
}

void DialogManageRoutes::on_delete_route_clicked() {
    auto idx = ui->route_profiles->currentRow();
    if (idx < 0) return;
    if (chainList.size() == 1) {
        MessageBoxWarning(tr("Invalid operation"), tr("Routing Profiles cannot be empty, try adding another profile or editing this one"));
        return;
    }

    auto profileToDel = chainList[idx];
    chainList.removeAt(idx);
    if (profileToDel->id >= 0) removedIds << profileToDel->id;
    if (profileToDel == currentRoute) {
        currentRoute = chainList[0];
    }
    reloadProfileItems();
}

void DialogManageRoutes::on_update_route_clicked() {
    if (routeUpdateRunning) {
        QMenu menu(this);
        auto* cancelAct = menu.addAction(tr("Cancel"));
        auto* chosen = menu.exec(ui->update_route->mapToGlobal(QPoint(0, ui->update_route->height())));
        // Guard against the batch having finished while the menu was open.
        if (chosen == cancelAct && routeUpdateRunning) {
            *routeUpdateCancel = true;
            ui->update_route->setText(tr("Cancelling..."));
        }
        return;
    }

    const int idx = ui->route_profiles->currentRow();
    const bool selIsRemote = idx >= 0 && chainList[idx]->isRemote;

    QMenu menu(this);
    QAction* updateSelAct = selIsRemote ? menu.addAction(tr("Update selected")) : nullptr;
    auto* updateAllAct = menu.addAction(tr("Update all"));
    auto* chosen = menu.exec(ui->update_route->mapToGlobal(QPoint(0, ui->update_route->height())));
    if (chosen == nullptr) return;

    if (chosen == updateSelAct) {
        updateRemoteProfiles({chainList[idx]});
        return;
    }

    if (chosen == updateAllAct) {
        QList<std::shared_ptr<Configs::RouteProfile>> remotes;
        for (const auto& p : chainList) {
            if (p->isRemote && !p->remoteURL.trimmed().isEmpty()) remotes << p;
        }
        if (remotes.isEmpty()) {
            MessageBoxInfo(tr("No remote profiles"), tr("There are no remote routing profiles to update."));
            return;
        }
        updateRemoteProfiles(remotes);
    }
}

void DialogManageRoutes::updateRemoteProfiles(const QList<std::shared_ptr<Configs::RouteProfile>>& profiles) {
    if (routeUpdateRunning || profiles.isEmpty()) return;
    routeUpdateRunning = true;
    const auto cancel = std::make_shared<std::atomic<bool>>(false);
    routeUpdateCancel = cancel;
    const int total = profiles.size();
    // The entries may be the live routes a config build reads, so the worker updates copies.
    QList<std::shared_ptr<Configs::RouteProfile>> copies;
    for (const auto& p : profiles) copies << std::make_shared<Configs::RouteProfile>(*p);

    // The button stays enabled during the run so its click can offer Cancel (see the slot above).
    auto progressText = [total](int current) {
        return total <= 1 ? tr("Updating...") : tr("Updating (%1 / %2)").arg(current).arg(total);
    };
    ui->update_route->setText(progressText(1));

    // Closing the window deletes it mid-run: the worker sees the cancel flag, the UI callbacks the null pointer.
    QPointer<DialogManageRoutes> self(this);
    runOnNewThread([=, this] {
        QStringList failures;
        QStringList warned;
        QList<int> updated;
        for (int i = 0; i < copies.size(); ++i) {
            if (cancel->load()) break;
            const int current = i + 1;
            runOnUiThread([=, this] {
                if (self && routeUpdateRunning && !cancel->load())
                    ui->update_route->setText(progressText(current));
            });
            QString warnings;
            const QString err = RouteUpdate::UpdateProfile(copies[i], &warnings);
            if (err.isEmpty()) updated << i;
            else failures << (copies[i]->name + ": " + err);
            if (err.isEmpty() && !warnings.trimmed().isEmpty()) warned << (copies[i]->name + ":\n" + warnings.trimmed());
        }
        const int ok = static_cast<int>(updated.size());
        const bool cancelled = cancel->load();
        runOnUiThread([=, this] {
            if (!self) return;
            routeUpdateRunning = false;
            ui->update_route->setText(tr("Update"));
            for (const int i : updated) {
                // Gone once edited or deleted meanwhile: that edit wins.
                const auto index = chainList.indexOf(profiles[i]);
                if (index < 0) continue;
                if (currentRoute == profiles[i]) currentRoute = copies[i];
                chainList[index] = copies[i];
                editedIds.insert(copies[i]->id);
            }
            reloadProfileItems();
            const QString details = warned.join("\n\n");
            const QString note = warned.isEmpty() ? QString()
                                                  : "\n\n" + tr("%n profile(s) were updated with warnings; see the details.", "", static_cast<int>(warned.size()));
            if (cancelled) {
                manageRoutesPlainBox(this, QMessageBox::Information, tr("Update cancelled"),
                                     tr("Cancelled: updated %1 of %2, %3 failed.").arg(ok).arg(total).arg(failures.size()) + note, details);
            } else if (failures.isEmpty()) {
                manageRoutesPlainBox(this, QMessageBox::Information, tr("Update complete"),
                                     tr("Updated %1 remote routing profile(s).").arg(ok) + note, details);
            } else {
                manageRoutesPlainBox(this, QMessageBox::Warning, tr("Update finished with errors"),
                                     tr("Updated %1, failed %2:\n%3").arg(ok).arg(failures.size()).arg(failures.join("\n")) + note, details);
            }
        });
    });
}
