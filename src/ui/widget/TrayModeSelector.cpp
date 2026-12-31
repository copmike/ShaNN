#include "include/ui/widget/TrayModeSelector.hpp"

#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QListWidget>
#include <QListWidgetItem>
#include <QPushButton>
#include <QVBoxLayout>

namespace {
    enum ModeAction {
        ActionSystemProxy = 1,
        ActionTun,
        ActionProxyOnly,
    };
    constexpr int RoleAction = Qt::UserRole;
}

TrayModeSelector::TrayModeSelector(Callbacks cb, QWidget *parent)
    : TrayPopupFrame(parent, /*showSearch=*/false), m_cb(std::move(cb)) {
    setMinimumWidth(260);
    setAccessibleName(tr("Connection mode"));

    auto *header = new QHBoxLayout();
    m_title = new QLabel(tr("Connection mode"), m_card);
    m_title->setStyleSheet(QStringLiteral("font-weight:600; border:none;"));
    header->addWidget(m_title, 1);
    header->addWidget(createCloseButton());
    m_cardLayout->addLayout(header);

    auto *list = new QListWidget(m_card);
    list->setUniformItemSizes(true);
    list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    list->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    list->setAccessibleName(tr("Connection modes"));
    m_cardLayout->addWidget(list, 1);
    setListWidget(list);

    connect(m_list, &QListWidget::itemClicked, this, [this](QListWidgetItem *it) { activateItem(it); });
}

void TrayModeSelector::rebuild() {
    m_list->clear();
    const bool sysProxy = m_cb.isSystemProxy && m_cb.isSystemProxy();
    const bool tun = m_cb.isTun && m_cb.isTun();
    const bool proxyOnly = !sysProxy && !tun;

    auto addRow = [this](int action, const QString &name, bool active) {
        const QString label = (active ? QStringLiteral("✓ ") : QStringLiteral("   ")) + name;
        auto *it = new QListWidgetItem(label, m_list);
        it->setData(RoleAction, action);
        it->setData(Qt::AccessibleTextRole, active ? tr("Active: %1").arg(name) : name);
    };

    addRow(ActionSystemProxy, tr("System proxy"), sysProxy);
    addRow(ActionTun, tr("Tun mode"), tun);
    addRow(ActionProxyOnly, tr("Proxy only"), proxyOnly);

    const int rowH = m_list->sizeHintForRow(0);
    const int contentH = (rowH > 0 ? rowH : 28) * m_list->count() + m_list->frameWidth() * 2 + 6;
    m_list->setFixedHeight(contentH);

    // Focus the active mode (or System proxy if both are enabled) for quick keyboard toggling.
    if (tun && !sysProxy) m_list->setCurrentRow(1);
    else if (proxyOnly) m_list->setCurrentRow(2);
    else m_list->setCurrentRow(0);
}

void TrayModeSelector::activateItem(QListWidgetItem *it) {
    if (!it) return;
    const int action = it->data(RoleAction).toInt();
    const auto cb = m_cb;
    const bool sysProxy = cb.isSystemProxy && cb.isSystemProxy();
    const bool tun = cb.isTun && cb.isTun();

    // Close first so any privilege prompt (e.g., pkexec for Tun) is never obscured by the popup.
    close();

    if (action == ActionSystemProxy) {
        if (cb.setSystemProxy) cb.setSystemProxy(!sysProxy);
    } else if (action == ActionTun) {
        if (cb.setTun) cb.setTun(!tun);
    } else if (action == ActionProxyOnly) {
        if (sysProxy && cb.setSystemProxy) cb.setSystemProxy(false);
        if (tun && cb.setTun) cb.setTun(false);
    }
}

void TrayModeSelector::preparePopup() {
    rebuild();
}

bool TrayModeSelector::eventFilter(QObject *obj, QEvent *e) {
    if (e->type() == QEvent::KeyPress && obj == m_list) {
        auto *ke = static_cast<QKeyEvent *>(e);
        if (ke->key() == Qt::Key_Return || ke->key() == Qt::Key_Enter || ke->key() == Qt::Key_Space) {
            activateItem(m_list->currentItem());
            return true;
        }
    }
    return TrayPopupFrame::eventFilter(obj, e);
}
