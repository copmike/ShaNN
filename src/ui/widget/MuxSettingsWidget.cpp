#include "include/ui/widget/MuxSettingsWidget.h"

#include "include/ui/utils/GuiUtils.hpp"
#include "include/ui/utils/ValidationForm.h"

#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QGridLayout>
#include <QIntValidator>
#include <QLabel>
#include <QLineEdit>
#include <QVBoxLayout>

namespace {
    QString muxPositiveText(const int value) {
        return value > 0 ? QString::number(value) : QString();
    }

    QLabel *addMuxField(QWidget *owner, QGridLayout *grid, int row, int column, const QString &name, const QString &text, QWidget *field) {
        auto *label = new QLabel(text, owner);
        label->setObjectName(name);
        label->setBuddy(field);
        grid->addWidget(label, row, column);
        grid->addWidget(field, row, column + 1);
        return label;
    }

    QString muxFieldName(const QString &labelPrefix, const QLabel *label) {
        return labelPrefix.isEmpty() ? label->text() : QStringLiteral("%1 %2").arg(labelPrefix, label->text());
    }

    template <typename Editor, typename Settings>
    void openMuxDialog(QWidget *parent, const QString &title, const Settings &settings, std::function<void(const Settings &)> done) {
        auto *dialog = new QDialog(parent);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(title);
        auto *layout = new QVBoxLayout(dialog);
        auto *editor = new Editor(dialog);
        editor->setSettings(settings);
        layout->addWidget(editor);
        layout->addStretch(1);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, dialog);
        layout->addWidget(buttons);

        auto *form = new Validation::Form(dialog);
        form->attachStatus(buttons);
        editor->bindValidation(form);
        QObject::connect(buttons, &QDialogButtonBox::accepted, dialog, [dialog, form, editor, done = std::move(done)] {
            if (!form->validateAll()) return;
            done(editor->settings());
            dialog->accept();
        });
        QObject::connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        form->markAll();
        dialog->open();
    }
}

XrayMuxSettingsWidget::XrayMuxSettingsWidget(QWidget *parent) : QWidget(parent) {
    auto *grid = new QGridLayout(this);
    grid->setContentsMargins(0, 0, 0, 0);
    const auto countEdit = [this](int min) {
        auto *edit = new QLineEdit(this);
        edit->setValidator(new QIntValidator(min, Configs::kXrayMuxMaxCount, edit));
        return edit;
    };

    m_concurrency = countEdit(-1);
    m_concurrencyLabel = addMuxField(this, grid, 0, 0, "xray_mux_concurrency_l", tr("Concurrency"), m_concurrency);
    m_concurrencyLabel->setToolTip(tr("Streams per connection. 0: Xray's default 8; -1: TCP skips the mux."));
    m_maxConnections = countEdit(0);
    m_maxConnections->setPlaceholderText(tr("No limit"));
    m_maxConnectionsLabel = addMuxField(this, grid, 0, 2, "xray_mux_max_connections_l", tr("Max Connections"), m_maxConnections);
    m_maxConnectionsLabel->setToolTip(tr("Most connections for TCP and for XUDP each. Empty: no limit."));
    m_xudpConcurrency = countEdit(-1);
    m_xudpConcurrencyLabel = addMuxField(this, grid, 1, 0, "xray_mux_xudp_concurrency_l", tr("XUDP Concurrency"), m_xudpConcurrency);
    m_xudpConcurrencyLabel->setToolTip(tr("UDP streams per XUDP connection. 0: share the TCP mux; -1: a connection per flow."));
    m_xudpProxyUDP443 = new QComboBox(this);
    m_xudpProxyUDP443->addItems({tr("Reject"), tr("Allow"), tr("Skip")});
    auto *udp443Label = addMuxField(this, grid, 1, 2, "xray_mux_xudp_proxy_udp443_l", tr("UDP/443"), m_xudpProxyUDP443);
    udp443Label->setToolTip(tr("How the mux handles UDP to port 443 (QUIC). Default: Reject."));
    grid->setColumnStretch(1, 1);
    grid->setColumnStretch(3, 1);
    ADD_ASTERISK(this)
}

void XrayMuxSettingsWidget::setSettings(const Configs::XrayMuxSettings &settings) {
    m_concurrency->setText(QString::number(settings.concurrency));
    m_maxConnections->setText(muxPositiveText(settings.max_connections));
    m_xudpConcurrency->setText(QString::number(settings.xudp_concurrency));
    m_xudpProxyUDP443->setCurrentIndex(qMax(0, Configs::xrayXudpProxyUDP443Modes.indexOf(settings.xudp_proxy_udp443)));
}

Configs::XrayMuxSettings XrayMuxSettingsWidget::settings() const {
    Configs::XrayMuxSettings settings;
    settings.concurrency = m_concurrency->text().trimmed().toInt();
    settings.max_connections = m_maxConnections->text().trimmed().toInt();
    settings.xudp_concurrency = m_xudpConcurrency->text().trimmed().toInt();
    settings.xudp_proxy_udp443 = Configs::xrayXudpProxyUDP443Modes.value(m_xudpProxyUDP443->currentIndex());
    return settings;
}

void XrayMuxSettingsWidget::bindValidation(Validation::Form *form, const QString &labelPrefix) {
    using namespace Validation;
    const auto name = [&labelPrefix](const QLabel *label) { return muxFieldName(labelPrefix, label); };
    form->bind(m_concurrency, Rules::Int(-1, Configs::kXrayMuxMaxCount, Empty::Required)).label(name(m_concurrencyLabel));
    form->bind(m_maxConnections, Rules::Int(0, Configs::kXrayMuxMaxCount)).label(name(m_maxConnectionsLabel));
    form->bind(m_xudpConcurrency, Rules::Int(-1, Configs::kXrayMuxMaxCount, Empty::Required)).label(name(m_xudpConcurrencyLabel));
}

void XrayMuxSettingsWidget::openDialog(QWidget *parent, const Configs::XrayMuxSettings &settings,
                                       std::function<void(const Configs::XrayMuxSettings &)> done) {
    openMuxDialog<XrayMuxSettingsWidget>(parent, tr("Custom Multiplex"), settings, std::move(done));
}
