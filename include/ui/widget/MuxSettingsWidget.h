#pragma once

#include <QWidget>

#include <functional>

#include "include/configs/common/xrayMultiplex.h"

class QComboBox;
class QLabel;
class QLineEdit;

namespace Validation {
    class Form;
}

// Editor for one Xray mux setup: the Preset Settings tab and a profile's Custom mux.
class XrayMuxSettingsWidget : public QWidget {
    Q_OBJECT

public:
    explicit XrayMuxSettingsWidget(QWidget *parent = nullptr);

    void setSettings(const Configs::XrayMuxSettings &settings);
    [[nodiscard]] Configs::XrayMuxSettings settings() const;
    void bindValidation(Validation::Form *form, const QString &labelPrefix = {});

    static void openDialog(QWidget *parent, const Configs::XrayMuxSettings &settings,
                           std::function<void(const Configs::XrayMuxSettings &)> done);

private:
    QLabel *m_concurrencyLabel = nullptr;
    QLineEdit *m_concurrency = nullptr;
    QLabel *m_maxConnectionsLabel = nullptr;
    QLineEdit *m_maxConnections = nullptr;
    QLabel *m_xudpConcurrencyLabel = nullptr;
    QLineEdit *m_xudpConcurrency = nullptr;
    QComboBox *m_xudpProxyUDP443 = nullptr;
};
