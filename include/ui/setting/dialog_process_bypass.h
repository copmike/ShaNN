#pragma once

#include <QDialog>
#include <QHash>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

#include "include/database/SettingsValues.h"
#include "include/engine/EditLocks.h"

class QLabel;
class QLineEdit;
class QListView;
class QPushButton;
class QSplitter;
class QToolButton;

namespace ProcessBypassUi {
    class BypassSwitch;
    class FilterPillBar;
    class RunningProcessModel;
    class RunningProcessDelegate;
    class BypassRuleModel;
    class BypassRuleDelegate;
}

class DialogProcessBypass : public QDialog {
    Q_OBJECT

public:
    explicit DialogProcessBypass(QWidget *parent = nullptr);
    ~DialogProcessBypass() override;

    enum class RuleScope {
        Name,
        Path,
        Folder,
    };

    struct RunningProcess {
        QString name;
        QString path;
        QString displayLabel;
        QString iconName;
        QList<quint32> pids;
        bool isDesktopApp = false;
        bool isActiveNetwork = false;
    };

    static RuleScope scopeOfRule(const QString &rule);
    static bool ruleMatchesProcess(const QString &rule, const QString &name, const QString &path);
    static QString normalizeRuleInput(const QString &raw);

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;

private slots:
    void refreshProcesses();
    void onMasterToggled(bool enabled);
    void onSearchChanged(const QString &text);
    void onFilterChanged(int index);
    void onAddManualRule();
    void onClearAllRules();
    void onSaveClicked();
    void onSaveAndReconnectClicked();

private:
    void setupUi();
    void applyTheme();
    void syncModels();
    void syncFooterAndButtons();
    bool hasChanges() const;
    bool commitChanges(bool reconnect);

    void toggleProcessExclusion(int filteredRow);
    void addRule(const QString &rule, const QString &knownPath = {});
    void removeRuleAt(int index);
    void cycleRuleScopeAt(int index);
    QString knownPathForRule(const QString &rule) const;

    Engine::EditLock m_settingsLock{Engine::EditTarget::Settings};
    Configs::SettingsValues m_snapshot;

    bool m_enabled = true;
    QStringList m_rules;
    // Remembers a rule's full executable path across Name -> Path -> Folder cycling even if the process exits.
    QHash<QString, QString> m_ruleKnownPaths;

    QList<RunningProcess> m_runningProcesses;
    int m_refreshGeneration = 0;
    bool m_refreshing = false;
    bool m_usedFallbackScan = false;

    // Header
    QLabel *m_titleLabel = nullptr;
    QLabel *m_subtitleLabel = nullptr;
    ProcessBypassUi::BypassSwitch *m_masterSwitch = nullptr;
    QLabel *m_switchStateLabel = nullptr;

    // Left pane (running processes)
    QWidget *m_leftPane = nullptr;
    QLabel *m_runningHeader = nullptr;
    QLabel *m_runningCountBadge = nullptr;
    QPushButton *m_refreshButton = nullptr;
    QLineEdit *m_searchEdit = nullptr;
    ProcessBypassUi::FilterPillBar *m_filterBar = nullptr;
    QListView *m_runningList = nullptr;
    QLabel *m_runningEmptyLabel = nullptr;
    QPushButton *m_switchToAllHint = nullptr;
    ProcessBypassUi::RunningProcessModel *m_runningModel = nullptr;
    ProcessBypassUi::RunningProcessDelegate *m_runningDelegate = nullptr;

    // Right pane (bypass list)
    QWidget *m_rightPane = nullptr;
    QLabel *m_bypassHeader = nullptr;
    QLabel *m_bypassCountBadge = nullptr;
    QPushButton *m_clearButton = nullptr;
    QLineEdit *m_manualInput = nullptr;
    QPushButton *m_addButton = nullptr;
    QListView *m_bypassList = nullptr;
    QLabel *m_bypassEmptyLabel = nullptr;
    ProcessBypassUi::BypassRuleModel *m_bypassModel = nullptr;
    ProcessBypassUi::BypassRuleDelegate *m_bypassDelegate = nullptr;

    QSplitter *m_splitter = nullptr;

    // Footer
    QLabel *m_footerStatusLabel = nullptr;
    QPushButton *m_cancelButton = nullptr;
    QPushButton *m_saveButton = nullptr;
    QPushButton *m_saveReconnectButton = nullptr;
};
