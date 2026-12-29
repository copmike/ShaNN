#pragma once

#include <QAbstractScrollArea>
#include <QColor>
#include <QFont>
#include <QList>
#include <QRegularExpression>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QTime>

#include <array>
#include <vector>

struct ThemeTokens;
class QMenu;
class QPalette;

namespace UiWidgets {

    enum class LogLevel : quint8 { Debug = 0, Info = 1, Warn = 2, Error = 3 };
    enum class LogKind : quint8 { Normal = 0, MilestoneStart = 1, MilestoneEnd = 2, Success = 3 };

    struct LogPalette {
        QColor canvas;
        QColor ink;
        QColor muted;
        QColor divider;
        QColor hoverFill;
        QColor selectionFill;
        QColor selectionRail;

        std::array<QColor, 4> levelInk;
        std::array<QColor, 4> levelPillFill;
        std::array<QColor, 4> levelPillBorder;
        std::array<QColor, 4> levelRowWash;

        QColor accent;
        QColor accentRowWash;
        QColor success;
        QColor successRowWash;
        QColor address;

        QColor sourceFill;
        QColor sourceBorder;
        QColor sourceInk;
        QColor chainGuide;

        QList<QColor> connections;
        QColor searchBg;
        QColor searchFg;

        static LogPalette FromTheme(const ThemeTokens &tokens, const QPalette &palette, bool darkMode);
    };

    struct ParsedLogLine {
        QString raw;
        QString fullTimestamp;
        QString shortTime;
        bool syntheticTime = false;
        LogLevel level = LogLevel::Info;
        LogKind kind = LogKind::Normal;
        QString sourcePrefix;
        QString sourceLeaf;
        bool sourceIsProfile = false;
        QString connectionIdText;
        quint64 connectionId = 0;
        QString body;
        QStringList chainHops;
    };

    ParsedLogLine ParseLogLine(const QString &raw, const QTime &arrivalTime = QTime::currentTime());

    class LogView : public QAbstractScrollArea {
        Q_OBJECT

    public:
        explicit LogView(QWidget *parent = nullptr);

        void setLogPalette(const LogPalette &palette);
        void setLogFont(const QFont &monoFont);
        void setSearchPattern(const QRegularExpression &pattern);

        void setEntries(QList<ParsedLogLine> entries);
        void appendEntries(const QList<ParsedLogLine> &entries);
        void removeLeadingEntries(int count);
        void clearEntries();
        int entryCount() const { return static_cast<int>(m_entries.size()); }

        void setFilterStatus(bool filterActive, int totalLineCount);

        void setWrapLines(bool wrap);
        bool wrapLines() const { return m_wrapLines; }

        void setFullTimestamps(bool full);
        bool fullTimestamps() const { return m_fullTimestamps; }

        void setExpandChains(bool expand);
        bool expandChains() const { return m_expandChains; }

        bool hasSelection() const { return !m_selectedRows.isEmpty(); }
        QString selectedRawText() const;
        QString selectedMessageText() const;
        QString allVisibleRawText() const;

        int rowAt(const QPoint &viewportPos) const;
        void scrollToBottom();

        QMenu *createContextMenu(const QPoint &viewportPos);

    public slots:
        void copy();
        void copyMessage();
        void copyAll();
        void selectAll();
        void clearSelection();

    signals:
        void clearRequested();
        void resetFilterRequested();
        void filterFocusRequested();

    protected:
        void paintEvent(QPaintEvent *event) override;
        void resizeEvent(QResizeEvent *event) override;
        void mousePressEvent(QMouseEvent *event) override;
        void mouseMoveEvent(QMouseEvent *event) override;
        void mouseReleaseEvent(QMouseEvent *event) override;
        void mouseDoubleClickEvent(QMouseEvent *event) override;
        void leaveEvent(QEvent *event) override;
        void keyPressEvent(QKeyEvent *event) override;
        bool viewportEvent(QEvent *event) override;
        void changeEvent(QEvent *event) override;

    private:
        struct Metrics {
            qreal monoHeight = 16.0;
            qreal monoLineStep = 20.0;
            qreal monoAscent = 12.0;
            qreal badgeHeight = 16.0;
            qreal badgeAscent = 11.0;
            qreal timeColWidth = 64.0;
            qreal levelColWidth = 42.0;
            qreal bodyLeft = 128.0;
            qreal rowPadTop = 6.0;
            qreal rowPadBottom = 6.0;
            qreal hopGap = 2.0;
        };

        struct ChipSpec {
            QString text;
            QColor fill;
            QColor border;
            QColor ink;
            qreal width = 0.0;
            bool isMono = false;
            bool matchesSearch = false;
        };

        void rebuildFonts();
        void recomputeMetrics();
        void relayoutAll();
        void updateScrollBars();
        int measureRowHeight(const ParsedLogLine &entry, qreal bodyWidth) const;
        QList<ChipSpec> buildChips(const ParsedLogLine &entry, qreal maxTotalWidth) const;
        bool rowMatchesHiddenMeta(const ParsedLogLine &entry) const;
        QString formatTooltip(const ParsedLogLine &entry) const;
        void ensureRowVisible(int row);
        void selectRange(int anchor, int target);
        void copyTextWithFeedback(const QString &text, int feedbackRow = -1);

        QList<ParsedLogLine> m_entries;
        std::vector<int> m_rowHeights;
        std::vector<int> m_rowOffsets; // size = m_entries.size() + 1
        int m_totalHeight = 0;
        int m_maxUnwrappedWidth = 0;

        LogPalette m_palette;
        QFont m_monoFont;
        QFont m_badgeFont;
        Metrics m_metrics;

        QRegularExpression m_searchPattern;
        bool m_wrapLines = true;
        bool m_fullTimestamps = false;
        bool m_expandChains = true;

        bool m_filterActive = false;
        int m_totalLineCount = 0;

        int m_hoverRow = -1;
        int m_anchorRow = -1;
        int m_currentRow = -1;
        bool m_dragging = false;
        QSet<int> m_selectedRows;
        QRect m_resetFilterRect;
        bool m_hoverResetFilter = false;
        int m_copiedFlashRow = -1;
    };

} // namespace UiWidgets
