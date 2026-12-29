#include "include/ui/mainwindow.h"

#include <QApplication>
#include <QMenu>
#include <QMutexLocker>
#include <QPainter>
#include <QScrollBar>
#include <QStyle>

#include <algorithm>
#include <memory>

#include "include/ui/setting/ThemeManager.hpp"
#include "include/ui/utils/ThemedIcon.hpp"
#include "include/ui/widget/LogView.hpp"

using UiWidgets::LogLevel;
using UiWidgets::LogPalette;
using UiWidgets::ParsedLogLine;

namespace {
    constexpr quint8 ALL_LOG_LEVELS = 0x0F;
    constexpr qsizetype MAX_PENDING_LOG_CHARS = 2 * 1024 * 1024;
    // Slack so a fractional layout height still counts as scrolled to the bottom.
    constexpr int LOG_BOTTOM_SLACK = 4;
    constexpr int LOG_SEARCH_DEBOUNCE_MS = 150;

    int logLineLimit() {
        const int limit = Configs::dataManager->settingsRepo->max_log_line;
        return limit > 0 ? limit : 500;
    }

    bool shouldPrintLog(const QString &line, const QRegularExpression &hide) {
        if (QStringView(line).trimmed().isEmpty()) return false;
        return hide.pattern().isEmpty() || !hide.match(line).hasMatch();
    }

    quint8 levelBit(LogLevel level) {
        return static_cast<quint8>(1u << static_cast<int>(level));
    }

    QPixmap levelDotPixmap(const QColor &color, int size, qreal dpr) {
        QPixmap pixmap(QSize(size, size) * dpr);
        pixmap.setDevicePixelRatio(dpr);
        pixmap.fill(Qt::transparent);
        QPainter painter(&pixmap);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setPen(Qt::NoPen);
        painter.setBrush(color);
        painter.drawEllipse(QRectF(1.5, 1.5, size - 3.0, size - 3.0));
        return pixmap;
    }

    QIcon levelDotIcon(const QColor &color, const QColor &off) {
        QIcon icon;
        for (const qreal dpr : {1.0, 2.0}) {
            icon.addPixmap(levelDotPixmap(color, 10, dpr), QIcon::Normal, QIcon::On);
            icon.addPixmap(levelDotPixmap(off, 10, dpr), QIcon::Normal, QIcon::Off);
        }
        return icon;
    }

    void repolishWidget(QWidget *w) {
        if (!w || !w->style()) return;
        w->style()->unpolish(w);
        w->style()->polish(w);
        w->update();
    }
}

void MainWindow::applyLogBrowserFont() {
    const auto &settings = Configs::dataManager->settingsRepo;
    QStringList families = LogFontFamilies(settings->log_font_family);
    if (!families.contains(QStringLiteral("Noto Color Emoji"))) {
        families << QStringLiteral("Noto Color Emoji");
    }
    QFont logFont;
    logFont.setFamilies(families);
    logFont.setStyleHint(QFont::Monospace);
    logFont.setFixedPitch(true);
    int pt = settings->log_font_size;
    if (pt <= 0) pt = qApp->font().pointSize();
    if (pt <= 0) pt = settings->font_size;
    if (pt > 0) logFont.setPointSize(pt);
    ui->masterLogBrowser->setLogFont(logFont);
}

void MainWindow::setLogHighlighter(bool darkMode) {
    const auto pal = LogPalette::FromTheme(themeManager()->tokens, ui->masterLogBrowser->palette(), darkMode);
    ui->masterLogBrowser->setLogPalette(pal);
    refreshLogLevelChips();
}

void MainWindow::refreshLogLevelChips() {
    const auto &tokens = themeManager()->tokens;
    const bool darkMode = ui->masterLogBrowser->palette().color(QPalette::Base).lightnessF() < 0.5f;
    const auto pal = LogPalette::FromTheme(tokens, ui->masterLogBrowser->palette(), darkMode);
    QColor offDot = tokens.muted;
    offDot.setAlphaF(0.40f);
    // Only a colour: a fill, border or padding rule would replace the theme's own button chrome.
    const QString sheet = QStringLiteral("QToolButton:!checked { color: %1; }").arg(tokens.muted.name());
    for (int i = 0; i < 4; ++i) {
        if (logLevelChips[i] == nullptr) continue;
        logLevelChips[i]->setIcon(levelDotIcon(pal.levelInk[i], offDot));
        logLevelChips[i]->setStyleSheet(sheet);
    }
}

void MainWindow::pushLogLine(QString &&text) {
    ParsedLogLine parsed = UiWidgets::ParseLogLine(text);
    ++m_logLevelCounts[static_cast<int>(parsed.level)];
    LogLine line{std::move(parsed), true};
    line.visible = logLineVisible(line);
    m_logLines.push_back(std::move(line));
}

bool MainWindow::logLineVisible(const LogLine &line) const {
    if ((m_logLevelFilter & levelBit(line.entry.level)) == 0) return false;
    return m_logSearch.pattern().isEmpty() || m_logSearch.match(line.entry.raw).hasMatch();
}

void MainWindow::setupLogView() {
    applyLogBrowserFont();

    // Follow mode tracks where the user leaves the scrollbar; content changes only snap it back down.
    auto *bar = ui->masterLogBrowser->verticalScrollBar();
    connect(bar, &QScrollBar::valueChanged, this, [this, bar](int value) {
        const bool atBottom = value >= bar->maximum() - LOG_BOTTOM_SLACK;
        if (atBottom == m_logFollow) return;
        m_logFollow = atBottom;
        if (m_logFollow && !m_logHeld.empty()) {
            // Deferred: merging relayouts the view while the scrollbar is still mid-update.
            QTimer::singleShot(0, this, [this] {
                if (m_logFollow) releaseHeldLogs();
            });
        }
        updateLogStatus();
    });
    connect(bar, &QScrollBar::rangeChanged, this, [this, bar](int, int max) {
        if (m_logFollow) bar->setValue(max);
    });

    connect(ui->masterLogBrowser, &UiWidgets::LogView::clearRequested, this, &MainWindow::clearLogs);
    connect(ui->masterLogBrowser, &UiWidgets::LogView::resetFilterRequested, this, &MainWindow::resetLogFilters);
    connect(ui->masterLogBrowser, &UiWidgets::LogView::filterFocusRequested, this, [this] {
        if (logFilterButton && !logFilterButton->isChecked()) {
            logFilterButton->setChecked(true);
        } else {
            ui->logSearchEdit->setFocus(Qt::ShortcutFocusReason);
            ui->logSearchEdit->selectAll();
        }
    });

    // Both sit in the stats tab corner, which setupConnectionFilter() builds.
    logJumpLatestButton = new QToolButton(this);
    logJumpLatestButton->setToolTip(tr("Scroll to the newest logs and keep following them."));
    logJumpLatestButton->setAccessibleName(tr("Jump to latest logs"));
    connect(logJumpLatestButton, &QToolButton::clicked, this, [this] { releaseHeldLogs(); });
    logFilterButton = new QToolButton(this);
    logFilterButton->setIcon(ThemedIcon(QStringLiteral("funnel")));
    logFilterButton->setAccessibleName(tr("Filter logs"));
    logFilterButton->setCheckable(true);
    connect(logFilterButton, &QToolButton::toggled, this, &MainWindow::setLogFilterVisible);

    int chipIndex = 0;
    for (const auto level : {LogLevel::Error, LogLevel::Warn, LogLevel::Info, LogLevel::Debug}) {
        auto *chip = new QToolButton(ui->logToolbar);
        chip->setCheckable(true);
        chip->setChecked(true);
        chip->setAutoRaise(true);
        chip->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        connect(chip, &QToolButton::toggled, this, [this, level](bool shown) {
            m_logLevelChoice = shown ? (m_logLevelChoice | levelBit(level)) : (m_logLevelChoice & ~levelBit(level));
            applyLogSearch();
        });
        ui->logToolbarLayout->insertWidget(chipIndex++, chip);
        logLevelChips[static_cast<int>(level)] = chip;
    }
    ui->logToolbarLayout->insertSpacing(chipIndex, 8);
    refreshLogLevelChips();
    for (auto *w : ui->logToolbar->findChildren<QWidget *>()) w->installEventFilter(this);

    m_logSearchDebounce = new QTimer(this);
    m_logSearchDebounce->setSingleShot(true);
    m_logSearchDebounce->setInterval(LOG_SEARCH_DEBOUNCE_MS);
    connect(m_logSearchDebounce, &QTimer::timeout, this, [this] { applyLogSearch(); });
    connect(ui->logSearchEdit, &QLineEdit::textChanged, m_logSearchDebounce, qOverload<>(&QTimer::start));
    connect(ui->logSearchCase, &QToolButton::toggled, this, [this] { applyLogSearch(); });
    connect(ui->logSearchRegex, &QToolButton::toggled, this, [this] { applyLogSearch(); });
    setLogFilterVisible(false);
    updateLogStatus();
}

void MainWindow::append_log(const QString &log) {
    if (log.size() > 20000) {
        append_log(QString("TRUNCATED LONG LOG: ") + log.first(1000) + "...");
        return;
    }
    QMutexLocker locker(&logMutex);
    if (logQueue.size() > 1000) {
        return;
    }
    logQueue.enqueue(log);
    if (logQueue.size() == 1) logWaiter.wakeOne();
}

void MainWindow::log_process_loop() {
    while (true) {
        logMutex.lock();
        while (logQueue.isEmpty()) {
            logWaiter.wait(&logMutex);
        }
        QQueue<QString> pending;
        pending.swap(logQueue);
        const QRegularExpression hide = logHidePattern;
        logMutex.unlock();

        QString batchToPrint;
        for (const auto &entry : pending) {
            for (auto logLine : entry.split('\n')) {
                if (logLine.endsWith('\r')) logLine.chop(1);
                if (!shouldPrintLog(logLine, hide)) continue;
                for (QChar &c : logLine) {
                    if (c == '\r' || c == QChar::ParagraphSeparator || c == QChar(0xfdd0) || c == QChar(0xfdd1)) c = ' ';
                }
                if (!batchToPrint.isEmpty()) batchToPrint += '\n';
                batchToPrint += logLine;
            }
        }
        if (batchToPrint.isEmpty()) continue;

        bool needsPost;
        {
            QMutexLocker pendingLocker(&logPendingMutex);
            if (!logPendingText.isEmpty()) logPendingText += '\n';
            logPendingText += batchToPrint;
            if (logPendingText.size() > MAX_PENDING_LOG_CHARS) {
                const auto cut = logPendingText.indexOf('\n', logPendingText.size() - MAX_PENDING_LOG_CHARS);
                logPendingText = cut < 0 ? QString() : logPendingText.mid(cut + 1);
            }
            needsPost = !logFlushScheduled;
            logFlushScheduled = true;
        }
        if (needsPost) runOnUiThread([this] { flush_log_batch(); });
    }
}

void MainWindow::flush_log_batch() {
    QString batch;
    {
        QMutexLocker pendingLocker(&logPendingMutex);
        batch.swap(logPendingText);
        logFlushScheduled = false;
    }
    if (batch.isEmpty()) return;

    // Everything passes through the hold queue; while the user is scrolled up it only accumulates
    // (keeping the newest max_log_line) and the view stays untouched.
    auto lines = batch.split('\n', Qt::SkipEmptyParts);
    for (auto &line : lines) m_logHeld.push_back(std::move(line));
    const auto limit = static_cast<size_t>(logLineLimit());
    while (m_logHeld.size() > limit) m_logHeld.pop_front();

    if (m_logFollow) {
        releaseHeldLogs();
    } else {
        updateLogStatus();
    }
}

void MainWindow::releaseHeldLogs() {
    // Set first so the range growth from the append below already snaps to the bottom.
    m_logFollow = true;
    if (!m_logHeld.empty()) {
        QList<ParsedLogLine> shown;
        shown.reserve(static_cast<qsizetype>(m_logHeld.size()));
        for (auto &text : m_logHeld) {
            pushLogLine(std::move(text));
            const auto &line = m_logLines.back();
            if (line.visible) shown.append(line.entry);
        }
        m_logHeld.clear();
        ui->masterLogBrowser->appendEntries(shown);
        ui->masterLogBrowser->removeLeadingEntries(trimLogLines());
    }
    ui->masterLogBrowser->scrollToBottom();
    updateLogStatus();
}

int MainWindow::trimLogLines() {
    const auto limit = static_cast<size_t>(logLineLimit());
    int droppedVisible = 0;
    while (m_logLines.size() > limit) {
        const auto &front = m_logLines.front();
        if (front.visible) ++droppedVisible;
        --m_logLevelCounts[static_cast<int>(front.entry.level)];
        m_logLines.pop_front();
    }
    while (m_logHeld.size() > limit) m_logHeld.pop_front();
    return droppedVisible;
}

void MainWindow::rebuildLogView() {
    QList<ParsedLogLine> shown;
    shown.reserve(static_cast<qsizetype>(m_logLines.size()));
    for (auto &line : m_logLines) {
        line.visible = logLineVisible(line);
        if (line.visible) shown.append(line.entry);
    }
    m_logFollow = true;
    ui->masterLogBrowser->setEntries(std::move(shown));
    ui->masterLogBrowser->scrollToBottom();
    updateLogStatus();
}

void MainWindow::clearLogs() {
    {
        // Otherwise a flush already in flight repaints what was just cleared.
        QMutexLocker pendingLocker(&logPendingMutex);
        logPendingText.clear();
    }
    m_logLines.clear();
    m_logHeld.clear();
    m_logLevelCounts.fill(0);
    ui->masterLogBrowser->clearEntries();
    m_logFollow = true;
    updateLogStatus();
}

void MainWindow::resetLogFilters() {
    m_logSearchDebounce->stop();
    ui->logSearchEdit->clear();
    m_logLevelChoice = ALL_LOG_LEVELS;
    for (auto *chip : logLevelChips) {
        if (chip != nullptr) {
            const QSignalBlocker blocker(chip);
            chip->setChecked(true);
        }
    }
    applyLogSearch();
}

void MainWindow::applyLogSearch() {
    // A hidden bar keeps its text and toggles but stops filtering.
    const bool barShown = logFilterButton->isChecked();
    const QString text = barShown ? ui->logSearchEdit->text() : QString();
    QRegularExpression search;
    if (!text.isEmpty()) {
        search.setPattern(ui->logSearchRegex->isChecked() ? text : QRegularExpression::escape(text));
        if (!ui->logSearchCase->isChecked()) search.setPatternOptions(QRegularExpression::CaseInsensitiveOption);
        if (!search.isValid()) {
            // Keep the last valid filter rather than blanking the view while a pattern is half-typed.
            ui->logSearchEdit->setProperty("invalid", true);
            repolishWidget(ui->logSearchEdit);
            ui->logSearchEdit->setToolTip(search.errorString());
            return;
        }
        search.optimize();
    }
    if (ui->logSearchEdit->property("invalid").toBool()) {
        ui->logSearchEdit->setProperty("invalid", false);
        repolishWidget(ui->logSearchEdit);
    }
    ui->logSearchEdit->setToolTip({});
    const quint8 levels = barShown ? m_logLevelChoice : ALL_LOG_LEVELS;
    if (search == m_logSearch && levels == m_logLevelFilter) return;

    m_logSearch = search;
    m_logLevelFilter = levels;
    ui->masterLogBrowser->setSearchPattern(m_logSearch);
    // A new filter jumps to the newest results, so fold in whatever was held.
    for (auto &held : m_logHeld) pushLogLine(std::move(held));
    m_logHeld.clear();
    trimLogLines();
    rebuildLogView();
}

void MainWindow::setLogFilterVisible(bool visible) {
    ui->logToolbar->setVisible(visible);
    logFilterButton->setToolTip(visible ? tr("Disable Filter") : tr("Enable Filter"));
    if (visible) ui->logSearchEdit->setFocus(Qt::OtherFocusReason);
    m_logSearchDebounce->stop();
    applyLogSearch();
}

void MainWindow::updateLogStatus() {
    const bool filterActive = !m_logSearch.pattern().isEmpty() || m_logLevelFilter != ALL_LOG_LEVELS;
    if (!filterActive) {
        ui->logMatchCount->clear();
    } else {
        const auto matched = std::count_if(m_logLines.begin(), m_logLines.end(), [](const LogLine &line) { return line.visible; });
        ui->logMatchCount->setText(QStringLiteral("%1 / %2").arg(matched).arg(m_logLines.size()));
    }
    ui->masterLogBrowser->setFilterStatus(filterActive, static_cast<int>(m_logLines.size()));

    const std::array<QString, 4> chipTexts = {
        tr("Debug %1").arg(m_logLevelCounts[static_cast<int>(LogLevel::Debug)]),
        tr("Info %1").arg(m_logLevelCounts[static_cast<int>(LogLevel::Info)]),
        tr("Warnings %1").arg(m_logLevelCounts[static_cast<int>(LogLevel::Warn)]),
        tr("Errors %1").arg(m_logLevelCounts[static_cast<int>(LogLevel::Error)]),
    };
    for (int i = 0; i < 4; ++i) {
        if (logLevelChips[i] != nullptr) logLevelChips[i]->setText(chipTexts[i]);
    }
    logJumpLatestButton->setVisible(!m_logFollow);
    logJumpLatestButton->setText(m_logHeld.empty() ? tr("Jump to latest") : tr("Jump to latest (%1 new)").arg(m_logHeld.size()));
}

void MainWindow::on_masterLogBrowser_customContextMenuRequested(const QPoint &pos) {
    const std::unique_ptr<QMenu> menu(ui->masterLogBrowser->createContextMenu(pos));
    menu->exec(ui->masterLogBrowser->viewport()->mapToGlobal(pos));
}
