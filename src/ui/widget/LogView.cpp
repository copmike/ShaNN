#include "include/ui/widget/LogView.hpp"

#include "include/ui/setting/ThemeManager.hpp"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QFontDatabase>
#include <QFontMetricsF>
#include <QHelpEvent>
#include <QHostAddress>
#include <QKeyEvent>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPaintEvent>
#include <QPalette>
#include <QScrollBar>
#include <QSet>
#include <QTextLayout>
#include <QTimer>
#include <QToolTip>

#include <algorithm>
#include <cmath>

namespace UiWidgets {
    namespace {
        constexpr qreal kRailWidth = 3.0;
        constexpr qreal kGutterLeft = 9.0;
        constexpr qreal kColGap = 10.0;
        constexpr qreal kBodyGap = 10.0;
        constexpr qreal kRightPad = 12.0;
        constexpr qreal kChipPadH = 6.0;
        constexpr qreal kChipGap = 6.0;
        constexpr qreal kChipRadius = 3.0;
        constexpr qreal kChainIndent = 14.0;
        constexpr qreal kMinInlineBodyWidth = 140.0;

        QColor mixColor(const QColor &a, const QColor &b, qreal amount) {
            return QColor::fromRgbF(
                a.redF() + (b.redF() - a.redF()) * amount,
                a.greenF() + (b.greenF() - a.greenF()) * amount,
                a.blueF() + (b.blueF() - a.blueF()) * amount);
        }

        QColor withAlpha(QColor c, qreal alpha) {
            c.setAlphaF(static_cast<float>(std::clamp(alpha, 0.0, 1.0)));
            return c;
        }

        QColor calmAccent(const QColor &color, const QColor &ink, qreal maxSat = 0.48) {
            float h = 0, s = 0, l = 0, a = 1;
            color.getHslF(&h, &s, &l, &a);
            if (h < 0.0f) h = 0.0f;
            return mixColor(QColor::fromHslF(h, std::min(s, static_cast<float>(maxSat)), l, a), ink, 0.14);
        }

        QList<QColor> buildConnectionPalette(const QColor &canvas) {
            constexpr int count = 16;
            const float lightness = canvas.lightnessF() < 0.5f ? 0.68f : 0.40f;
            QList<QColor> colors;
            colors.reserve(count);
            for (int i = 0; i < count; ++i) {
                colors.append(ContrastSeparated(QColor::fromHslF(static_cast<float>(i) / count, 0.52f, lightness), canvas, 4.2));
            }
            return colors;
        }

        // Xray / Go timestamped prefix:
        // "yyyy/mm/dd hh:mm:ss[.us] [Level]? [connId]? component/path:? body"
        const QRegularExpression &xrayPrefixRe() {
            static const QRegularExpression re(QStringLiteral(
                R"re(^(\d{4}/\d{2}/\d{2} (\d{2}:\d{2}:\d{2})(?:\.\d+)?)\s+(?:\[(Debug|Info|Warning|Warn|Error|Fatal|Panic)\]\s+)?(?:\[(\d+)\]\s+)?(?:((?:[\w-]+/)+[\w-]+):\s+)?(.*)$)re"));
            return re;
        }

        // ShaNN profile test log: "[[Profile Type] Profile Name] message..."
        const QRegularExpression &profilePrefixRe() {
            static const QRegularExpression re(QStringLiteral(
                R"re(^\[\[([^\]]+)\]\s+([^\]]+)\]\s+(.+)$)re"));
            return re;
        }

        // ShaNN bracket tag: "[Tun] ...", "[Warn] ...", "[Kill switch] ...", "[Core error] ..."
        const QRegularExpression &bracketTagRe() {
            static const QRegularExpression re(QStringLiteral(
                R"re(^\[([A-Za-z][A-Za-z0-9 _-]{0,24})\]\s+(.+)$)re"));
            return re;
        }

        // Xray address matcher (IPv6, IPv4, domains + optional :port or /prefix).
        const QRegularExpression &addressTokenRe() {
            static const QRegularExpression re(QStringLiteral(
                R"re((?<![\w.-])(?:\[([0-9A-Fa-f.]*:[0-9A-Fa-f:.]*(?:%[\w.-]+)?)\]|((?:\d{1,3}\.){3}\d{1,3})|(?<!:)((?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4})?(?:%[\w.-]+)?)|(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([a-z][a-z0-9-]{0,61}[a-z0-9]))(?::\d{1,5}|/\d{1,3})?(?![\w(\[-]|[.:]\w))re"));
            return re;
        }

        const QRegularExpression &statusTokenRe() {
            static const QRegularExpression re(QStringLiteral(
                R"re((\b(?:NXDOMAIN|SERVFAIL|REFUSED|FORMERR|NOTIMP)\b)|(=> (?:reject|block)\b|\brejected\b))re"));
            return re;
        }

        const QRegularExpression &routeArrowRe() {
            static const QRegularExpression re(QStringLiteral(R"re(\s(?:->|=>)\s)re"));
            return re;
        }

        bool isAddressMatch(const QRegularExpressionMatch &match) {
            if (match.capturedStart(1) >= 0) return !QHostAddress(match.captured(1)).isNull();
            if (match.capturedStart(2) >= 0) return !QHostAddress(match.captured(2)).isNull();
            if (match.capturedStart(3) >= 0) {
                const auto v6 = match.capturedView(3);
                return std::any_of(v6.begin(), v6.end(), [](QChar c) { return c.isDigit(); })
                    && !QHostAddress(v6.toString()).isNull();
            }
            static const QSet<QString> fileExtensions{
                QStringLiteral("bat"),  QStringLiteral("bin"),  QStringLiteral("cfg"),  QStringLiteral("conf"), QStringLiteral("cpp"),
                QStringLiteral("crt"),  QStringLiteral("css"),  QStringLiteral("dat"),  QStringLiteral("db"),   QStringLiteral("dll"),
                QStringLiteral("dylib"), QStringLiteral("exe"), QStringLiteral("go"),   QStringLiteral("gz"),   QStringLiteral("hpp"),
                QStringLiteral("html"), QStringLiteral("ini"),  QStringLiteral("js"),   QStringLiteral("json"), QStringLiteral("jsonc"),
                QStringLiteral("key"),  QStringLiteral("lock"), QStringLiteral("log"),  QStringLiteral("mmdb"), QStringLiteral("pem"),
                QStringLiteral("png"),  QStringLiteral("ps1"),  QStringLiteral("qm"),   QStringLiteral("qss"),  QStringLiteral("so"),
                QStringLiteral("srs"),  QStringLiteral("svg"),  QStringLiteral("sys"),  QStringLiteral("tar"),  QStringLiteral("tmp"),
                QStringLiteral("toml"), QStringLiteral("txt"),  QStringLiteral("ui"),   QStringLiteral("xml"),  QStringLiteral("xz"),
                QStringLiteral("yaml"), QStringLiteral("yml"),  QStringLiteral("zip"),
            };
            return !fileExtensions.contains(match.captured(4));
        }

        bool tryLevelWord(QStringView word, LogLevel &out) {
            if (word.compare(u"DEBUG", Qt::CaseInsensitive) == 0 || word.compare(u"TRACE", Qt::CaseInsensitive) == 0) {
                out = LogLevel::Debug;
                return true;
            }
            if (word.compare(u"INFO", Qt::CaseInsensitive) == 0) {
                out = LogLevel::Info;
                return true;
            }
            if (word.startsWith(u"WARN", Qt::CaseInsensitive)) {
                out = LogLevel::Warn;
                return true;
            }
            if (word.compare(u"ERROR", Qt::CaseInsensitive) == 0 || word.compare(u"ERR", Qt::CaseInsensitive) == 0
                || word.compare(u"FATAL", Qt::CaseInsensitive) == 0 || word.compare(u"PANIC", Qt::CaseInsensitive) == 0) {
                out = LogLevel::Error;
                return true;
            }
            return false;
        }

        void splitXrayComponent(const QString &component, QString &prefixOut, QString &leafOut) {
            const QStringList parts = component.split(QLatin1Char('/'), Qt::SkipEmptyParts);
            if (parts.size() <= 1) {
                prefixOut.clear();
                leafOut = component;
                return;
            }
            static const QSet<QString> genericLeaves{
                QStringLiteral("inbound"), QStringLiteral("outbound"),
                QStringLiteral("client"),  QStringLiteral("server"),
                QStringLiteral("handler"), QStringLiteral("manager"),
                QStringLiteral("common"),  QStringLiteral("config"),
            };
            const int take = (parts.size() >= 2 && genericLeaves.contains(parts.last().toLower())) ? 2 : 1;
            const int splitAt = static_cast<int>(parts.size()) - take;
            if (splitAt <= 0) {
                prefixOut.clear();
                leafOut = component;
            } else {
                prefixOut = parts.mid(0, splitAt).join(QLatin1Char('/')) + QLatin1Char('/');
                leafOut = parts.mid(splitAt).join(QLatin1Char('/'));
            }
        }

        QString levelBadgeLabel(LogLevel level) {
            switch (level) {
                case LogLevel::Debug: return QStringLiteral("Dbg");
                case LogLevel::Info:  return QStringLiteral("Info");
                case LogLevel::Warn:  return QStringLiteral("Warn");
                case LogLevel::Error: return QStringLiteral("Err");
            }
            return QStringLiteral("Info");
        }

        QString levelFullName(LogLevel level) {
            switch (level) {
                case LogLevel::Debug: return QObject::tr("Debug");
                case LogLevel::Info:  return QObject::tr("Info");
                case LogLevel::Warn:  return QObject::tr("Warning");
                case LogLevel::Error: return QObject::tr("Error");
            }
            return QObject::tr("Info");
        }

        // Builds QTextLayout format ranges for one segment (either full body or one chain hop).
        QList<QTextLayout::FormatRange> buildInlineFormats(
            const QString &text,
            LogLevel level,
            LogKind kind,
            bool highlightRootCause,
            bool isChainContinuation,
            const LogPalette &palette,
            const QRegularExpression &searchPattern)
        {
            QList<QTextLayout::FormatRange> ranges;

            const auto pushRange = [&ranges](int start, int length, const QColor &fg,
                                             int weight = QFont::Normal, const QColor &bg = QColor()) {
                if (length <= 0 || start < 0) return;
                QTextCharFormat fmt;
                if (fg.isValid()) fmt.setForeground(fg);
                if (weight != QFont::Normal) fmt.setFontWeight(weight);
                if (bg.isValid()) fmt.setBackground(bg);
                ranges.append({start, length, fmt});
            };

            // Base tone: Debug recedes, Success carries healthy tone, normal uses primary ink.
            if (level == LogLevel::Debug) {
                pushRange(0, static_cast<int>(text.size()), palette.muted);
            } else if (kind == LogKind::Success && !isChainContinuation) {
                pushRange(0, static_cast<int>(text.size()), palette.success, QFont::DemiBold);
            } else {
                pushRange(0, static_cast<int>(text.size()), palette.ink);
            }

            // Quietly dim leading "test error: " / "Exit IP test error: " / "speed test error: "
            // since the Err badge already states it's an error.
            int contentFloor = 0;
            for (const auto prefix : {u"test error: ", u"Exit IP test error: ", u"speed test error: "}) {
                if (text.startsWith(prefix, Qt::CaseInsensitive)) {
                    const int len = static_cast<int>(QStringView(prefix).size());
                    pushRange(0, len, palette.muted);
                    contentFloor = len;
                    break;
                }
            }

            // On chain continuations like "transport/internet: failed to dial to dest", dim the module prefix.
            if (isChainContinuation) {
                static const QRegularExpression modPrefixRe(QStringLiteral(R"re(^((?:[\w-]+/)+[\w-]+:\s))re"));
                if (const auto m = modPrefixRe.match(text); m.hasMatch()) {
                    const int len = static_cast<int>(m.capturedLength(1));
                    pushRange(0, len, palette.muted);
                    contentFloor = std::max(contentFloor, len);
                }
            }

            // Highlight root cause on Warning / Error.
            if (highlightRootCause && (level == LogLevel::Warn || level == LogLevel::Error)) {
                const QColor sevColor = palette.levelInk[static_cast<int>(level)];
                int causeStart = -1;
                // Go net/http style: Get "http://...": io: read/write on closed pipe
                const qsizetype quotedColon = text.lastIndexOf(QLatin1String("\": "));
                if (quotedColon >= contentFloor) {
                    causeStart = static_cast<int>(quotedColon) + 3;
                } else {
                    const qsizetype colon = text.lastIndexOf(QLatin1String(": "));
                    if (colon >= contentFloor) {
                        causeStart = static_cast<int>(colon) + 2;
                    } else {
                        causeStart = contentFloor;
                    }
                }
                if (causeStart >= 0 && causeStart < text.size()) {
                    pushRange(causeStart, static_cast<int>(text.size()) - causeStart, sevColor,
                              level == LogLevel::Error ? QFont::Medium : QFont::Normal);
                }
            }

            // Highlight route arrows (" -> ", " => ") quietly.
            auto arrows = routeArrowRe().globalMatch(text, contentFloor);
            while (arrows.hasNext()) {
                const auto m = arrows.next();
                pushRange(static_cast<int>(m.capturedStart(0)), static_cast<int>(m.capturedLength(0)), palette.muted);
            }

            // Highlight IPs, IPv6 endpoints, domains, ports.
            auto addrs = addressTokenRe().globalMatch(text, contentFloor);
            while (addrs.hasNext()) {
                const auto m = addrs.next();
                if (isAddressMatch(m)) {
                    pushRange(static_cast<int>(m.capturedStart(0)), static_cast<int>(m.capturedLength(0)), palette.address);
                }
            }

            // Highlight DNS error codes and reject actions.
            auto statuses = statusTokenRe().globalMatch(text, contentFloor);
            while (statuses.hasNext()) {
                const auto m = statuses.next();
                const bool isNx = m.capturedView(1) == u"NXDOMAIN";
                const QColor c = isNx ? palette.levelInk[static_cast<int>(LogLevel::Warn)]
                                      : palette.levelInk[static_cast<int>(LogLevel::Error)];
                pushRange(static_cast<int>(m.capturedStart(0)), static_cast<int>(m.capturedLength(0)), c, QFont::DemiBold);
            }

            // Search hits always paint last on top.
            if (!searchPattern.pattern().isEmpty()) {
                auto hits = searchPattern.globalMatch(text);
                while (hits.hasNext()) {
                    const auto m = hits.next();
                    if (m.capturedLength() > 0) {
                        pushRange(static_cast<int>(m.capturedStart(0)), static_cast<int>(m.capturedLength(0)),
                                  palette.searchFg, QFont::DemiBold, palette.searchBg);
                    }
                }
            }

            return ranges;
        }

        // Lay out a single text string into a QTextLayout, supporting an inline prefix offset on line 0.
        qreal layoutTextBlock(
            QTextLayout &layout,
            qreal bodyLeft,
            qreal bodyWidth,
            qreal firstLineOffset,
            qreal startY,
            qreal lineStep,
            bool wrap,
            qreal *maxLineRightOut = nullptr)
        {
            QTextOption opt;
            opt.setWrapMode(wrap ? QTextOption::WrapAtWordBoundaryOrAnywhere : QTextOption::NoWrap);
            layout.setTextOption(opt);

            qreal y = startY;
            qreal maxRight = bodyLeft;

            layout.beginLayout();
            int lineIndex = 0;
            while (true) {
                QTextLine line = layout.createLine();
                if (!line.isValid()) break;

                const qreal x = (lineIndex == 0) ? (bodyLeft + firstLineOffset) : bodyLeft;
                const qreal avail = wrap
                    ? std::max<qreal>(40.0, bodyWidth - (lineIndex == 0 ? firstLineOffset : 0.0))
                    : 100000.0;
                line.setLineWidth(avail);
                line.setPosition(QPointF(x, y));
                maxRight = std::max(maxRight, x + line.naturalTextWidth());
                y += lineStep;
                ++lineIndex;
            }
            layout.endLayout();

            if (maxLineRightOut) *maxLineRightOut = maxRight;
            return y;
        }
    } // namespace

    LogPalette LogPalette::FromTheme(const ThemeTokens &tokens, const QPalette &palette, bool darkMode) {
        LogPalette p;
        p.canvas = palette.color(QPalette::Active, QPalette::Base);
        if (!p.canvas.isValid()) p.canvas = tokens.surface;
        p.ink = palette.color(QPalette::Active, QPalette::Text);
        if (!p.ink.isValid()) p.ink = tokens.onSurface;

        p.muted = ContrastSeparated(mixColor(p.ink, p.canvas, 0.45), p.canvas, 3.8);
        p.divider = withAlpha(p.ink, darkMode ? 0.075 : 0.085);
        p.hoverFill = withAlpha(p.ink, darkMode ? 0.04 : 0.035);

        QColor hl = palette.color(QPalette::Active, QPalette::Highlight);
        if (!hl.isValid()) hl = tokens.accent;
        p.selectionFill = withAlpha(hl, darkMode ? 0.28 : 0.20);
        p.selectionRail = ContrastSeparated(tokens.accent, p.canvas, 3.2);

        const QColor debugInk = p.muted;
        const QColor infoInk = ContrastSeparated(calmAccent(tokens.info, p.ink, 0.48), p.canvas, 4.2);
        const QColor warnInk = ContrastSeparated(calmAccent(tokens.warning, p.ink, 0.68), p.canvas, darkMode ? 4.5 : 3.8);
        const QColor errInk  = ContrastSeparated(calmAccent(tokens.danger, p.ink, 0.72), p.canvas, 4.5);

        p.levelInk = {debugInk, infoInk, warnInk, errInk};
        p.levelPillFill = {
            QColor(),
            QColor(),
            withAlpha(warnInk, darkMode ? 0.14 : 0.12),
            withAlpha(errInk,  darkMode ? 0.16 : 0.12),
        };
        p.levelPillBorder = {
            QColor(),
            QColor(),
            withAlpha(warnInk, darkMode ? 0.32 : 0.30),
            withAlpha(errInk,  darkMode ? 0.36 : 0.32),
        };
        p.levelRowWash = {
            QColor(),
            QColor(),
            withAlpha(warnInk, darkMode ? 0.055 : 0.045),
            withAlpha(errInk,  darkMode ? 0.075 : 0.05),
        };

        p.accent = ContrastSeparated(tokens.accent, p.canvas, 3.5);
        p.accentRowWash = withAlpha(p.accent, darkMode ? 0.05 : 0.04);
        p.success = ContrastSeparated(tokens.success, p.canvas, 4.0);
        p.successRowWash = withAlpha(p.success, darkMode ? 0.06 : 0.05);

        // Cyan/teal shifted away from info blue so endpoints are immediately distinguishable.
        const QColor baseCyan = QColor::fromHslF(190.0f / 360.0f, 0.62f, darkMode ? 0.64f : 0.36f);
        p.address = ContrastSeparated(calmAccent(baseCyan, p.ink, 0.56), p.canvas, 4.5);

        p.sourceFill = withAlpha(p.ink, darkMode ? 0.085 : 0.065);
        p.sourceBorder = withAlpha(p.ink, darkMode ? 0.15 : 0.14);
        p.sourceInk = ContrastSeparated(mixColor(p.ink, p.canvas, 0.10), p.canvas, 5.5);
        p.chainGuide = withAlpha(p.ink, darkMode ? 0.22 : 0.24);

        p.connections = buildConnectionPalette(p.canvas);
        p.searchBg = darkMode ? QColor(186, 134, 20) : QColor(255, 224, 92);
        p.searchFg = darkMode ? QColor(18, 18, 20) : QColor(20, 20, 22);
        return p;
    }

    ParsedLogLine ParseLogLine(const QString &raw, const QTime &arrivalTime) {
        ParsedLogLine entry;
        entry.raw = raw;
        if (raw.isEmpty()) return entry;

        const QString arrivalShort = (arrivalTime.isValid() ? arrivalTime : QTime::currentTime()).toString(QStringLiteral("HH:mm:ss"));

        // 1. Xray / Go standard timestamped log
        if (raw.front().isDigit()) {
            if (const auto m = xrayPrefixRe().match(raw); m.hasMatch()) {
                entry.fullTimestamp = m.captured(1);
                entry.shortTime = m.captured(2);
                entry.syntheticTime = false;

                if (m.capturedStart(3) >= 0) {
                    tryLevelWord(m.capturedView(3), entry.level);
                }
                if (m.capturedStart(4) >= 0) {
                    entry.connectionIdText = m.captured(4);
                    bool ok = false;
                    entry.connectionId = m.capturedView(4).toULongLong(&ok);
                    if (!ok) entry.connectionId = qHash(entry.connectionIdText);
                }
                if (m.capturedStart(5) >= 0) {
                    splitXrayComponent(m.captured(5), entry.sourcePrefix, entry.sourceLeaf);
                }
                entry.body = m.captured(6);

                if (m.capturedStart(3) < 0 && entry.body.contains(QLatin1String("rejected"), Qt::CaseInsensitive)) {
                    entry.level = LogLevel::Warn;
                }
            }
        }

        // 2. ShaNN profile test log: "[[Custom Config] 🇫🇮 CF 2] test error: ..."
        if (entry.shortTime.isEmpty() && raw.startsWith(QLatin1String("[["))) {
            if (const auto m = profilePrefixRe().match(raw); m.hasMatch()) {
                entry.shortTime = arrivalShort;
                entry.syntheticTime = true;
                entry.sourceIsProfile = true;
                entry.sourcePrefix = m.captured(1);
                entry.sourceLeaf = m.captured(2);
                entry.body = m.captured(3);

                if (entry.body.contains(QLatin1String("error:"), Qt::CaseInsensitive)
                    || entry.body.contains(QLatin1String("failed"), Qt::CaseInsensitive)) {
                    entry.level = LogLevel::Error;
                }
            }
        }

        // 3. ShaNN lifecycle markers: ">>>>>>>> ..." and "<<<<<<<< ..."
        if (entry.shortTime.isEmpty() && raw.startsWith(QLatin1String(">>>>>>>> "))) {
            entry.shortTime = arrivalShort;
            entry.syntheticTime = true;
            entry.kind = LogKind::MilestoneStart;
            entry.level = LogLevel::Info;
            entry.body = raw.mid(9);
        } else if (entry.shortTime.isEmpty() && raw.startsWith(QLatin1String("<<<<<<<< "))) {
            entry.shortTime = arrivalShort;
            entry.syntheticTime = true;
            entry.body = raw.mid(9);
            if (entry.body.contains(QLatin1String("failed"), Qt::CaseInsensitive)
                || entry.body.contains(QLatin1String("error"), Qt::CaseInsensitive)) {
                entry.level = LogLevel::Error;
                entry.kind = LogKind::Normal;
            } else {
                entry.kind = LogKind::MilestoneEnd;
                entry.level = LogLevel::Info;
            }
        }

        // 4. ShaNN bracketed tag: "[Warn] ...", "[Tun] ...", "[Core error] ...", "[Kill switch] ..."
        if (entry.shortTime.isEmpty() && raw.front() == QLatin1Char('[')) {
            if (const auto m = bracketTagRe().match(raw); m.hasMatch()) {
                entry.shortTime = arrivalShort;
                entry.syntheticTime = true;
                const QString tag = m.captured(1);
                entry.body = m.captured(2);

                LogLevel parsedLevel = LogLevel::Info;
                if (tryLevelWord(tag, parsedLevel)) {
                    entry.level = parsedLevel;
                } else {
                    entry.sourceLeaf = tag;
                    if (tag.endsWith(QLatin1String("error"), Qt::CaseInsensitive)) {
                        entry.level = LogLevel::Error;
                    } else if (entry.body.startsWith(QLatin1String("Failed"), Qt::CaseInsensitive)
                               || entry.body.contains(QLatin1String("error:"), Qt::CaseInsensitive)) {
                        entry.level = LogLevel::Error;
                    } else if (entry.body.startsWith(QLatin1String("Not "), Qt::CaseInsensitive)
                               || entry.body.startsWith(QLatin1String("could not"), Qt::CaseInsensitive)
                               || entry.body.startsWith(QLatin1String("dropped "), Qt::CaseInsensitive)) {
                        entry.level = LogLevel::Warn;
                    }
                }
            }
        }

        // 5. Unprefixed ShaNN status / error line
        if (entry.shortTime.isEmpty()) {
            entry.shortTime = arrivalShort;
            entry.syntheticTime = true;
            entry.body = raw;

            if (raw.startsWith(QLatin1String("URL test error:"), Qt::CaseInsensitive)
                || raw.startsWith(QLatin1String("URL test failed:"), Qt::CaseInsensitive)
                || raw.startsWith(QLatin1String("Failed to "), Qt::CaseInsensitive)
                || raw.startsWith(QLatin1String("Invalid "), Qt::CaseInsensitive)
                || raw.startsWith(QLatin1String("Aborted "), Qt::CaseInsensitive)
                || raw.startsWith(QLatin1String("Corrupted "), Qt::CaseInsensitive)
                || raw.startsWith(QLatin1String("IPC call "), Qt::CaseInsensitive)) {
                entry.level = LogLevel::Error;
            } else if (raw.startsWith(QLatin1String("Skipping "), Qt::CaseInsensitive)
                       || raw.startsWith(QLatin1String("Skipped "), Qt::CaseInsensitive)
                       || raw.startsWith(QLatin1String("SSL Errors:"), Qt::CaseInsensitive)
                       || raw.startsWith(QLatin1String("Global hotkey not registered"), Qt::CaseInsensitive)
                       || raw.startsWith(QLatin1String("Qt could not"), Qt::CaseInsensitive)) {
                entry.level = LogLevel::Warn;
            } else if (raw.endsWith(QLatin1String("finished!"), Qt::CaseInsensitive)) {
                entry.kind = LogKind::Success;
            }
        }

        // Detect Xray " > " error/trace chains (distinct from " -> " and " => ").
        if (entry.body.contains(QLatin1String(" > "))) {
            const QStringList parts = entry.body.split(QLatin1String(" > "), Qt::SkipEmptyParts);
            if (parts.size() >= 2) {
                entry.chainHops = parts;
            }
        }

        return entry;
    }

    LogView::LogView(QWidget *parent) : QAbstractScrollArea(parent) {
        setFocusPolicy(Qt::StrongFocus);
        setMouseTracking(true);
        viewport()->setMouseTracking(true);
        viewport()->setCursor(Qt::ArrowCursor);
        setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        setContextMenuPolicy(Qt::CustomContextMenu);

        m_monoFont = QFontDatabase::systemFont(QFontDatabase::FixedFont);
        rebuildFonts();
        recomputeMetrics();
        m_palette = LogPalette::FromTheme(themeManager()->tokens, palette(),
                                          palette().color(QPalette::Base).lightnessF() < 0.5f);
        m_rowOffsets = {0};
    }

    void LogView::setLogPalette(const LogPalette &palette) {
        m_palette = palette;
        viewport()->update();
    }

    void LogView::setLogFont(const QFont &monoFont) {
        m_monoFont = monoFont;
        rebuildFonts();
        recomputeMetrics();
        relayoutAll();
    }

    void LogView::rebuildFonts() {
        m_badgeFont = qApp ? qApp->font() : QFont();
        QStringList badgeFamilies = m_badgeFont.families();
        if (badgeFamilies.isEmpty() && !m_badgeFont.family().isEmpty()) {
            badgeFamilies << m_badgeFont.family();
        }
        if (!badgeFamilies.contains(QStringLiteral("Noto Color Emoji"))) {
            badgeFamilies << QStringLiteral("Noto Color Emoji");
        }
        m_badgeFont.setFamilies(badgeFamilies);
        if (m_monoFont.pointSizeF() > 0) {
            m_badgeFont.setPointSizeF(std::max<qreal>(8.0, m_monoFont.pointSizeF() - 1.0));
        } else if (m_monoFont.pixelSize() > 0) {
            m_badgeFont.setPixelSize(std::max(10, m_monoFont.pixelSize() - 1));
        }
        m_badgeFont.setWeight(QFont::Medium);
    }

    void LogView::recomputeMetrics() {
        const QFontMetricsF monoFm(m_monoFont);
        const QFontMetricsF badgeFm(m_badgeFont);

        m_metrics.monoHeight = std::ceil(monoFm.height());
        m_metrics.monoLineStep = std::ceil(monoFm.height() * 1.28);
        m_metrics.monoAscent = monoFm.ascent();

        m_metrics.badgeHeight = std::ceil(badgeFm.height());
        m_metrics.badgeAscent = badgeFm.ascent();

        const QString sampleTime = m_fullTimestamps
            ? QStringLiteral("2026/12/28 20:22:00.000000")
            : QStringLiteral("20:22:00");
        m_metrics.timeColWidth = std::ceil(monoFm.horizontalAdvance(sampleTime));

        QFont boldBadge = m_badgeFont;
        boldBadge.setWeight(QFont::DemiBold);
        const QFontMetricsF boldBadgeFm(boldBadge);
        const qreal maxLabel = std::max({
            boldBadgeFm.horizontalAdvance(QStringLiteral("Warn")),
            boldBadgeFm.horizontalAdvance(QStringLiteral("Info")),
            boldBadgeFm.horizontalAdvance(QStringLiteral("Err")),
            boldBadgeFm.horizontalAdvance(QStringLiteral("Dbg")),
        });
        m_metrics.levelColWidth = std::ceil(maxLabel + 12.0);
        m_metrics.bodyLeft = kRailWidth + kGutterLeft + m_metrics.timeColWidth + kColGap + m_metrics.levelColWidth + kBodyGap;
        m_metrics.rowPadTop = 5.0;
        m_metrics.rowPadBottom = 6.0;
        m_metrics.hopGap = 2.0;
    }

    void LogView::setSearchPattern(const QRegularExpression &pattern) {
        if (m_searchPattern == pattern) return;
        m_searchPattern = pattern;
        relayoutAll();
    }

    void LogView::setEntries(QList<ParsedLogLine> entries) {
        m_entries = std::move(entries);
        m_selectedRows.clear();
        m_anchorRow = -1;
        m_currentRow = -1;
        m_hoverRow = -1;
        m_copiedFlashRow = -1;
        relayoutAll();
    }

    void LogView::appendEntries(const QList<ParsedLogLine> &entries) {
        if (entries.isEmpty()) return;
        const qreal bodyWidth = std::max<qreal>(80.0, viewport()->width() - m_metrics.bodyLeft - kRightPad);
        m_entries.reserve(m_entries.size() + entries.size());
        m_rowHeights.reserve(m_rowHeights.size() + entries.size());
        m_rowOffsets.reserve(m_rowOffsets.size() + entries.size());

        for (const auto &entry : entries) {
            m_entries.append(entry);
            const int h = measureRowHeight(entry, bodyWidth);
            m_rowHeights.push_back(h);
            m_totalHeight += h;
            m_rowOffsets.push_back(m_totalHeight);
        }
        updateScrollBars();
        viewport()->update();
    }

    void LogView::removeLeadingEntries(int count) {
        if (count <= 0) return;
        if (count >= m_entries.size()) {
            clearEntries();
            return;
        }
        const int removedHeight = m_rowOffsets[static_cast<size_t>(count)];
        m_entries.remove(0, count);
        m_rowHeights.erase(m_rowHeights.begin(), m_rowHeights.begin() + count);

        m_rowOffsets.resize(static_cast<size_t>(m_entries.size()) + 1);
        m_rowOffsets[0] = 0;
        for (size_t i = 0; i < m_rowHeights.size(); ++i) {
            m_rowOffsets[i + 1] = m_rowOffsets[i] + m_rowHeights[i];
        }
        m_totalHeight = m_rowOffsets.back();

        if (!m_selectedRows.isEmpty()) {
            QSet<int> shifted;
            for (int r : std::as_const(m_selectedRows)) {
                if (r >= count) shifted.insert(r - count);
            }
            m_selectedRows = std::move(shifted);
        }
        if (m_anchorRow >= 0) m_anchorRow = m_anchorRow >= count ? m_anchorRow - count : -1;
        if (m_currentRow >= 0) m_currentRow = m_currentRow >= count ? m_currentRow - count : -1;
        if (m_hoverRow >= 0) m_hoverRow = m_hoverRow >= count ? m_hoverRow - count : -1;
        if (m_copiedFlashRow >= 0) m_copiedFlashRow = m_copiedFlashRow >= count ? m_copiedFlashRow - count : -1;

        const int oldScroll = verticalScrollBar()->value();
        updateScrollBars();
        if (oldScroll > 0) {
            verticalScrollBar()->setValue(std::max(0, oldScroll - removedHeight));
        }
        viewport()->update();
    }

    void LogView::clearEntries() {
        m_entries.clear();
        m_rowHeights.clear();
        m_rowOffsets = {0};
        m_totalHeight = 0;
        m_maxUnwrappedWidth = 0;
        m_selectedRows.clear();
        m_anchorRow = -1;
        m_currentRow = -1;
        m_hoverRow = -1;
        m_copiedFlashRow = -1;
        updateScrollBars();
        viewport()->update();
    }

    void LogView::setFilterStatus(bool filterActive, int totalLineCount) {
        if (m_filterActive == filterActive && m_totalLineCount == totalLineCount) return;
        m_filterActive = filterActive;
        m_totalLineCount = totalLineCount;
        if (m_entries.isEmpty()) viewport()->update();
    }

    void LogView::setWrapLines(bool wrap) {
        if (m_wrapLines == wrap) return;
        m_wrapLines = wrap;
        setHorizontalScrollBarPolicy(wrap ? Qt::ScrollBarAlwaysOff : Qt::ScrollBarAsNeeded);
        if (wrap) horizontalScrollBar()->setValue(0);
        relayoutAll();
    }

    void LogView::setFullTimestamps(bool full) {
        if (m_fullTimestamps == full) return;
        m_fullTimestamps = full;
        recomputeMetrics();
        relayoutAll();
    }

    void LogView::setExpandChains(bool expand) {
        if (m_expandChains == expand) return;
        m_expandChains = expand;
        relayoutAll();
    }

    bool LogView::rowMatchesHiddenMeta(const ParsedLogLine &entry) const {
        if (m_searchPattern.pattern().isEmpty()) return false;
        if (!entry.sourcePrefix.isEmpty() && m_searchPattern.match(entry.sourcePrefix).hasMatch()) return true;
        return false;
    }

    QList<LogView::ChipSpec> LogView::buildChips(const ParsedLogLine &entry, qreal maxTotalWidth) const {
        QList<ChipSpec> chips;
        const QFontMetricsF badgeFm(m_badgeFont);
        const QFontMetricsF monoFm(m_monoFont);

        if (!entry.sourceLeaf.isEmpty()) {
            QString label = entry.sourceLeaf;
            if (!entry.sourceIsProfile && rowMatchesHiddenMeta(entry) && !entry.sourcePrefix.isEmpty()) {
                label = entry.sourcePrefix + entry.sourceLeaf;
            }
            const qreal maxChipText = std::max<qreal>(80.0, std::min<qreal>(230.0, maxTotalWidth * 0.45));
            const QString elided = badgeFm.elidedText(label, Qt::ElideMiddle, maxChipText);
            ChipSpec chip;
            chip.text = elided;
            chip.fill = m_palette.sourceFill;
            chip.border = m_palette.sourceBorder;
            chip.ink = m_palette.sourceInk;
            chip.width = std::ceil(badgeFm.horizontalAdvance(elided) + kChipPadH * 2.0);
            chip.isMono = false;
            chip.matchesSearch = !m_searchPattern.pattern().isEmpty()
                && (m_searchPattern.match(entry.sourceLeaf).hasMatch()
                    || (!entry.sourcePrefix.isEmpty() && m_searchPattern.match(entry.sourcePrefix).hasMatch()));
            chips.append(chip);
        }

        if (!entry.connectionIdText.isEmpty()) {
            const QColor connColor = m_palette.connections.isEmpty()
                ? m_palette.muted
                : m_palette.connections[static_cast<qsizetype>(entry.connectionId % m_palette.connections.size())];
            ChipSpec chip;
            chip.text = QLatin1Char('#') + entry.connectionIdText;
            chip.fill = withAlpha(connColor, 0.14);
            chip.border = withAlpha(connColor, 0.32);
            chip.ink = connColor;
            chip.width = std::ceil(monoFm.horizontalAdvance(chip.text) + kChipPadH * 2.0);
            chip.isMono = true;
            chip.matchesSearch = !m_searchPattern.pattern().isEmpty()
                && m_searchPattern.match(entry.connectionIdText).hasMatch();
            chips.append(chip);
        }

        return chips;
    }

    int LogView::measureRowHeight(const ParsedLogLine &entry, qreal bodyWidth) const {
        const auto chips = buildChips(entry, bodyWidth);
        qreal chipsWidth = 0.0;
        for (int i = 0; i < chips.size(); ++i) {
            if (i > 0) chipsWidth += kChipGap;
            chipsWidth += chips[i].width;
        }
        const qreal inlineOffset = chipsWidth > 0.0 ? (chipsWidth + 8.0) : 0.0;
        const bool dropBelowChips = m_wrapLines && inlineOffset > 0.0 && (bodyWidth - inlineOffset) < kMinInlineBodyWidth;

        qreal y = m_metrics.rowPadTop;
        qreal firstOffset = inlineOffset;
        if (dropBelowChips) {
            y += m_metrics.monoLineStep;
            firstOffset = 0.0;
        }

        const bool useChains = m_expandChains && entry.chainHops.size() >= 2;
        if (useChains) {
            for (int i = 0; i < entry.chainHops.size(); ++i) {
                QTextLayout layout(entry.chainHops[i], m_monoFont);
                const qreal left = (i == 0) ? m_metrics.bodyLeft : (m_metrics.bodyLeft + kChainIndent);
                const qreal availW = (i == 0) ? bodyWidth : std::max<qreal>(40.0, bodyWidth - kChainIndent);
                const qreal offset = (i == 0) ? firstOffset : 0.0;
                if (i > 0) y += m_metrics.hopGap;
                y = layoutTextBlock(layout, left, availW, offset, y, m_metrics.monoLineStep, m_wrapLines);
            }
        } else {
            QTextLayout layout(entry.body, m_monoFont);
            y = layoutTextBlock(layout, m_metrics.bodyLeft, bodyWidth, firstOffset, y, m_metrics.monoLineStep, m_wrapLines);
        }

        // Ensure single-line rows always have at least one full line height.
        const qreal minHeight = m_metrics.rowPadTop + m_metrics.monoLineStep + m_metrics.rowPadBottom;
        return static_cast<int>(std::ceil(std::max(minHeight, y + m_metrics.rowPadBottom)));
    }

    void LogView::relayoutAll() {
        const qreal bodyWidth = std::max<qreal>(80.0, viewport()->width() - m_metrics.bodyLeft - kRightPad);
        m_rowHeights.resize(static_cast<size_t>(m_entries.size()));
        m_rowOffsets.resize(static_cast<size_t>(m_entries.size()) + 1);
        m_rowOffsets[0] = 0;
        m_maxUnwrappedWidth = 0;

        const QFontMetricsF monoFm(m_monoFont);
        for (int i = 0; i < m_entries.size(); ++i) {
            const int h = measureRowHeight(m_entries[i], bodyWidth);
            m_rowHeights[static_cast<size_t>(i)] = h;
            m_rowOffsets[static_cast<size_t>(i) + 1] = m_rowOffsets[static_cast<size_t>(i)] + h;
            if (!m_wrapLines) {
                const auto chips = buildChips(m_entries[i], bodyWidth);
                qreal chipsW = 0.0;
                for (int c = 0; c < chips.size(); ++c) chipsW += (c > 0 ? kChipGap : 0.0) + chips[c].width;
                const qreal textW = monoFm.horizontalAdvance(m_entries[i].body);
                const int fullW = static_cast<int>(std::ceil(m_metrics.bodyLeft + chipsW + 12.0 + textW + kRightPad));
                m_maxUnwrappedWidth = std::max(m_maxUnwrappedWidth, fullW);
            }
        }
        m_totalHeight = m_rowOffsets.back();
        updateScrollBars();
        viewport()->update();
    }

    void LogView::updateScrollBars() {
        const int vh = std::max(1, viewport()->height());
        const int vw = std::max(1, viewport()->width());

        auto *vbar = verticalScrollBar();
        vbar->setPageStep(vh);
        vbar->setSingleStep(static_cast<int>(std::ceil(m_metrics.monoLineStep * 2.0)));
        vbar->setRange(0, std::max(0, m_totalHeight - vh));

        auto *hbar = horizontalScrollBar();
        if (m_wrapLines) {
            hbar->setRange(0, 0);
        } else {
            hbar->setPageStep(vw);
            hbar->setSingleStep(static_cast<int>(std::ceil(m_metrics.monoHeight * 2.0)));
            hbar->setRange(0, std::max(0, m_maxUnwrappedWidth - vw));
        }
    }

    void LogView::paintEvent(QPaintEvent *event) {
        QPainter painter(viewport());
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setRenderHint(QPainter::TextAntialiasing, true);

        const QRect vpRect = viewport()->rect();
        painter.fillRect(event->rect(), m_palette.canvas);

        if (m_entries.isEmpty()) {
            m_resetFilterRect = QRect();
            const QString heading = (m_filterActive && m_totalLineCount > 0)
                ? tr("No log entries match the current filter")
                : tr("No logs yet");
            QFont uiFont = qApp ? qApp->font() : m_badgeFont;
            painter.setFont(uiFont);
            painter.setPen(m_palette.muted);

            const QFontMetricsF fm(uiFont);
            const qreal centerY = vpRect.height() * 0.48;
            const QRectF textRect(16, centerY - fm.height(), vpRect.width() - 32, fm.height() + 4);
            painter.drawText(textRect, Qt::AlignCenter, heading);

            if (m_filterActive && m_totalLineCount > 0) {
                const QString actionText = tr("Reset filter");
                const qreal btnW = std::ceil(fm.horizontalAdvance(actionText) + 22.0);
                const qreal btnH = std::ceil(fm.height() + 10.0);
                const QRectF btnRect((vpRect.width() - btnW) * 0.5, textRect.bottom() + 10.0, btnW, btnH);
                m_resetFilterRect = btnRect.toAlignedRect();

                QPainterPath path;
                path.addRoundedRect(btnRect, 4.0, 4.0);
                painter.fillPath(path, withAlpha(m_palette.accent, m_hoverResetFilter ? 0.22 : 0.12));
                painter.setPen(QPen(withAlpha(m_palette.accent, 0.45), 1.0));
                painter.drawPath(path);
                painter.setPen(m_palette.accent);
                painter.drawText(btnRect, Qt::AlignCenter, actionText);
            }
            return;
        }

        const int scrollY = verticalScrollBar()->value();
        const int scrollX = m_wrapLines ? 0 : horizontalScrollBar()->value();
        const int clipTop = scrollY + event->rect().top();
        const int clipBottom = scrollY + event->rect().bottom();

        // Binary search first visible row.
        auto it = std::upper_bound(m_rowOffsets.begin() + 1, m_rowOffsets.end(), clipTop);
        int firstRow = static_cast<int>(it - m_rowOffsets.begin()) - 1;
        firstRow = std::clamp(firstRow, 0, static_cast<int>(m_entries.size()) - 1);

        const qreal bodyWidth = std::max<qreal>(80.0, vpRect.width() - m_metrics.bodyLeft - kRightPad);
        QFont boldBadgeFont = m_badgeFont;
        boldBadgeFont.setWeight(QFont::DemiBold);

        QFont milestoneMonoFont = m_monoFont;
        milestoneMonoFont.setWeight(QFont::DemiBold);

        for (int row = firstRow; row < m_entries.size(); ++row) {
            const int rowTopDoc = m_rowOffsets[static_cast<size_t>(row)];
            const int rowH = m_rowHeights[static_cast<size_t>(row)];
            if (rowTopDoc > clipBottom) break;

            const qreal rowY = rowTopDoc - scrollY;
            const QRectF rowRect(0.0, rowY, vpRect.width(), rowH);
            const ParsedLogLine &entry = m_entries[row];
            const int lvlIdx = static_cast<int>(entry.level);
            const bool selected = m_selectedRows.contains(row);
            const bool hovered = (row == m_hoverRow);
            const bool flashed = (row == m_copiedFlashRow);

            // 1. Row background wash
            if (flashed) {
                painter.fillRect(rowRect, withAlpha(m_palette.success, 0.16));
            } else if (selected) {
                painter.fillRect(rowRect, m_palette.selectionFill);
            } else {
                if (m_palette.levelRowWash[lvlIdx].isValid()) {
                    painter.fillRect(rowRect, m_palette.levelRowWash[lvlIdx]);
                } else if (entry.kind == LogKind::MilestoneStart) {
                    painter.fillRect(rowRect, m_palette.accentRowWash);
                } else if (entry.kind == LogKind::Success) {
                    painter.fillRect(rowRect, m_palette.successRowWash);
                }
                if (hovered) {
                    painter.fillRect(rowRect, m_palette.hoverFill);
                }
            }

            // 2. Left 3px severity / milestone / selection rail
            QColor railColor;
            if (selected) {
                railColor = m_palette.selectionRail;
            } else if (entry.level == LogLevel::Error || entry.level == LogLevel::Warn) {
                railColor = m_palette.levelInk[lvlIdx];
            } else if (entry.kind == LogKind::MilestoneStart) {
                railColor = m_palette.accent;
            } else if (entry.kind == LogKind::Success) {
                railColor = m_palette.success;
            }
            if (railColor.isValid()) {
                painter.fillRect(QRectF(0.0, rowY, kRailWidth, rowH - 1.0), railColor);
            }

            // 3. Subtle bottom hairline divider separating distinct entries
            painter.fillRect(QRectF(kRailWidth, rowY + rowH - 1.0, vpRect.width() - kRailWidth, 1.0), m_palette.divider);

            painter.save();
            if (scrollX != 0) painter.translate(-scrollX, 0);

            const qreal firstBaselineY = rowY + m_metrics.rowPadTop + m_metrics.monoAscent;

            // 4. Timestamp column
            const QString &timeText = (m_fullTimestamps && !entry.fullTimestamp.isEmpty())
                ? entry.fullTimestamp
                : entry.shortTime;
            const qreal timeX = kRailWidth + kGutterLeft;
            painter.setFont(m_monoFont);
            painter.setPen(entry.syntheticTime ? withAlpha(m_palette.muted, 0.78) : m_palette.muted);
            painter.drawText(QPointF(timeX, firstBaselineY), timeText);

            // 5. Severity badge column (consistent centered track across all 4 levels)
            const qreal levelX = timeX + m_metrics.timeColWidth + kColGap;
            const QString levelText = levelBadgeLabel(entry.level);
            const qreal badgeBoxH = std::max(m_metrics.badgeHeight + 2.0, m_metrics.monoHeight + 1.0);
            const qreal badgeBoxY = rowY + m_metrics.rowPadTop + (m_metrics.monoHeight - badgeBoxH) * 0.5;
            const QRectF levelRect(levelX, badgeBoxY, m_metrics.levelColWidth, badgeBoxH);

            if (entry.level == LogLevel::Error || entry.level == LogLevel::Warn) {
                QPainterPath pill;
                pill.addRoundedRect(levelRect.adjusted(0.5, 0.5, -0.5, -0.5), kChipRadius, kChipRadius);
                painter.fillPath(pill, m_palette.levelPillFill[lvlIdx]);
                painter.setPen(QPen(m_palette.levelPillBorder[lvlIdx], 1.0));
                painter.drawPath(pill);
                painter.setFont(boldBadgeFont);
                painter.setPen(m_palette.levelInk[lvlIdx]);
                painter.drawText(levelRect, Qt::AlignCenter, levelText);
            } else {
                painter.setFont(m_badgeFont);
                const QColor quietInk = (entry.level == LogLevel::Info)
                    ? withAlpha(m_palette.levelInk[lvlIdx], 0.82)
                    : withAlpha(m_palette.muted, 0.78);
                painter.setPen(quietInk);
                const qreal labelW = QFontMetricsF(m_badgeFont).horizontalAdvance(levelText);
                const qreal centeredX = levelX + (m_metrics.levelColWidth - labelW) * 0.5;
                painter.drawText(QPointF(centeredX, firstBaselineY), levelText);
            }

            // 6. Inline source & connection ID chips
            const auto chips = buildChips(entry, bodyWidth);
            qreal chipX = m_metrics.bodyLeft;
            const qreal chipH = std::max(m_metrics.badgeHeight + 4.0, m_metrics.monoHeight + 2.0);
            const qreal chipY = rowY + m_metrics.rowPadTop + (m_metrics.monoHeight - chipH) * 0.5;

            for (const auto &chip : chips) {
                const QRectF chipRect(chipX, chipY, chip.width, chipH);
                QPainterPath chipPath;
                chipPath.addRoundedRect(chipRect.adjusted(0.5, 0.5, -0.5, -0.5), kChipRadius, kChipRadius);
                painter.fillPath(chipPath, chip.matchesSearch ? m_palette.searchBg : chip.fill);
                painter.setPen(QPen(chip.matchesSearch ? m_palette.searchBg : chip.border, 1.0));
                painter.drawPath(chipPath);

                painter.setFont(chip.isMono ? m_monoFont : m_badgeFont);
                painter.setPen(chip.matchesSearch ? m_palette.searchFg : chip.ink);
                painter.drawText(chipRect, Qt::AlignCenter, chip.text);
                chipX += chip.width + kChipGap;
            }

            const qreal chipsTotalW = chips.isEmpty() ? 0.0 : (chipX - m_metrics.bodyLeft - kChipGap);
            const qreal inlineOffset = chipsTotalW > 0.0 ? (chipsTotalW + 8.0) : 0.0;
            const bool dropBelowChips = m_wrapLines && inlineOffset > 0.0 && (bodyWidth - inlineOffset) < kMinInlineBodyWidth;

            qreal textY = rowY + m_metrics.rowPadTop;
            qreal firstOffset = inlineOffset;
            if (dropBelowChips) {
                textY += m_metrics.monoLineStep;
                firstOffset = 0.0;
            }

            // 7. Body text (with optional Xray " > " chain expansion)
            const QFont &bodyFont = (entry.kind == LogKind::MilestoneStart || entry.kind == LogKind::Success)
                ? milestoneMonoFont
                : m_monoFont;
            const bool useChains = m_expandChains && entry.chainHops.size() >= 2;

            if (useChains) {
                const qreal chainTopY = textY + m_metrics.monoLineStep;
                qreal lastHopMidY = chainTopY;
                for (int i = 0; i < entry.chainHops.size(); ++i) {
                    const bool isLast = (i == entry.chainHops.size() - 1);
                    const qreal left = (i == 0) ? m_metrics.bodyLeft : (m_metrics.bodyLeft + kChainIndent);
                    const qreal availW = (i == 0) ? bodyWidth : std::max<qreal>(40.0, bodyWidth - kChainIndent);
                    const qreal offset = (i == 0) ? firstOffset : 0.0;
                    if (i > 0) {
                        textY += m_metrics.hopGap;
                        // Subtle chevron indicator for nested error hop
                        const qreal hopBaseline = textY + m_metrics.monoAscent;
                        lastHopMidY = textY + m_metrics.monoHeight * 0.5;
                        painter.setFont(m_monoFont);
                        painter.setPen(m_palette.muted);
                        painter.drawText(QPointF(m_metrics.bodyLeft + 3.0, hopBaseline), QStringLiteral("›"));
                    }

                    QTextLayout layout(entry.chainHops[i], bodyFont);
                    layout.setFormats(buildInlineFormats(
                        entry.chainHops[i], entry.level, entry.kind, isLast, i > 0, m_palette, m_searchPattern));
                    const qreal nextY = layoutTextBlock(layout, left, availW, offset, textY, m_metrics.monoLineStep, m_wrapLines);
                    layout.draw(&painter, QPointF(0, 0));
                    textY = nextY;
                }
                // Subtle vertical tree rail linking chain hops
                if (lastHopMidY > chainTopY + 1.0) {
                    painter.setPen(QPen(m_palette.chainGuide, 1.0));
                    painter.drawLine(QPointF(m_metrics.bodyLeft + 0.5, chainTopY + 1.0),
                                     QPointF(m_metrics.bodyLeft + 0.5, lastHopMidY + 1.0));
                }
            } else {
                QTextLayout layout(entry.body, bodyFont);
                layout.setFormats(buildInlineFormats(
                    entry.body, entry.level, entry.kind, true, false, m_palette, m_searchPattern));
                layoutTextBlock(layout, m_metrics.bodyLeft, bodyWidth, firstOffset, textY, m_metrics.monoLineStep, m_wrapLines);
                layout.draw(&painter, QPointF(0, 0));
            }

            painter.restore();
        }
    }

    void LogView::resizeEvent(QResizeEvent *event) {
        QAbstractScrollArea::resizeEvent(event);
        const auto *vbar = verticalScrollBar();
        const bool wasAtBottom = vbar->maximum() == 0 || vbar->value() >= vbar->maximum() - 4;
        relayoutAll();
        if (wasAtBottom) scrollToBottom();
    }

    int LogView::rowAt(const QPoint &viewportPos) const {
        if (m_entries.isEmpty()) return -1;
        const int docY = viewportPos.y() + verticalScrollBar()->value();
        if (docY < 0 || docY >= m_totalHeight) return -1;
        auto it = std::upper_bound(m_rowOffsets.begin() + 1, m_rowOffsets.end(), docY);
        const int row = static_cast<int>(it - m_rowOffsets.begin()) - 1;
        return (row >= 0 && row < m_entries.size()) ? row : -1;
    }

    void LogView::selectRange(int anchor, int target) {
        if (anchor < 0 || target < 0 || m_entries.isEmpty()) return;
        const int lo = std::clamp(std::min(anchor, target), 0, static_cast<int>(m_entries.size()) - 1);
        const int hi = std::clamp(std::max(anchor, target), 0, static_cast<int>(m_entries.size()) - 1);
        m_selectedRows.clear();
        for (int r = lo; r <= hi; ++r) m_selectedRows.insert(r);
    }

    void LogView::mousePressEvent(QMouseEvent *event) {
        if (m_entries.isEmpty() && event->button() == Qt::LeftButton && m_resetFilterRect.contains(event->pos())) {
            emit resetFilterRequested();
            event->accept();
            return;
        }

        const int row = rowAt(event->pos());
        if (event->button() == Qt::LeftButton) {
            if (row < 0) {
                clearSelection();
            } else if (event->modifiers().testFlag(Qt::ShiftModifier) && m_anchorRow >= 0) {
                selectRange(m_anchorRow, row);
                m_currentRow = row;
            } else if (event->modifiers().testFlag(Qt::ControlModifier)) {
                if (m_selectedRows.contains(row)) m_selectedRows.remove(row);
                else m_selectedRows.insert(row);
                m_anchorRow = row;
                m_currentRow = row;
            } else {
                m_selectedRows.clear();
                m_selectedRows.insert(row);
                m_anchorRow = row;
                m_currentRow = row;
                m_dragging = true;
            }
            viewport()->update();
            event->accept();
            return;
        }

        if (event->button() == Qt::RightButton && row >= 0 && !m_selectedRows.contains(row)) {
            m_selectedRows.clear();
            m_selectedRows.insert(row);
            m_anchorRow = row;
            m_currentRow = row;
            viewport()->update();
        }
        QAbstractScrollArea::mousePressEvent(event);
    }

    void LogView::mouseMoveEvent(QMouseEvent *event) {
        if (m_entries.isEmpty()) {
            const bool overBtn = !m_resetFilterRect.isNull() && m_resetFilterRect.contains(event->pos());
            if (overBtn != m_hoverResetFilter) {
                m_hoverResetFilter = overBtn;
                viewport()->setCursor(overBtn ? Qt::PointingHandCursor : Qt::ArrowCursor);
                viewport()->update();
            }
            return;
        }
        if (m_hoverResetFilter) {
            m_hoverResetFilter = false;
            viewport()->setCursor(Qt::ArrowCursor);
        }

        const int row = rowAt(event->pos());
        if (m_dragging && row >= 0 && m_anchorRow >= 0) {
            selectRange(m_anchorRow, row);
            m_currentRow = row;
            ensureRowVisible(row);
            viewport()->update();
        }
        if (row != m_hoverRow) {
            m_hoverRow = row;
            viewport()->update();
        }
    }

    void LogView::mouseReleaseEvent(QMouseEvent *event) {
        if (event->button() == Qt::LeftButton) m_dragging = false;
        QAbstractScrollArea::mouseReleaseEvent(event);
    }

    void LogView::mouseDoubleClickEvent(QMouseEvent *event) {
        if (event->button() == Qt::LeftButton) {
            const int row = rowAt(event->pos());
            if (row >= 0) {
                copyTextWithFeedback(m_entries[row].raw, row);
                event->accept();
                return;
            }
        }
        QAbstractScrollArea::mouseDoubleClickEvent(event);
    }

    void LogView::leaveEvent(QEvent *event) {
        if (m_hoverRow != -1 || m_hoverResetFilter) {
            m_hoverRow = -1;
            m_hoverResetFilter = false;
            viewport()->setCursor(Qt::ArrowCursor);
            viewport()->update();
        }
        QAbstractScrollArea::leaveEvent(event);
    }

    void LogView::keyPressEvent(QKeyEvent *event) {
        if (event->matches(QKeySequence::Copy)) {
            copy();
            event->accept();
            return;
        }
        if (event->matches(QKeySequence::SelectAll)) {
            selectAll();
            event->accept();
            return;
        }
        if (event->matches(QKeySequence::Find)) {
            emit filterFocusRequested();
            event->accept();
            return;
        }
        if (event->key() == Qt::Key_Escape && !m_selectedRows.isEmpty()) {
            clearSelection();
            event->accept();
            return;
        }

        if (!m_entries.isEmpty()) {
            const int last = static_cast<int>(m_entries.size()) - 1;
            int next = -1;
            if (event->key() == Qt::Key_Up) {
                next = m_currentRow < 0 ? last : std::max(0, m_currentRow - 1);
            } else if (event->key() == Qt::Key_Down) {
                next = m_currentRow < 0 ? 0 : std::min(last, m_currentRow + 1);
            } else if (event->key() == Qt::Key_Home && event->modifiers().testFlag(Qt::ControlModifier)) {
                next = 0;
            } else if (event->key() == Qt::Key_End && event->modifiers().testFlag(Qt::ControlModifier)) {
                next = last;
            }
            if (next >= 0) {
                if (event->modifiers().testFlag(Qt::ShiftModifier) && m_anchorRow >= 0) {
                    selectRange(m_anchorRow, next);
                } else {
                    m_selectedRows.clear();
                    m_selectedRows.insert(next);
                    m_anchorRow = next;
                }
                m_currentRow = next;
                ensureRowVisible(next);
                viewport()->update();
                event->accept();
                return;
            }
        }
        QAbstractScrollArea::keyPressEvent(event);
    }

    bool LogView::viewportEvent(QEvent *event) {
        if (event->type() == QEvent::ToolTip) {
            const auto *help = static_cast<QHelpEvent *>(event);
            const int row = rowAt(help->pos());
            if (row >= 0) {
                QToolTip::showText(help->globalPos(), formatTooltip(m_entries[row]), viewport());
            } else {
                QToolTip::hideText();
            }
            return true;
        }
        return QAbstractScrollArea::viewportEvent(event);
    }

    void LogView::changeEvent(QEvent *event) {
        if (event->type() == QEvent::FontChange) {
            rebuildFonts();
            recomputeMetrics();
            relayoutAll();
        }
        QAbstractScrollArea::changeEvent(event);
    }

    QString LogView::formatTooltip(const ParsedLogLine &entry) const {
        QStringList lines;
        const QString timeLine = entry.fullTimestamp.isEmpty()
            ? tr("Time: %1 (local)").arg(entry.shortTime)
            : tr("Time: %1").arg(entry.fullTimestamp);
        lines << timeLine;
        lines << tr("Level: %1").arg(levelFullName(entry.level));
        if (!entry.sourceLeaf.isEmpty()) {
            const QString fullSource = entry.sourceIsProfile
                ? QStringLiteral("[%1] %2").arg(entry.sourcePrefix, entry.sourceLeaf)
                : (entry.sourcePrefix + entry.sourceLeaf);
            lines << tr("Source: %1").arg(fullSource);
        }
        if (!entry.connectionIdText.isEmpty()) {
            lines << tr("Connection: #%1").arg(entry.connectionIdText);
        }
        lines << tr("Double-click to copy raw line");
        return lines.join(QLatin1Char('\n'));
    }

    void LogView::ensureRowVisible(int row) {
        if (row < 0 || row >= m_entries.size()) return;
        const int top = m_rowOffsets[static_cast<size_t>(row)];
        const int bottom = m_rowOffsets[static_cast<size_t>(row) + 1];
        auto *vbar = verticalScrollBar();
        const int scrollY = vbar->value();
        const int vh = viewport()->height();
        if (top < scrollY) {
            vbar->setValue(top);
        } else if (bottom > scrollY + vh) {
            vbar->setValue(bottom - vh);
        }
    }

    void LogView::scrollToBottom() {
        verticalScrollBar()->setValue(verticalScrollBar()->maximum());
    }

    QString LogView::selectedRawText() const {
        if (m_selectedRows.isEmpty()) return {};
        QList<int> rows(m_selectedRows.begin(), m_selectedRows.end());
        std::sort(rows.begin(), rows.end());
        QStringList out;
        out.reserve(rows.size());
        for (int r : rows) {
            if (r >= 0 && r < m_entries.size()) out << m_entries[r].raw;
        }
        return out.join(QLatin1Char('\n'));
    }

    QString LogView::selectedMessageText() const {
        if (m_selectedRows.isEmpty()) return {};
        QList<int> rows(m_selectedRows.begin(), m_selectedRows.end());
        std::sort(rows.begin(), rows.end());
        QStringList out;
        out.reserve(rows.size());
        for (int r : rows) {
            if (r >= 0 && r < m_entries.size()) out << m_entries[r].body;
        }
        return out.join(QLatin1Char('\n'));
    }

    QString LogView::allVisibleRawText() const {
        QStringList out;
        out.reserve(m_entries.size());
        for (const auto &entry : m_entries) out << entry.raw;
        return out.join(QLatin1Char('\n'));
    }

    void LogView::copyTextWithFeedback(const QString &text, int feedbackRow) {
        if (text.isEmpty()) return;
        if (auto *cb = QApplication::clipboard()) cb->setText(text);
        if (feedbackRow >= 0 && feedbackRow < m_entries.size()) {
            m_copiedFlashRow = feedbackRow;
            viewport()->update();
            QTimer::singleShot(260, this, [this, feedbackRow] {
                if (m_copiedFlashRow == feedbackRow) {
                    m_copiedFlashRow = -1;
                    viewport()->update();
                }
            });
        }
    }

    void LogView::copy() {
        copyTextWithFeedback(selectedRawText());
    }

    void LogView::copyMessage() {
        copyTextWithFeedback(selectedMessageText());
    }

    void LogView::copyAll() {
        copyTextWithFeedback(allVisibleRawText());
    }

    void LogView::selectAll() {
        if (m_entries.isEmpty()) return;
        m_selectedRows.clear();
        m_selectedRows.reserve(m_entries.size());
        for (int i = 0; i < m_entries.size(); ++i) m_selectedRows.insert(i);
        m_anchorRow = 0;
        m_currentRow = static_cast<int>(m_entries.size()) - 1;
        viewport()->update();
    }

    void LogView::clearSelection() {
        if (m_selectedRows.isEmpty()) return;
        m_selectedRows.clear();
        viewport()->update();
    }

    QMenu *LogView::createContextMenu(const QPoint &viewportPos) {
        auto *menu = new QMenu(this);
        const int clickedRow = rowAt(viewportPos);
        const bool hasSel = hasSelection();

        auto *actCopy = menu->addAction(tr("Copy"));
        actCopy->setShortcut(QKeySequence::Copy);
        actCopy->setEnabled(hasSel || clickedRow >= 0);
        connect(actCopy, &QAction::triggered, this, [this, clickedRow] {
            if (hasSelection()) copy();
            else if (clickedRow >= 0 && clickedRow < m_entries.size()) copyTextWithFeedback(m_entries[clickedRow].raw, clickedRow);
        });

        auto *actCopyMsg = menu->addAction(tr("Copy message"));
        actCopyMsg->setEnabled(hasSel || clickedRow >= 0);
        connect(actCopyMsg, &QAction::triggered, this, [this, clickedRow] {
            if (hasSelection()) copyMessage();
            else if (clickedRow >= 0 && clickedRow < m_entries.size()) copyTextWithFeedback(m_entries[clickedRow].body, clickedRow);
        });

        auto *actCopyAll = menu->addAction(tr("Copy all visible"));
        actCopyAll->setEnabled(!m_entries.isEmpty());
        connect(actCopyAll, &QAction::triggered, this, &LogView::copyAll);

        auto *actSelectAll = menu->addAction(tr("Select all"));
        actSelectAll->setShortcut(QKeySequence::SelectAll);
        actSelectAll->setEnabled(!m_entries.isEmpty());
        connect(actSelectAll, &QAction::triggered, this, &LogView::selectAll);

        menu->addSeparator();

        auto *actWrap = menu->addAction(tr("Wrap long lines"));
        actWrap->setCheckable(true);
        actWrap->setChecked(m_wrapLines);
        connect(actWrap, &QAction::toggled, this, &LogView::setWrapLines);

        auto *actFullTime = menu->addAction(tr("Full timestamps"));
        actFullTime->setCheckable(true);
        actFullTime->setChecked(m_fullTimestamps);
        connect(actFullTime, &QAction::toggled, this, &LogView::setFullTimestamps);

        auto *actChains = menu->addAction(tr("Expand error chains"));
        actChains->setCheckable(true);
        actChains->setChecked(m_expandChains);
        connect(actChains, &QAction::toggled, this, &LogView::setExpandChains);

        menu->addSeparator();

        auto *actClear = menu->addAction(tr("Clear"));
        connect(actClear, &QAction::triggered, this, &LogView::clearRequested);

        return menu;
    }

} // namespace UiWidgets
