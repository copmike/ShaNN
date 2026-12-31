#include "include/ui/setting/dialog_process_bypass.h"

#include "include/api/RPC.h"
#include "include/database/SettingsRepo.h"
#include "include/engine/EngineHost.h"
#include "include/engine/connection/ConnectionManager.h"
#include "include/engine/services/SettingsService.h"
#include "include/global/Configs.hpp"
#include "include/global/Utils.hpp"
#include "include/ui/setting/ThemeManager.hpp"
#include "include/ui/utils/GuiUtils.hpp"

#include <QAbstractButton>
#include <QAbstractListModel>
#include <QApplication>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileInfo>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHelpEvent>
#include <QIcon>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListView>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPointer>
#include <QPushButton>
#include <QScreen>
#include <QScrollBar>
#include <QShortcut>
#include <QSplitter>
#include <QStackedLayout>
#include <QStyle>
#include <QStyledItemDelegate>
#include <QTextStream>
#include <QToolTip>
#include <QVariantAnimation>
#include <QVBoxLayout>

#include <algorithm>
#include <functional>

namespace {
    struct DesktopAppInfo {
        QString displayName;
        QString iconName;
    };

    struct ProcessScanResult {
        QList<DialogProcessBypass::RunningProcess> processes;
        bool usedFallback = false;
    };

    QColor blendColors(const QColor &a, const QColor &b, qreal keepA) {
        return QColor::fromRgbF(
            a.redF() * keepA + b.redF() * (1.0 - keepA),
            a.greenF() * keepA + b.greenF() * (1.0 - keepA),
            a.blueF() * keepA + b.blueF() * (1.0 - keepA),
            a.alphaF() * keepA + b.alphaF() * (1.0 - keepA));
    }

    QColor withAlpha(QColor c, qreal alpha) {
        c.setAlphaF(static_cast<float>(qBound(0.0, alpha, 1.0)));
        return c;
    }

    int deterministicHue(const QString &text) {
        uint h = 2166136261u;
        for (const QChar ch : text.toLower()) {
            h ^= static_cast<uint>(ch.unicode());
            h *= 16777619u;
        }
        return static_cast<int>(h % 360u);
    }

    QFont monoPathFont(const QFont &base) {
        QFont f = QFontDatabase::systemFont(QFontDatabase::FixedFont);
        const qreal basePt = base.pointSizeF() > 0 ? base.pointSizeF() : 9.5;
        f.setPointSizeF(qMax(7.5, basePt - 1.1));
        return f;
    }

    QString extractExecBinary(const QString &execLine) {
        QString s = execLine.trimmed();
        if (s.isEmpty()) return {};
        // Tokenize lightly, skipping leading `env` and KEY=VAL assignments.
        QStringList tokens;
        QString cur;
        bool inSingle = false;
        bool inDouble = false;
        for (int i = 0; i < s.size(); ++i) {
            const QChar ch = s[i];
            if (ch == QLatin1Char('\'') && !inDouble) {
                inSingle = !inSingle;
            } else if (ch == QLatin1Char('"') && !inSingle) {
                inDouble = !inDouble;
            } else if (ch.isSpace() && !inSingle && !inDouble) {
                if (!cur.isEmpty()) {
                    tokens.append(cur);
                    cur.clear();
                }
            } else {
                cur.append(ch);
            }
        }
        if (!cur.isEmpty()) tokens.append(cur);

        for (const QString &tok : tokens) {
            const QString base = QFileInfo(tok).fileName();
            if (base == QLatin1String("env")) continue;
            if (tok.contains(QLatin1Char('=')) && !tok.startsWith(QLatin1Char('/'))) continue;
            if (base.startsWith(QLatin1Char('%'))) continue;
            return base;
        }
        return {};
    }

    QHash<QString, DesktopAppInfo> loadDesktopAppsIndex() {
        QHash<QString, DesktopAppInfo> map;
        const QString home = QDir::homePath();
        const QStringList dirs = {
            QStringLiteral("/usr/share/applications"),
            QStringLiteral("/usr/local/share/applications"),
            home + QStringLiteral("/.local/share/applications"),
            QStringLiteral("/var/lib/flatpak/exports/share/applications"),
            home + QStringLiteral("/.local/share/flatpak/exports/share/applications"),
        };

        for (const QString &dirPath : dirs) {
            QDir dir(dirPath);
            if (!dir.exists()) continue;
            const QStringList files = dir.entryList({QStringLiteral("*.desktop")}, QDir::Files | QDir::Readable);
            for (const QString &fileName : files) {
                QFile file(dir.filePath(fileName));
                if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) continue;
                bool inMain = false;
                bool noDisplay = false;
                QString name;
                QString icon;
                QString execBin;
                QTextStream in(&file);
                while (!in.atEnd()) {
                    const QString line = in.readLine().trimmed();
                    if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) continue;
                    if (line.startsWith(QLatin1Char('['))) {
                        if (inMain) break;
                        inMain = (line == QLatin1String("[Desktop Entry]"));
                        continue;
                    }
                    if (!inMain) continue;
                    if (line.startsWith(QLatin1String("NoDisplay="))) {
                        noDisplay = line.mid(10).compare(QLatin1String("true"), Qt::CaseInsensitive) == 0;
                    } else if (name.isEmpty() && line.startsWith(QLatin1String("Name="))) {
                        name = line.mid(5).trimmed();
                    } else if (icon.isEmpty() && line.startsWith(QLatin1String("Icon="))) {
                        icon = line.mid(5).trimmed();
                    } else if (execBin.isEmpty() && line.startsWith(QLatin1String("Exec="))) {
                        execBin = extractExecBinary(line.mid(5));
                    }
                }
                if (noDisplay || execBin.isEmpty()) continue;
                const QString key = execBin.toLower();
                if (!map.contains(key)) {
                    map.insert(key, DesktopAppInfo{name, icon});
                }
            }
        }
        return map;
    }

    bool isSystemPlumbingProcess(const QString &name, const QString &path) {
        const QString lower = name.toLower();
        static const QStringList exactPlumbing = {
            QStringLiteral("systemd"),          QStringLiteral("dbus-daemon"),
            QStringLiteral("dbus-broker"),      QStringLiteral("dbus-broker-launch"),
            QStringLiteral("pipewire"),         QStringLiteral("pipewire-pulse"),
            QStringLiteral("wireplumber"),      QStringLiteral("pulseaudio"),
            QStringLiteral("polkitd"),          QStringLiteral("rtkit-daemon"),
            QStringLiteral("upowerd"),          QStringLiteral("udisksd"),
            QStringLiteral("avahi-daemon"),     QStringLiteral("wpa_supplicant"),
            QStringLiteral("bluetoothd"),       QStringLiteral("networkmanager"),
            QStringLiteral("modemmanager"),     QStringLiteral("accounts-daemon"),
            QStringLiteral("colord"),           QStringLiteral("thermald"),
            QStringLiteral("power-profiles-daemon"), QStringLiteral("agetty"),
            QStringLiteral("login"),            QStringLiteral("init"),
            QStringLiteral("ssh-agent"),        QStringLiteral("gpg-agent"),
            QStringLiteral("gnome-keyring-daemon"), QStringLiteral("dconf-service"),
            QStringLiteral("keyboxd"),          QStringLiteral("dirmngr"),
            QStringLiteral("hyprland"),         QStringLiteral("waybar"),
            QStringLiteral("swaync"),           QStringLiteral("mako"),
            QStringLiteral("dunst"),            QStringLiteral("wl-paste"),
            QStringLiteral("wl-copy"),          QStringLiteral("cliphist"),
            QStringLiteral("swww-daemon"),      QStringLiteral("hypridle"),
            QStringLiteral("hyprlock"),         QStringLiteral("hyprpaper"),
            QStringLiteral("hyprsunset"),       QStringLiteral("xwayland"),
            QStringLiteral("xwaylandvideobridge"), QStringLiteral("shann"),
            QStringLiteral("shanncore"),
        };
        if (exactPlumbing.contains(lower)) return true;

        static const QStringList prefixPlumbing = {
            QStringLiteral("systemd-"), QStringLiteral("xdg-"), QStringLiteral("gvfs"),
            QStringLiteral("at-spi"),   QStringLiteral("gsd-"), QStringLiteral("kworker"),
            QStringLiteral("sddm"),     QStringLiteral("gdm"),  QStringLiteral("fcitx"),
            QStringLiteral("ibus-"),    QStringLiteral("obexd"),
        };
        for (const QString &prefix : prefixPlumbing) {
            if (lower.startsWith(prefix)) return true;
        }
        if (path.startsWith(QLatin1String("/usr/lib/systemd/")) ||
            path.startsWith(QLatin1String("/usr/libexec/")) ||
            path.startsWith(QLatin1String("/sbin/")) ||
            path.startsWith(QLatin1String("/usr/sbin/"))) {
            return true;
        }
        return false;
    }

    QIcon resolveThemeAppIcon(const QString &name, const QString &iconHint) {
        static auto *cache = new QHash<QString, QIcon>;
        const QString key = name + QLatin1Char('|') + iconHint;
        if (const auto it = cache->constFind(key); it != cache->cend()) return *it;

        QIcon icon;
        const QStringList candidates = {iconHint, name, name.toLower()};
        for (const QString &cand : candidates) {
            if (cand.isEmpty()) continue;
            if (cand.startsWith(QLatin1Char('/')) && QFileInfo::exists(cand)) {
                icon = QIcon(cand);
                if (!icon.isNull()) break;
            }
            if (QIcon::hasThemeIcon(cand)) {
                icon = QIcon::fromTheme(cand);
                if (!icon.isNull()) break;
            }
        }
        cache->insert(key, icon);
        return icon;
    }

    void paintProcessBadge(QPainter *painter, const QRect &rect, const QString &name, const QString &iconHint,
                           bool isFolder, const QColor &surface, const QColor &accent, bool dimmed) {
        painter->save();
        painter->setRenderHint(QPainter::Antialiasing);
        if (dimmed) painter->setOpacity(0.55);

        if (isFolder) {
            const QColor fill = withAlpha(accent, 0.14);
            const QColor stroke = withAlpha(accent, 0.42);
            painter->setPen(QPen(stroke, 1.0));
            painter->setBrush(fill);
            painter->drawRoundedRect(QRectF(rect).adjusted(0.5, 0.5, -0.5, -0.5), 7.0, 7.0);

            // Minimal crisp folder glyph
            const QRectF g = QRectF(rect).adjusted(6.5, 8.0, -6.5, -7.0);
            QPainterPath path;
            path.moveTo(g.left(), g.top() + 2.0);
            path.lineTo(g.left() + g.width() * 0.36, g.top() + 2.0);
            path.lineTo(g.left() + g.width() * 0.48, g.top() + 4.2);
            path.lineTo(g.right(), g.top() + 4.2);
            path.lineTo(g.right(), g.bottom());
            path.lineTo(g.left(), g.bottom());
            path.closeSubpath();
            painter->setPen(QPen(ContrastSeparated(accent, surface, 3.5), 1.4, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            painter->setBrush(Qt::NoBrush);
            painter->drawPath(path);
            painter->restore();
            return;
        }

        const QIcon themeIcon = resolveThemeAppIcon(name, iconHint);
        if (!themeIcon.isNull()) {
            const QRect iconRect = rect.adjusted(2, 2, -2, -2);
            themeIcon.paint(painter, iconRect, Qt::AlignCenter);
            painter->restore();
            return;
        }

        const int hue = deterministicHue(name);
        const QColor tint = MutedTint(hue, surface);
        painter->setPen(QPen(withAlpha(tint, 0.34), 1.0));
        painter->setBrush(withAlpha(tint, 0.15));
        painter->drawRoundedRect(QRectF(rect).adjusted(0.5, 0.5, -0.5, -0.5), 7.0, 7.0);

        QString glyph = QStringLiteral("?");
        for (const QChar ch : name) {
            if (ch.isLetterOrNumber()) {
                glyph = ch.toUpper();
                break;
            }
        }
        QFont f = painter->font();
        f.setBold(true);
        f.setPointSizeF(qMax(8.5, f.pointSizeF() - 0.3));
        painter->setFont(f);
        painter->setPen(ContrastSeparated(tint, surface, 4.5));
        painter->drawText(rect, Qt::AlignCenter, glyph);
        painter->restore();
    }

    ProcessScanResult scanProcessesOffThread() {
        ProcessScanResult result;
        QHash<QString, DialogProcessBypass::RunningProcess> byPath;
        QSet<QString> activeNetNames;
        QSet<QString> activeNetPaths;

        const auto desktopApps = loadDesktopAppsIndex();

        bool rpcLoaded = false;
        if (API::defaultClient != nullptr && API::defaultClient->IsConnected()) {
            bool ok = false;
            const auto resp = API::defaultClient->ListProcesses(&ok);
            if (ok && resp.error.value().empty() && !resp.processes.empty()) {
                rpcLoaded = true;
                for (const auto &entry : resp.processes) {
                    QString path = QString::fromStdString(entry.path.value()).trimmed();
                    if (path.endsWith(QLatin1String(" (deleted)"))) {
                        path.chop(10);
                    }
                    QString name = QString::fromStdString(entry.name.value()).trimmed();
                    if (name.isEmpty() && !path.isEmpty()) name = QFileInfo(path).fileName();
                    if (name.isEmpty()) continue;

                    const QString key = path.isEmpty() ? name : path;
                    auto &item = byPath[key];
                    if (item.name.isEmpty()) {
                        item.name = name;
                        item.path = path;
                    }
                    item.pids.append(entry.pid.value());
                }
            }

            const auto conns = API::defaultClient->QueryConnections(0);
            for (const auto &c : conns.active) {
                const QString p = QString::fromStdString(c.process.value()).trimmed();
                const QString pp = QString::fromStdString(c.process_path.value()).trimmed();
                if (!p.isEmpty()) activeNetNames.insert(p);
                if (!pp.isEmpty()) activeNetPaths.insert(pp);
            }
        }

        if (!rpcLoaded) {
            result.usedFallback = true;
            QDir procDir(QStringLiteral("/proc"));
            const QStringList entries = procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
            for (const QString &dirName : entries) {
                bool isPid = false;
                const quint32 pid = dirName.toUInt(&isPid);
                if (!isPid) continue;
                QString target = QFileInfo(QStringLiteral("/proc/%1/exe").arg(dirName)).symLinkTarget();
                if (target.isEmpty()) continue;
                if (target.endsWith(QLatin1String(" (deleted)"))) target.chop(10);
                const QString name = QFileInfo(target).fileName();
                if (name.isEmpty()) continue;
                auto &item = byPath[target];
                if (item.name.isEmpty()) {
                    item.name = name;
                    item.path = target;
                }
                item.pids.append(pid);
            }
        }

        result.processes.reserve(byPath.size());
        for (auto it = byPath.begin(); it != byPath.end(); ++it) {
            auto &proc = it.value();
            std::sort(proc.pids.begin(), proc.pids.end());
            proc.isActiveNetwork = activeNetNames.contains(proc.name) ||
                                   (!proc.path.isEmpty() && activeNetPaths.contains(proc.path));

            const auto desktopIt = desktopApps.constFind(proc.name.toLower());
            if (desktopIt != desktopApps.cend()) {
                proc.displayLabel = desktopIt->displayName;
                proc.iconName = desktopIt->iconName;
            }
            const bool plumbing = isSystemPlumbingProcess(proc.name, proc.path);
            const bool inUserAppLocation = proc.path.startsWith(QLatin1String("/opt/")) ||
                                           proc.path.startsWith(QLatin1String("/home/")) ||
                                           proc.path.startsWith(QLatin1String("/app/")) ||
                                           proc.path.startsWith(QLatin1String("/tmp/.mount_"));
            // QIcon::hasThemeIcon is GUI-thread-only and refined on the UI thread in refreshProcesses().
            proc.isDesktopApp = !plumbing && (desktopIt != desktopApps.cend() || inUserAppLocation || proc.isActiveNetwork);
            result.processes.append(proc);
        }

        return result;
    }

    QString ruleValidationError(const QString &rule) {
        if (rule.isEmpty()) return {};
        bool allSlashes = true;
        for (const QChar ch : rule) {
            if (ch != QLatin1Char('/')) allSlashes = false;
            if (ch.unicode() < 0x20 || ch.unicode() == 0x7f) {
                return QCoreApplication::translate("DialogProcessBypass",
                                                   "Control characters are not allowed in process bypass rules.");
            }
        }
        if (allSlashes) {
            return QCoreApplication::translate("DialogProcessBypass",
                                               "\"/\" would bypass every process on the system and is not allowed.");
        }
        const QString lower = rule.toLower();
        if (lower == QLatin1String("self/") || lower == QLatin1String("xray/")) {
            return QCoreApplication::translate("DialogProcessBypass",
                                               "\"%1\" is a reserved Xray matcher token and is not allowed.").arg(rule);
        }
        return {};
    }
} // namespace

namespace ProcessBypassUi {

    class BypassSwitch final : public QAbstractButton {
    public:
        explicit BypassSwitch(QWidget *parent = nullptr) : QAbstractButton(parent) {
            setCheckable(true);
            setCursor(Qt::PointingHandCursor);
            setFocusPolicy(Qt::StrongFocus);
            setFixedSize(40, 22);

            m_anim = new QVariantAnimation(this);
            m_anim->setDuration(140);
            m_anim->setEasingCurve(QEasingCurve::OutCubic);
            connect(m_anim, &QVariantAnimation::valueChanged, this, [this](const QVariant &v) {
                m_knobPos = v.toReal();
                update();
            });
            connect(this, &QAbstractButton::toggled, this, [this](bool checked) {
                const qreal target = checked ? 1.0 : 0.0;
                const bool animate = Configs::dataManager && Configs::dataManager->settingsRepo &&
                                     Configs::dataManager->settingsRepo->ui_animations;
                if (!animate) {
                    m_anim->stop();
                    m_knobPos = target;
                    update();
                    return;
                }
                m_anim->stop();
                m_anim->setStartValue(m_knobPos);
                m_anim->setEndValue(target);
                m_anim->start();
            });
        }

        void setCheckedImmediate(bool checked) {
            const QSignalBlocker blocker(this);
            setChecked(checked);
            m_anim->stop();
            m_knobPos = checked ? 1.0 : 0.0;
            update();
        }

    protected:
        void paintEvent(QPaintEvent *) override {
            QPainter p(this);
            p.setRenderHint(QPainter::Antialiasing);

            const auto &tokens = themeManager()->tokens;
            const QColor offTrack = blendColors(tokens.onSurface, tokens.surface, 0.24);
            const QColor onTrack = tokens.success;
            const QColor track = blendColors(onTrack, offTrack, m_knobPos);

            const QRectF r = QRectF(rect()).adjusted(1.5, 1.5, -1.5, -1.5);
            const qreal radius = r.height() / 2.0;
            p.setPen(hasFocus() ? QPen(tokens.accent, 1.6) : QPen(Qt::NoPen));
            p.setBrush(track);
            p.drawRoundedRect(r, radius, radius);

            const qreal knobD = r.height() - 4.0;
            const qreal xMin = r.left() + 2.0;
            const qreal xMax = r.right() - 2.0 - knobD;
            const qreal x = xMin + (xMax - xMin) * m_knobPos;
            const QRectF knobRect(x, r.top() + 2.0, knobD, knobD);

            p.setPen(Qt::NoPen);
            p.setBrush(Qt::white);
            p.drawEllipse(knobRect);
        }

    private:
        QVariantAnimation *m_anim = nullptr;
        qreal m_knobPos = 1.0;
    };

    class FilterPillBar final : public QWidget {
    public:
        explicit FilterPillBar(QWidget *parent = nullptr) : QWidget(parent) {
            setMouseTracking(true);
            setCursor(Qt::PointingHandCursor);
            setFocusPolicy(Qt::TabFocus);
            setFixedHeight(30);
            m_labels = {
                QCoreApplication::translate("DialogProcessBypass", "All"),
                QCoreApplication::translate("DialogProcessBypass", "Apps"),
                QCoreApplication::translate("DialogProcessBypass", "Bypassed"),
            };
            m_counts = {0, 0, 0};
        }

        std::function<void(int)> onChanged;

        int currentIndex() const { return m_current; }

        void setCurrentIndex(int idx) {
            if (idx < 0 || idx >= m_labels.size() || idx == m_current) return;
            m_current = idx;
            update();
            if (onChanged) onChanged(m_current);
        }

        void setCounts(int allCount, int appsCount, int bypassedCount) {
            m_counts = {allCount, appsCount, bypassedCount};
            update();
        }

    protected:
        void paintEvent(QPaintEvent *) override {
            QPainter p(this);
            p.setRenderHint(QPainter::Antialiasing);

            const auto &tokens = themeManager()->tokens;
            const QPalette pal = qApp->palette();
            const QColor base = pal.color(QPalette::Active, QPalette::Base);
            const QColor trackBg = blendColors(tokens.onSurface, tokens.surface, 0.06);
            const QColor border = blendColors(tokens.onSurface, tokens.surface, 0.18);

            const QRectF outer = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
            p.setPen(QPen(border, 1.0));
            p.setBrush(trackBg);
            p.drawRoundedRect(outer, 7.0, 7.0);

            const int n = static_cast<int>(m_labels.size());
            const qreal pad = 3.0;
            const qreal segW = (outer.width() - pad * 2.0) / n;

            for (int i = 0; i < n; ++i) {
                const QRectF seg(outer.left() + pad + i * segW, outer.top() + pad, segW, outer.height() - pad * 2.0);
                const bool active = (i == m_current);
                const bool hovered = (i == m_hover && !active);

                if (active) {
                    p.setPen(QPen(blendColors(tokens.onSurface, base, 0.18), 1.0));
                    p.setBrush(base);
                    p.drawRoundedRect(seg, 5.0, 5.0);
                } else if (hovered) {
                    p.setPen(Qt::NoPen);
                    p.setBrush(withAlpha(tokens.onSurface, 0.06));
                    p.drawRoundedRect(seg, 5.0, 5.0);
                }

                QFont labelFont = font();
                labelFont.setWeight(active ? QFont::DemiBold : QFont::Normal);
                p.setFont(labelFont);
                const QFontMetrics fm(labelFont);

                const QString label = m_labels[i];
                const QString countText = QString::number(m_counts.value(i));
                const int labelW = fm.horizontalAdvance(label);
                QFont countFont = labelFont;
                countFont.setPointSizeF(qMax(7.5, labelFont.pointSizeF() - 1.0));
                const QFontMetrics cfm(countFont);
                const int countW = cfm.horizontalAdvance(countText);
                const int gap = 5;
                const int totalW = labelW + gap + countW;
                const qreal startX = seg.center().x() - totalW / 2.0;

                p.setPen(active ? tokens.onSurface : tokens.muted);
                p.drawText(QRectF(startX, seg.top(), labelW + 2, seg.height()), Qt::AlignVCenter | Qt::AlignLeft, label);

                p.setFont(countFont);
                p.setPen(active && i == 2 && m_counts.value(2) > 0 ? tokens.success : tokens.muted);
                p.drawText(QRectF(startX + labelW + gap, seg.top(), countW + 2, seg.height()),
                           Qt::AlignVCenter | Qt::AlignLeft, countText);
            }
        }

        void mouseMoveEvent(QMouseEvent *event) override {
            const int idx = indexAt(event->position().x());
            if (idx != m_hover) {
                m_hover = idx;
                update();
            }
        }

        void leaveEvent(QEvent *) override {
            if (m_hover != -1) {
                m_hover = -1;
                update();
            }
        }

        void mousePressEvent(QMouseEvent *event) override {
            if (event->button() != Qt::LeftButton) return;
            const int idx = indexAt(event->position().x());
            if (idx >= 0) setCurrentIndex(idx);
        }

        void keyPressEvent(QKeyEvent *event) override {
            if (event->key() == Qt::Key_Left) {
                setCurrentIndex(qMax(0, m_current - 1));
                return;
            }
            if (event->key() == Qt::Key_Right) {
                setCurrentIndex(qMin(static_cast<int>(m_labels.size()) - 1, m_current + 1));
                return;
            }
            QWidget::keyPressEvent(event);
        }

    private:
        int indexAt(qreal x) const {
            if (width() <= 0 || m_labels.isEmpty()) return -1;
            const int idx = static_cast<int>((x / width()) * m_labels.size());
            return qBound(0, idx, static_cast<int>(m_labels.size()) - 1);
        }

        QStringList m_labels;
        QList<int> m_counts;
        int m_current = 0;
        int m_hover = -1;
    };

    struct RunningRowView {
        DialogProcessBypass::RunningProcess proc;
        bool bypassed = false;
        QString matchedRule;
        DialogProcessBypass::RuleScope matchedScope = DialogProcessBypass::RuleScope::Name;
    };

    class RunningProcessModel final : public QAbstractListModel {
    public:
        enum Roles {
            NameRole = Qt::UserRole + 1,
            PathRole,
            DisplayLabelRole,
            IconNameRole,
            InstanceCountRole,
            PrimaryPidRole,
            BypassedRole,
            MatchedRuleRole,
            MatchedScopeRole,
            ActiveNetworkRole,
            MasterEnabledRole,
        };

        explicit RunningProcessModel(QObject *parent = nullptr) : QAbstractListModel(parent) {}

        int rowCount(const QModelIndex &parent = QModelIndex()) const override {
            return parent.isValid() ? 0 : static_cast<int>(m_rows.size());
        }

        QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override {
            if (!index.isValid() || index.row() < 0 || index.row() >= m_rows.size()) return {};
            const auto &row = m_rows[index.row()];
            switch (role) {
                case Qt::DisplayRole:
                case NameRole:
                    return row.proc.name;
                case PathRole:
                    return row.proc.path;
                case DisplayLabelRole:
                    return row.proc.displayLabel;
                case IconNameRole:
                    return row.proc.iconName;
                case InstanceCountRole:
                    return static_cast<int>(row.proc.pids.size());
                case PrimaryPidRole:
                    return row.proc.pids.isEmpty() ? 0u : row.proc.pids.first();
                case BypassedRole:
                    return row.bypassed;
                case MatchedRuleRole:
                    return row.matchedRule;
                case MatchedScopeRole:
                    return static_cast<int>(row.matchedScope);
                case ActiveNetworkRole:
                    return row.proc.isActiveNetwork;
                case MasterEnabledRole:
                    return m_masterEnabled;
                case Qt::ToolTipRole: {
                    QString tip = row.proc.name;
                    if (!row.proc.displayLabel.isEmpty() &&
                        row.proc.displayLabel.compare(row.proc.name, Qt::CaseInsensitive) != 0) {
                        tip += QStringLiteral(" (%1)").arg(row.proc.displayLabel);
                    }
                    if (!row.proc.path.isEmpty()) tip += QLatin1Char('\n') + row.proc.path;
                    if (row.bypassed) {
                        tip += QLatin1Char('\n') +
                               QCoreApplication::translate("DialogProcessBypass", "Bypassed by rule: %1").arg(row.matchedRule);
                    } else {
                        tip += QLatin1Char('\n') +
                               QCoreApplication::translate("DialogProcessBypass", "Click to exclude from proxy in all modes");
                    }
                    return tip;
                }
                default:
                    return {};
            }
        }

        void setRows(QList<RunningRowView> rows, bool masterEnabled) {
            beginResetModel();
            m_rows = std::move(rows);
            m_masterEnabled = masterEnabled;
            endResetModel();
        }

        const RunningRowView *rowAt(int row) const {
            if (row < 0 || row >= m_rows.size()) return nullptr;
            return &m_rows[row];
        }

    private:
        QList<RunningRowView> m_rows;
        bool m_masterEnabled = true;
    };

    class RunningProcessDelegate final : public QStyledItemDelegate {
    public:
        explicit RunningProcessDelegate(QObject *parent = nullptr) : QStyledItemDelegate(parent) {}

        QSize sizeHint(const QStyleOptionViewItem &, const QModelIndex &) const override {
            return QSize(280, 56);
        }

        void paint(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const override {
            painter->save();
            painter->setRenderHint(QPainter::Antialiasing);

            const auto &tokens = themeManager()->tokens;
            const QColor base = option.palette.color(QPalette::Active, QPalette::Base);
            const bool hovered = (option.state & QStyle::State_MouseOver) != 0;
            const bool selected = (option.state & QStyle::State_Selected) != 0;
            const bool bypassed = index.data(RunningProcessModel::BypassedRole).toBool();
            const bool masterEnabled = index.data(RunningProcessModel::MasterEnabledRole).toBool();
            const bool activeNet = index.data(RunningProcessModel::ActiveNetworkRole).toBool();

            const QRectF cardRect = QRectF(option.rect).adjusted(6, 2, -6, -2);

            // Row background wash
            QColor bg = Qt::transparent;
            if (bypassed && masterEnabled) {
                bg = withAlpha(tokens.success, hovered ? 0.16 : 0.10);
            } else if (hovered) {
                bg = withAlpha(tokens.onSurface, 0.06);
            } else if (selected) {
                bg = withAlpha(tokens.accent, 0.10);
            }
            if (bg.alpha() > 0) {
                painter->setPen(Qt::NoPen);
                painter->setBrush(bg);
                painter->drawRoundedRect(cardRect, 7.0, 7.0);
            }

            if (selected && (option.state & QStyle::State_HasFocus)) {
                painter->setPen(QPen(withAlpha(tokens.accent, 0.65), 1.0));
                painter->setBrush(Qt::NoBrush);
                painter->drawRoundedRect(cardRect.adjusted(0.5, 0.5, -0.5, -0.5), 7.0, 7.0);
            }

            // Left semantic bar for actively bypassed rows
            if (bypassed) {
                const QColor barColor = masterEnabled ? tokens.success : tokens.muted;
                painter->setPen(Qt::NoPen);
                painter->setBrush(barColor);
                painter->drawRoundedRect(QRectF(cardRect.left() + 1.0, cardRect.top() + 9.0, 3.0, cardRect.height() - 18.0),
                                         1.5, 1.5);
            }

            const QString name = index.data(RunningProcessModel::NameRole).toString();
            const QString path = index.data(RunningProcessModel::PathRole).toString();
            const QString displayLabel = index.data(RunningProcessModel::DisplayLabelRole).toString();
            const QString iconName = index.data(RunningProcessModel::IconNameRole).toString();
            const int instanceCount = index.data(RunningProcessModel::InstanceCountRole).toInt();
            const quint32 primaryPid = index.data(RunningProcessModel::PrimaryPidRole).toUInt();

            // Icon slot
            const QRect iconRect(static_cast<int>(cardRect.left()) + 12,
                                 static_cast<int>(cardRect.center().y()) - 15, 30, 30);
            paintProcessBadge(painter, iconRect, name, iconName, false, base, tokens.accent, false);

            // Right state pill
            const QString pillText = bypassed
                ? (masterEnabled ? QCoreApplication::translate("DialogProcessBypass", "Direct")
                                 : QCoreApplication::translate("DialogProcessBypass", "Paused"))
                : QCoreApplication::translate("DialogProcessBypass", "Proxy");
            QFont pillFont = option.font;
            pillFont.setPointSizeF(qMax(8.0, option.font.pointSizeF() - 0.8));
            pillFont.setWeight(bypassed ? QFont::DemiBold : QFont::Normal);
            const QFontMetrics pillFm(pillFont);
            const int dotSpace = bypassed ? 11 : 0;
            const int pillW = qMax(62, pillFm.horizontalAdvance(pillText) + dotSpace + 18);
            const int pillH = 24;
            const QRectF pillRect(cardRect.right() - 12 - pillW, cardRect.center().y() - pillH / 2.0, pillW, pillH);

            if (bypassed && masterEnabled) {
                painter->setPen(QPen(withAlpha(tokens.success, 0.45), 1.0));
                painter->setBrush(withAlpha(tokens.success, 0.17));
                painter->drawRoundedRect(pillRect, pillH / 2.0, pillH / 2.0);
                painter->setPen(Qt::NoPen);
                painter->setBrush(tokens.success);
                painter->drawEllipse(QPointF(pillRect.left() + 11.0, pillRect.center().y()), 3.0, 3.0);
                painter->setFont(pillFont);
                painter->setPen(ContrastSeparated(tokens.success, base, 4.5));
                painter->drawText(pillRect.adjusted(18, 0, -8, 0), Qt::AlignVCenter | Qt::AlignLeft, pillText);
            } else if (bypassed) {
                painter->setPen(QPen(withAlpha(tokens.muted, 0.45), 1.0));
                painter->setBrush(withAlpha(tokens.muted, 0.10));
                painter->drawRoundedRect(pillRect, pillH / 2.0, pillH / 2.0);
                painter->setPen(Qt::NoPen);
                painter->setBrush(tokens.muted);
                painter->drawEllipse(QPointF(pillRect.left() + 11.0, pillRect.center().y()), 2.8, 2.8);
                painter->setFont(pillFont);
                painter->setPen(tokens.muted);
                painter->drawText(pillRect.adjusted(18, 0, -8, 0), Qt::AlignVCenter | Qt::AlignLeft, pillText);
            } else {
                painter->setPen(QPen(withAlpha(tokens.onSurface, hovered ? 0.28 : 0.14), 1.0));
                painter->setBrush(hovered ? withAlpha(tokens.onSurface, 0.05) : Qt::NoBrush);
                painter->drawRoundedRect(pillRect, pillH / 2.0, pillH / 2.0);
                painter->setFont(pillFont);
                painter->setPen(hovered ? tokens.onSurface : tokens.muted);
                painter->drawText(pillRect, Qt::AlignCenter, pillText);
            }

            // Text block between icon and pill
            const int textLeft = iconRect.right() + 11;
            const int textRight = static_cast<int>(pillRect.left()) - 12;
            const int textWidth = qMax(40, textRight - textLeft);
            const int topY = static_cast<int>(cardRect.top()) + 7;
            const int bottomY = static_cast<int>(cardRect.top()) + 29;

            // Primary line: executable name (+ optional desktop friendly name + optional Active network tag)
            QFont nameFont = option.font;
            nameFont.setWeight(QFont::DemiBold);
            const QFontMetrics nameFm(nameFont);

            int curX = textLeft;
            int remaining = textWidth;

            QFont netFont = option.font;
            netFont.setPointSizeF(qMax(7.5, option.font.pointSizeF() - 1.5));
            netFont.setWeight(QFont::Medium);
            const QFontMetrics netFm(netFont);
            const QString netLabel = QCoreApplication::translate("DialogProcessBypass", "Active");
            const int netTagW = activeNet ? (netFm.horizontalAdvance(netLabel) + 12) : 0;
            const int netReserve = activeNet ? (netTagW + 8) : 0;

            const QString elidedName = nameFm.elidedText(name, Qt::ElideRight, qMax(30, remaining - netReserve));
            painter->setFont(nameFont);
            painter->setPen(tokens.onSurface);
            painter->drawText(QRect(curX, topY, remaining - netReserve, 20), Qt::AlignVCenter | Qt::AlignLeft, elidedName);
            const int drawnNameW = nameFm.horizontalAdvance(elidedName);
            curX += drawnNameW;
            remaining -= drawnNameW;

            if (!displayLabel.isEmpty() && displayLabel.compare(name, Qt::CaseInsensitive) != 0 &&
                remaining - netReserve > 48) {
                QFont friendlyFont = option.font;
                friendlyFont.setPointSizeF(qMax(8.0, option.font.pointSizeF() - 0.7));
                const QFontMetrics friendlyFm(friendlyFont);
                const QString elidedFriendly = friendlyFm.elidedText(displayLabel, Qt::ElideRight, remaining - netReserve - 10);
                painter->setFont(friendlyFont);
                painter->setPen(tokens.muted);
                painter->drawText(QRect(curX + 8, topY, remaining - netReserve - 8, 20),
                                  Qt::AlignVCenter | Qt::AlignLeft, elidedFriendly);
                const int fw = friendlyFm.horizontalAdvance(elidedFriendly) + 8;
                curX += fw;
                remaining -= fw;
            }

            if (activeNet && remaining >= netTagW + 6) {
                const QRectF tagRect(curX + 8, topY + 2, netTagW, 16);
                painter->setPen(QPen(withAlpha(tokens.info, 0.35), 1.0));
                painter->setBrush(withAlpha(tokens.info, 0.14));
                painter->drawRoundedRect(tagRect, 4.0, 4.0);
                painter->setFont(netFont);
                painter->setPen(ContrastSeparated(tokens.info, base, 4.5));
                painter->drawText(tagRect, Qt::AlignCenter, netLabel);
            }

            // Secondary line: middle-elided path + right-aligned instance count
            const QFont pFont = monoPathFont(option.font);
            const QFontMetrics pFm(pFont);
            const QString instText = instanceCount > 1
                ? QCoreApplication::translate("DialogProcessBypass", "%1 instances").arg(instanceCount)
                : QCoreApplication::translate("DialogProcessBypass", "PID %1").arg(primaryPid);
            const int instW = pFm.horizontalAdvance(instText);
            const int pathW = qMax(30, textWidth - instW - 10);

            painter->setFont(pFont);
            painter->setPen(tokens.muted);
            painter->drawText(QRect(textLeft, bottomY, pathW, 18), Qt::AlignVCenter | Qt::AlignLeft,
                              pFm.elidedText(path, Qt::ElideMiddle, pathW));
            painter->drawText(QRect(textRight - instW, bottomY, instW, 18), Qt::AlignVCenter | Qt::AlignRight, instText);

            painter->restore();
        }
    };

    struct BypassRuleRowView {
        QString rule;
        DialogProcessBypass::RuleScope scope = DialogProcessBypass::RuleScope::Name;
        QString iconName;
        QString iconLookupName;
        int matchedProcessCount = 0;
        int matchedPidCount = 0;
        bool canCycleScope = false;
    };

    class BypassRuleModel final : public QAbstractListModel {
    public:
        enum Roles {
            RuleRole = Qt::UserRole + 1,
            ScopeRole,
            IconNameRole,
            IconLookupNameRole,
            MatchedProcessCountRole,
            MatchedPidCountRole,
            CanCycleScopeRole,
            MasterEnabledRole,
        };

        explicit BypassRuleModel(QObject *parent = nullptr) : QAbstractListModel(parent) {}

        int rowCount(const QModelIndex &parent = QModelIndex()) const override {
            return parent.isValid() ? 0 : static_cast<int>(m_rows.size());
        }

        QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override {
            if (!index.isValid() || index.row() < 0 || index.row() >= m_rows.size()) return {};
            const auto &row = m_rows[index.row()];
            switch (role) {
                case Qt::DisplayRole:
                case RuleRole:
                    return row.rule;
                case ScopeRole:
                    return static_cast<int>(row.scope);
                case IconNameRole:
                    return row.iconName;
                case IconLookupNameRole:
                    return row.iconLookupName;
                case MatchedProcessCountRole:
                    return row.matchedProcessCount;
                case MatchedPidCountRole:
                    return row.matchedPidCount;
                case CanCycleScopeRole:
                    return row.canCycleScope;
                case MasterEnabledRole:
                    return m_masterEnabled;
                default:
                    return {};
            }
        }

        void setRows(QList<BypassRuleRowView> rows, bool masterEnabled) {
            beginResetModel();
            m_rows = std::move(rows);
            m_masterEnabled = masterEnabled;
            endResetModel();
        }

        int indexOfRule(const QString &rule) const {
            for (int i = 0; i < m_rows.size(); ++i) {
                if (m_rows[i].rule == rule) return i;
            }
            return -1;
        }

    private:
        QList<BypassRuleRowView> m_rows;
        bool m_masterEnabled = true;
    };

    class BypassRuleDelegate final : public QStyledItemDelegate {
    public:
        explicit BypassRuleDelegate(QListView *view, QObject *parent = nullptr)
            : QStyledItemDelegate(parent), m_view(view) {}

        std::function<void(int)> onCycleScope;
        std::function<void(int)> onRemove;

        enum class HitPart { None, ScopePill, RemoveButton };

        QSize sizeHint(const QStyleOptionViewItem &, const QModelIndex &) const override {
            return QSize(240, 56);
        }

        static QString scopeText(DialogProcessBypass::RuleScope scope) {
            switch (scope) {
                case DialogProcessBypass::RuleScope::Name:
                    return QCoreApplication::translate("DialogProcessBypass", "Name");
                case DialogProcessBypass::RuleScope::Path:
                    return QCoreApplication::translate("DialogProcessBypass", "Path");
                case DialogProcessBypass::RuleScope::Folder:
                    return QCoreApplication::translate("DialogProcessBypass", "Folder");
            }
            return {};
        }

        void computeButtonRects(const QRect &itemRect, const QFont &font, DialogProcessBypass::RuleScope scope,
                                QRectF &scopeRect, QRectF &removeRect) const {
            const QRectF cardRect = QRectF(itemRect).adjusted(6, 2, -6, -2);
            const qreal removeSize = 24.0;
            removeRect = QRectF(cardRect.right() - 10.0 - removeSize,
                                cardRect.center().y() - removeSize / 2.0,
                                removeSize, removeSize);

            QFont pillFont = font;
            pillFont.setPointSizeF(qMax(7.8, font.pointSizeF() - 1.0));
            pillFont.setWeight(QFont::Medium);
            const QFontMetrics fm(pillFont);
            const qreal scopeW = qMax(48.0, static_cast<qreal>(fm.horizontalAdvance(scopeText(scope))) + 16.0);
            const qreal scopeH = 22.0;
            scopeRect = QRectF(removeRect.left() - 8.0 - scopeW,
                               cardRect.center().y() - scopeH / 2.0,
                               scopeW, scopeH);
        }

        void paint(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const override {
            painter->save();
            painter->setRenderHint(QPainter::Antialiasing);

            const auto &tokens = themeManager()->tokens;
            const QColor base = option.palette.color(QPalette::Active, QPalette::Base);
            const bool hovered = (option.state & QStyle::State_MouseOver) != 0;
            const bool selected = (option.state & QStyle::State_Selected) != 0;
            const bool masterEnabled = index.data(BypassRuleModel::MasterEnabledRole).toBool();

            const QString rule = index.data(BypassRuleModel::RuleRole).toString();
            const auto scope = static_cast<DialogProcessBypass::RuleScope>(index.data(BypassRuleModel::ScopeRole).toInt());
            const QString iconName = index.data(BypassRuleModel::IconNameRole).toString();
            const QString iconLookupName = index.data(BypassRuleModel::IconLookupNameRole).toString();
            const int matchedProcs = index.data(BypassRuleModel::MatchedProcessCountRole).toInt();
            const int matchedPids = index.data(BypassRuleModel::MatchedPidCountRole).toInt();
            const bool canCycle = index.data(BypassRuleModel::CanCycleScopeRole).toBool();

            const QRectF cardRect = QRectF(option.rect).adjusted(6, 2, -6, -2);
            if (hovered || selected) {
                painter->setPen(Qt::NoPen);
                painter->setBrush(withAlpha(selected ? tokens.accent : tokens.onSurface, selected ? 0.11 : 0.05));
                painter->drawRoundedRect(cardRect, 7.0, 7.0);
            }
            if (selected && (option.state & QStyle::State_HasFocus)) {
                painter->setPen(QPen(withAlpha(tokens.accent, 0.65), 1.0));
                painter->setBrush(Qt::NoBrush);
                painter->drawRoundedRect(cardRect.adjusted(0.5, 0.5, -0.5, -0.5), 7.0, 7.0);
            }

            if (!masterEnabled) painter->setOpacity(0.58);

            const QRect iconRect(static_cast<int>(cardRect.left()) + 10,
                                 static_cast<int>(cardRect.center().y()) - 15, 30, 30);
            paintProcessBadge(painter, iconRect, iconLookupName, iconName,
                              scope == DialogProcessBypass::RuleScope::Folder, base, tokens.accent, matchedProcs == 0);

            QRectF scopeRect, removeRect;
            computeButtonRects(option.rect, option.font, scope, scopeRect, removeRect);

            const bool hoverScope = (m_hoverRow == index.row() && m_hoverPart == HitPart::ScopePill && canCycle);
            const bool hoverRemove = (m_hoverRow == index.row() && m_hoverPart == HitPart::RemoveButton);

            // Scope pill
            QFont pillFont = option.font;
            pillFont.setPointSizeF(qMax(7.8, option.font.pointSizeF() - 1.0));
            pillFont.setWeight(QFont::Medium);
            painter->setFont(pillFont);
            if (hoverScope) {
                painter->setPen(QPen(withAlpha(tokens.accent, 0.60), 1.0));
                painter->setBrush(withAlpha(tokens.accent, 0.15));
            } else {
                painter->setPen(QPen(withAlpha(tokens.onSurface, canCycle ? 0.22 : 0.12), 1.0));
                painter->setBrush(withAlpha(tokens.onSurface, canCycle ? 0.05 : 0.02));
            }
            painter->drawRoundedRect(scopeRect, 5.0, 5.0);
            painter->setPen(hoverScope ? ContrastSeparated(tokens.accent, base, 4.5) : tokens.muted);
            painter->drawText(scopeRect, Qt::AlignCenter, scopeText(scope));

            // Remove button
            if (hoverRemove) {
                painter->setPen(Qt::NoPen);
                painter->setBrush(withAlpha(tokens.danger, 0.18));
                painter->drawRoundedRect(removeRect, 6.0, 6.0);
            }
            const QColor crossColor = hoverRemove ? tokens.danger : withAlpha(tokens.muted, hovered ? 0.95 : 0.65);
            painter->setPen(QPen(crossColor, 1.5, Qt::SolidLine, Qt::RoundCap));
            const QPointF c = removeRect.center();
            painter->drawLine(QPointF(c.x() - 4.0, c.y() - 4.0), QPointF(c.x() + 4.0, c.y() + 4.0));
            painter->drawLine(QPointF(c.x() + 4.0, c.y() - 4.0), QPointF(c.x() - 4.0, c.y() + 4.0));

            // Rule text & live status
            const int textLeft = iconRect.right() + 10;
            const int textRight = static_cast<int>(scopeRect.left()) - 10;
            const int textWidth = qMax(36, textRight - textLeft);
            const int topY = static_cast<int>(cardRect.top()) + 7;
            const int bottomY = static_cast<int>(cardRect.top()) + 29;

            QFont titleFont = (scope == DialogProcessBypass::RuleScope::Name) ? option.font : monoPathFont(option.font);
            titleFont.setWeight(QFont::DemiBold);
            if (scope != DialogProcessBypass::RuleScope::Name) {
                titleFont.setPointSizeF(qMax(8.2, option.font.pointSizeF() - 0.6));
            }
            const QFontMetrics titleFm(titleFont);
            painter->setFont(titleFont);
            painter->setPen(tokens.onSurface);
            const Qt::TextElideMode elide = (scope == DialogProcessBypass::RuleScope::Name) ? Qt::ElideRight : Qt::ElideMiddle;
            painter->drawText(QRect(textLeft, topY, textWidth, 20), Qt::AlignVCenter | Qt::AlignLeft,
                              titleFm.elidedText(rule, elide, textWidth));

            QString statusText;
            if (matchedProcs > 0) {
                if (scope == DialogProcessBypass::RuleScope::Folder) {
                    statusText = matchedProcs == 1
                        ? QCoreApplication::translate("DialogProcessBypass", "Matches 1 running process")
                        : QCoreApplication::translate("DialogProcessBypass", "Matches %1 running processes").arg(matchedProcs);
                } else if (matchedPids > 1) {
                    statusText = QCoreApplication::translate("DialogProcessBypass", "Running (%1 instances)").arg(matchedPids);
                } else {
                    statusText = QCoreApplication::translate("DialogProcessBypass", "Running");
                }
            } else {
                statusText = QCoreApplication::translate("DialogProcessBypass", "Not running");
            }

            QFont subFont = option.font;
            subFont.setPointSizeF(qMax(8.0, option.font.pointSizeF() - 1.0));
            const QFontMetrics subFm(subFont);
            painter->setFont(subFont);
            painter->setPen(matchedProcs > 0 && masterEnabled ? ContrastSeparated(tokens.success, base, 4.5) : tokens.muted);
            painter->drawText(QRect(textLeft, bottomY, textWidth, 18), Qt::AlignVCenter | Qt::AlignLeft,
                              subFm.elidedText(statusText, Qt::ElideRight, textWidth));

            painter->restore();
        }

        bool editorEvent(QEvent *event, QAbstractItemModel *, const QStyleOptionViewItem &option,
                         const QModelIndex &index) override {
            if (!index.isValid()) return false;
            const auto scope = static_cast<DialogProcessBypass::RuleScope>(index.data(BypassRuleModel::ScopeRole).toInt());
            const bool canCycle = index.data(BypassRuleModel::CanCycleScopeRole).toBool();

            QRectF scopeRect, removeRect;
            computeButtonRects(option.rect, option.font, scope, scopeRect, removeRect);

            if (event->type() == QEvent::MouseMove) {
                const auto *me = static_cast<QMouseEvent *>(event);
                const QPointF pos = me->position();
                HitPart next = HitPart::None;
                if (removeRect.contains(pos)) next = HitPart::RemoveButton;
                else if (canCycle && scopeRect.contains(pos)) next = HitPart::ScopePill;

                if (m_hoverRow != index.row() || m_hoverPart != next) {
                    m_hoverRow = index.row();
                    m_hoverPart = next;
                    if (m_view != nullptr) {
                        m_view->viewport()->setCursor(next != HitPart::None ? Qt::PointingHandCursor : Qt::ArrowCursor);
                        m_view->viewport()->update();
                    }
                }
                return false;
            }

            if (event->type() == QEvent::MouseButtonRelease) {
                const auto *me = static_cast<QMouseEvent *>(event);
                if (me->button() != Qt::LeftButton) return false;
                const QPointF pos = me->position();
                if (removeRect.contains(pos)) {
                    if (onRemove) onRemove(index.row());
                    return true;
                }
                if (canCycle && scopeRect.contains(pos)) {
                    if (onCycleScope) onCycleScope(index.row());
                    return true;
                }
            }
            return false;
        }

        bool helpEvent(QHelpEvent *event, QAbstractItemView *view, const QStyleOptionViewItem &option,
                       const QModelIndex &index) override {
            if (event == nullptr || !index.isValid()) return false;
            const QString rule = index.data(BypassRuleModel::RuleRole).toString();
            const auto scope = static_cast<DialogProcessBypass::RuleScope>(index.data(BypassRuleModel::ScopeRole).toInt());
            const bool canCycle = index.data(BypassRuleModel::CanCycleScopeRole).toBool();

            QRectF scopeRect, removeRect;
            computeButtonRects(option.rect, option.font, scope, scopeRect, removeRect);

            QString tip;
            if (removeRect.contains(event->pos())) {
                tip = QCoreApplication::translate("DialogProcessBypass", "Remove %1 from bypass list").arg(rule);
            } else if (scopeRect.contains(event->pos())) {
                if (scope == DialogProcessBypass::RuleScope::Name) {
                    tip = canCycle
                        ? QCoreApplication::translate("DialogProcessBypass", "Matches any process named \"%1\". Click to switch to exact path.").arg(rule)
                        : QCoreApplication::translate("DialogProcessBypass", "Matches any process named \"%1\".").arg(rule);
                } else if (scope == DialogProcessBypass::RuleScope::Path) {
                    tip = QCoreApplication::translate("DialogProcessBypass", "Matches only this exact executable path. Click to match its entire folder.");
                } else {
                    tip = QCoreApplication::translate("DialogProcessBypass", "Matches every process launched from this folder. Click to switch to process name.");
                }
            } else {
                tip = rule;
            }
            QToolTip::showText(event->globalPos(), tip, view);
            return true;
        }

        void clearHover() {
            if (m_hoverRow != -1 || m_hoverPart != HitPart::None) {
                m_hoverRow = -1;
                m_hoverPart = HitPart::None;
                if (m_view != nullptr) {
                    m_view->viewport()->setCursor(Qt::ArrowCursor);
                    m_view->viewport()->update();
                }
            }
        }

    private:
        QListView *m_view = nullptr;
        int m_hoverRow = -1;
        HitPart m_hoverPart = HitPart::None;
    };

} // namespace ProcessBypassUi

DialogProcessBypass::RuleScope DialogProcessBypass::scopeOfRule(const QString &rule) {
    const QString trimmed = rule.trimmed();
    if (trimmed.endsWith(QLatin1Char('/'))) return RuleScope::Folder;
    if (trimmed.contains(QLatin1Char('/'))) return RuleScope::Path;
    return RuleScope::Name;
}

bool DialogProcessBypass::ruleMatchesProcess(const QString &rule, const QString &name, const QString &path) {
    const QString trimmed = rule.trimmed();
    if (trimmed.isEmpty()) return false;
    switch (scopeOfRule(trimmed)) {
        case RuleScope::Folder:
            return !path.isEmpty() && path.startsWith(trimmed);
        case RuleScope::Path:
            return !path.isEmpty() && path == trimmed;
        case RuleScope::Name: {
            QString normalized = trimmed;
            if (normalized.endsWith(QLatin1String(".exe"))) normalized.chop(4);
            return !name.isEmpty() && name == normalized;
        }
    }
    return false;
}

QString DialogProcessBypass::normalizeRuleInput(const QString &raw) {
    QString s = raw.trimmed();
    if (s.isEmpty()) return {};
    // Strip surrounding quotes if pasted from shell or file manager.
    if (s.size() >= 2 && ((s.startsWith(QLatin1Char('"')) && s.endsWith(QLatin1Char('"'))) ||
                          (s.startsWith(QLatin1Char('\'')) && s.endsWith(QLatin1Char('\''))))) {
        s = s.mid(1, s.size() - 2).trimmed();
    }
    if (s.startsWith(QLatin1String("~/"))) {
        s = QDir::homePath() + s.mid(1);
    }
    return s;
}

DialogProcessBypass::DialogProcessBypass(QWidget *parent)
    : QDialog(parent), m_snapshot(*Configs::dataManager->settingsRepo) {
    setWindowTitle(tr("Process Bypass"));
    setModal(false);

    m_enabled = m_snapshot.process_bypass_enable;
    QSet<QString> seen;
    for (const QString &raw : m_snapshot.process_bypass_list) {
        const QString normalized = normalizeRuleInput(raw);
        if (normalized.isEmpty() || seen.contains(normalized)) continue;
        seen.insert(normalized);
        m_rules.append(normalized);
        if (scopeOfRule(normalized) == RuleScope::Path) {
            m_ruleKnownPaths.insert(normalized, normalized);
            m_ruleKnownPaths.insert(QFileInfo(normalized).fileName(), normalized);
        }
    }

    setupUi();
    applyTheme();
    connect(themeManager(), &ThemeManager::themeChanged, this, [this] { applyTheme(); });
    if (Engine::host() != nullptr && Engine::host()->connection() != nullptr) {
        connect(Engine::host()->connection(), &Engine::ConnectionManager::connectionStateChanged,
                this, [this] { syncFooterAndButtons(); });
    }

    // Restore saved size cleanly within screen bounds.
    QSize initialSize(920, 600);
    const QStringList savedSize = m_snapshot.process_bypass_size.split(QLatin1Char('x'));
    if (savedSize.size() == 2) {
        const QSize parsed(savedSize[0].toInt(), savedSize[1].toInt());
        if (parsed.width() >= 640 && parsed.height() >= 420) initialSize = parsed;
    }
    if (const QScreen *scr = screen() != nullptr ? screen() : QGuiApplication::primaryScreen()) {
        const QRect avail = scr->availableGeometry();
        initialSize = initialSize.boundedTo(QSize(avail.width() - 32, avail.height() - 72));
    }
    resize(initialSize);

    connect(this, &QDialog::finished, this, [this] {
        if (windowState() & (Qt::WindowMaximized | Qt::WindowFullScreen)) return;
        const auto &settings = Configs::dataManager->settingsRepo;
        settings->process_bypass_size = QStringLiteral("%1x%2").arg(width()).arg(height());
        settings->Save();
    });

    syncModels();
    syncFooterAndButtons();
    refreshProcesses();
}

DialogProcessBypass::~DialogProcessBypass() = default;

void DialogProcessBypass::setupUi() {
    setMinimumSize(720, 480);

    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(18, 16, 18, 14);
    root->setSpacing(14);

    // ── Header ──
    auto *headerRow = new QHBoxLayout();
    headerRow->setSpacing(16);

    auto *titleCol = new QVBoxLayout();
    titleCol->setContentsMargins(0, 0, 0, 0);
    titleCol->setSpacing(3);

    m_titleLabel = new QLabel(tr("Process bypass"), this);
    m_titleLabel->setObjectName(QStringLiteral("pbTitle"));
    QFont titleFont = font();
    titleFont.setPointSizeF(qMax(12.0, titleFont.pointSizeF() + 3.0));
    titleFont.setWeight(QFont::DemiBold);
    m_titleLabel->setFont(titleFont);

    m_subtitleLabel = new QLabel(
        tr("Excluded processes always connect directly in Tun, System proxy, and Mixed modes."), this);
    m_subtitleLabel->setObjectName(QStringLiteral("pbSubtitle"));
    m_subtitleLabel->setWordWrap(true);

    titleCol->addWidget(m_titleLabel);
    titleCol->addWidget(m_subtitleLabel);
    headerRow->addLayout(titleCol, 1);

    auto *toggleRow = new QHBoxLayout();
    toggleRow->setSpacing(9);
    m_switchStateLabel = new QLabel(this);
    m_switchStateLabel->setObjectName(QStringLiteral("pbSwitchLabel"));
    QFont stateFont = font();
    stateFont.setWeight(QFont::Medium);
    m_switchStateLabel->setFont(stateFont);

    m_masterSwitch = new ProcessBypassUi::BypassSwitch(this);
    m_masterSwitch->setCheckedImmediate(m_enabled);
    m_masterSwitch->setAccessibleName(tr("Enable process bypass"));
    connect(m_masterSwitch, &QAbstractButton::toggled, this, &DialogProcessBypass::onMasterToggled);

    toggleRow->addWidget(m_switchStateLabel);
    toggleRow->addWidget(m_masterSwitch);
    headerRow->addLayout(toggleRow, 0);

    root->addLayout(headerRow);

    // ── Split Workbench ──
    m_splitter = new QSplitter(Qt::Horizontal, this);
    m_splitter->setObjectName(QStringLiteral("pbSplitter"));
    m_splitter->setChildrenCollapsible(false);
    m_splitter->setHandleWidth(10);

    // Left pane: Running processes
    m_leftPane = new QWidget(m_splitter);
    m_leftPane->setObjectName(QStringLiteral("pbLeftPane"));
    auto *leftLayout = new QVBoxLayout(m_leftPane);
    leftLayout->setContentsMargins(0, 0, 0, 0);
    leftLayout->setSpacing(8);

    auto *leftHeaderRow = new QHBoxLayout();
    leftHeaderRow->setSpacing(8);
    m_runningHeader = new QLabel(tr("Running processes"), m_leftPane);
    QFont sectionFont = font();
    sectionFont.setPointSizeF(qMax(10.0, sectionFont.pointSizeF() + 0.5));
    sectionFont.setWeight(QFont::DemiBold);
    m_runningHeader->setFont(sectionFont);

    m_runningCountBadge = new QLabel(QStringLiteral("0"), m_leftPane);
    m_runningCountBadge->setObjectName(QStringLiteral("pbCountBadge"));

    m_refreshButton = new QPushButton(tr("Refresh"), m_leftPane);
    m_refreshButton->setObjectName(QStringLiteral("pbSubtleBtn"));
    m_refreshButton->setCursor(Qt::PointingHandCursor);
    m_refreshButton->setToolTip(tr("Rescan running processes (F5)"));
    connect(m_refreshButton, &QPushButton::clicked, this, &DialogProcessBypass::refreshProcesses);

    leftHeaderRow->addWidget(m_runningHeader);
    leftHeaderRow->addWidget(m_runningCountBadge);
    leftHeaderRow->addStretch(1);
    leftHeaderRow->addWidget(m_refreshButton);
    leftLayout->addLayout(leftHeaderRow);

    m_searchEdit = new QLineEdit(m_leftPane);
    m_searchEdit->setObjectName(QStringLiteral("pbSearchEdit"));
    m_searchEdit->setPlaceholderText(tr("Filter by process name or path"));
    m_searchEdit->setClearButtonEnabled(true);
    connect(m_searchEdit, &QLineEdit::textChanged, this, &DialogProcessBypass::onSearchChanged);
    leftLayout->addWidget(m_searchEdit);

    m_filterBar = new ProcessBypassUi::FilterPillBar(m_leftPane);
    m_filterBar->onChanged = [this](int idx) { onFilterChanged(idx); };
    leftLayout->addWidget(m_filterBar);

    auto *runningContainer = new QWidget(m_leftPane);
    runningContainer->setObjectName(QStringLiteral("pbListCard"));
    auto *runningCardLayout = new QVBoxLayout(runningContainer);
    runningCardLayout->setContentsMargins(1, 1, 1, 1);
    runningCardLayout->setSpacing(0);

    m_runningModel = new ProcessBypassUi::RunningProcessModel(this);
    m_runningDelegate = new ProcessBypassUi::RunningProcessDelegate(this);

    m_runningList = new QListView(runningContainer);
    m_runningList->setObjectName(QStringLiteral("pbRunningList"));
    m_runningList->setModel(m_runningModel);
    m_runningList->setItemDelegate(m_runningDelegate);
    m_runningList->setUniformItemSizes(true);
    m_runningList->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    m_runningList->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_runningList->setSelectionMode(QAbstractItemView::SingleSelection);
    m_runningList->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_runningList->setMouseTracking(true);
    m_runningList->viewport()->setMouseTracking(true);
    m_runningList->viewport()->setCursor(Qt::PointingHandCursor);
    connect(m_runningList, &QListView::clicked, this, [this](const QModelIndex &idx) {
        if (idx.isValid()) toggleProcessExclusion(idx.row());
    });

    m_runningEmptyLabel = new QLabel(runningContainer);
    m_runningEmptyLabel->setObjectName(QStringLiteral("pbEmptyLabel"));
    m_runningEmptyLabel->setAlignment(Qt::AlignCenter);
    m_runningEmptyLabel->setWordWrap(true);
    m_runningEmptyLabel->hide();

    m_switchToAllHint = new QPushButton(runningContainer);
    m_switchToAllHint->setObjectName(QStringLiteral("pbHintBar"));
    m_switchToAllHint->setCursor(Qt::PointingHandCursor);
    m_switchToAllHint->hide();
    connect(m_switchToAllHint, &QPushButton::clicked, this, [this] { m_filterBar->setCurrentIndex(0); });

    runningCardLayout->addWidget(m_runningList, 1);
    runningCardLayout->addWidget(m_runningEmptyLabel, 1);
    runningCardLayout->addWidget(m_switchToAllHint, 0);
    leftLayout->addWidget(runningContainer, 1);

    // Right pane: Bypass list
    m_rightPane = new QWidget(m_splitter);
    m_rightPane->setObjectName(QStringLiteral("pbRightPane"));
    auto *rightLayout = new QVBoxLayout(m_rightPane);
    rightLayout->setContentsMargins(0, 0, 0, 0);
    rightLayout->setSpacing(8);

    auto *rightHeaderRow = new QHBoxLayout();
    rightHeaderRow->setSpacing(8);
    m_bypassHeader = new QLabel(tr("Bypass list"), m_rightPane);
    m_bypassHeader->setFont(sectionFont);

    m_bypassCountBadge = new QLabel(QStringLiteral("0"), m_rightPane);
    m_bypassCountBadge->setObjectName(QStringLiteral("pbCountBadge"));

    m_clearButton = new QPushButton(tr("Clear all"), m_rightPane);
    m_clearButton->setObjectName(QStringLiteral("pbSubtleBtn"));
    m_clearButton->setCursor(Qt::PointingHandCursor);
    connect(m_clearButton, &QPushButton::clicked, this, &DialogProcessBypass::onClearAllRules);

    rightHeaderRow->addWidget(m_bypassHeader);
    rightHeaderRow->addWidget(m_bypassCountBadge);
    rightHeaderRow->addStretch(1);
    rightHeaderRow->addWidget(m_clearButton);
    rightLayout->addLayout(rightHeaderRow);

    auto *manualRow = new QHBoxLayout();
    manualRow->setSpacing(6);
    m_manualInput = new QLineEdit(m_rightPane);
    m_manualInput->setObjectName(QStringLiteral("pbManualInput"));
    m_manualInput->setPlaceholderText(tr("Add name, path, or /folder/"));
    m_manualInput->setToolTip(
        tr("Type a binary name (curl), an exact path (/usr/bin/curl), or a folder with trailing slash (/opt/steam/)"));
    connect(m_manualInput, &QLineEdit::returnPressed, this, &DialogProcessBypass::onAddManualRule);

    m_addButton = new QPushButton(tr("Add"), m_rightPane);
    m_addButton->setObjectName(QStringLiteral("pbSubtleBtn"));
    m_addButton->setCursor(Qt::PointingHandCursor);
    connect(m_addButton, &QPushButton::clicked, this, &DialogProcessBypass::onAddManualRule);
    connect(m_manualInput, &QLineEdit::textChanged, this, [this](const QString &text) {
        m_addButton->setEnabled(!normalizeRuleInput(text).isEmpty());
    });
    m_addButton->setEnabled(false);

    manualRow->addWidget(m_manualInput, 1);
    manualRow->addWidget(m_addButton, 0);
    rightLayout->addLayout(manualRow);

    auto *bypassContainer = new QWidget(m_rightPane);
    bypassContainer->setObjectName(QStringLiteral("pbListCard"));
    auto *bypassCardLayout = new QVBoxLayout(bypassContainer);
    bypassCardLayout->setContentsMargins(1, 1, 1, 1);
    bypassCardLayout->setSpacing(0);

    m_bypassModel = new ProcessBypassUi::BypassRuleModel(this);
    m_bypassList = new QListView(bypassContainer);
    m_bypassList->setObjectName(QStringLiteral("pbBypassList"));
    m_bypassList->setModel(m_bypassModel);
    m_bypassDelegate = new ProcessBypassUi::BypassRuleDelegate(m_bypassList, this);
    m_bypassDelegate->onCycleScope = [this](int row) { cycleRuleScopeAt(row); };
    m_bypassDelegate->onRemove = [this](int row) { removeRuleAt(row); };
    m_bypassList->setItemDelegate(m_bypassDelegate);
    m_bypassList->setUniformItemSizes(true);
    m_bypassList->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    m_bypassList->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_bypassList->setSelectionMode(QAbstractItemView::SingleSelection);
    m_bypassList->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_bypassList->setMouseTracking(true);
    m_bypassList->viewport()->setMouseTracking(true);

    m_bypassEmptyLabel = new QLabel(
        tr("No processes bypassed yet.\n\nSelect any running process on the left to route it directly, or type a name above."),
        bypassContainer);
    m_bypassEmptyLabel->setObjectName(QStringLiteral("pbEmptyLabel"));
    m_bypassEmptyLabel->setAlignment(Qt::AlignCenter);
    m_bypassEmptyLabel->setWordWrap(true);

    bypassCardLayout->addWidget(m_bypassList, 1);
    bypassCardLayout->addWidget(m_bypassEmptyLabel, 1);
    rightLayout->addWidget(bypassContainer, 1);

    m_splitter->addWidget(m_leftPane);
    m_splitter->addWidget(m_rightPane);
    m_splitter->setStretchFactor(0, 58);
    m_splitter->setStretchFactor(1, 42);
    m_splitter->setSizes({520, 360});
    root->addWidget(m_splitter, 1);

    // ── Footer ──
    auto *footerRow = new QHBoxLayout();
    footerRow->setSpacing(10);

    m_footerStatusLabel = new QLabel(this);
    m_footerStatusLabel->setObjectName(QStringLiteral("pbFooterStatus"));
    m_footerStatusLabel->setWordWrap(true);

    m_cancelButton = new QPushButton(tr("Cancel"), this);
    m_cancelButton->setObjectName(QStringLiteral("pbSaveBtn"));
    m_cancelButton->setCursor(Qt::PointingHandCursor);
    connect(m_cancelButton, &QPushButton::clicked, this, &QDialog::reject);

    m_saveButton = new QPushButton(tr("Save"), this);
    m_saveButton->setObjectName(QStringLiteral("pbSaveBtn"));
    m_saveButton->setCursor(Qt::PointingHandCursor);
    connect(m_saveButton, &QPushButton::clicked, this, &DialogProcessBypass::onSaveClicked);

    m_saveReconnectButton = new QPushButton(tr("Save and reconnect"), this);
    m_saveReconnectButton->setObjectName(QStringLiteral("pbPrimaryBtn"));
    m_saveReconnectButton->setCursor(Qt::PointingHandCursor);
    connect(m_saveReconnectButton, &QPushButton::clicked, this, &DialogProcessBypass::onSaveAndReconnectClicked);

    footerRow->addWidget(m_footerStatusLabel, 1);
    footerRow->addWidget(m_cancelButton);
    footerRow->addWidget(m_saveButton);
    footerRow->addWidget(m_saveReconnectButton);
    root->addLayout(footerRow);

    // Keyboard shortcuts
    auto *findShortcut = new QShortcut(QKeySequence::Find, this);
    connect(findShortcut, &QShortcut::activated, this, [this] {
        m_searchEdit->setFocus();
        m_searchEdit->selectAll();
    });
    auto *refreshShortcut = new QShortcut(QKeySequence(Qt::Key_F5), this);
    connect(refreshShortcut, &QShortcut::activated, this, &DialogProcessBypass::refreshProcesses);
    auto *refreshShortcut2 = new QShortcut(QKeySequence::Refresh, this);
    connect(refreshShortcut2, &QShortcut::activated, this, &DialogProcessBypass::refreshProcesses);

    // Install event filters only after all child widgets, models, and delegates exist.
    m_searchEdit->installEventFilter(this);
    m_runningList->installEventFilter(this);
    m_bypassList->installEventFilter(this);
    if (QWidget *vp = m_bypassList->viewport()) vp->installEventFilter(this);
}

void DialogProcessBypass::applyTheme() {
    const auto &t = themeManager()->tokens;
    const QPalette pal = qApp->palette();
    const QColor base = pal.color(QPalette::Active, QPalette::Base);
    const QColor hairline = blendColors(t.onSurface, t.surface, 0.18);
    const QColor softBg = blendColors(t.onSurface, t.surface, 0.06);
    const QColor softHover = blendColors(t.onSurface, t.surface, 0.11);
    const QColor onAccent = (t.accent.lightnessF() < 0.56) ? QColor(Qt::white) : QColor(0x16, 0x16, 0x18);

    const auto rgba = [](const QColor &c) {
        return QStringLiteral("rgba(%1, %2, %3, %4)")
            .arg(c.red())
            .arg(c.green())
            .arg(c.blue())
            .arg(QString::number(c.alphaF(), 'f', 3));
    };

    setStyleSheet(QStringLiteral(
        "#pbSubtitle, #pbFooterStatus, #pbEmptyLabel { color: %1; }\n"
        "#pbEmptyLabel { padding: 28px; }\n"
        "#pbCountBadge {\n"
        "  color: %1;\n"
        "  background: %2;\n"
        "  border: 1px solid %3;\n"
        "  border-radius: 9px;\n"
        "  padding: 1px 8px;\n"
        "  font-size: 11px;\n"
        "}\n"
        "#pbListCard {\n"
        "  background: %4;\n"
        "  border: 1px solid %3;\n"
        "  border-radius: 8px;\n"
        "}\n"
        "#pbRunningList, #pbBypassList {\n"
        "  background: transparent;\n"
        "  border: none;\n"
        "  outline: none;\n"
        "  padding: 4px 0px;\n"
        "}\n"
        "#pbRunningList::item, #pbBypassList::item,\n"
        "#pbRunningList::item:selected, #pbBypassList::item:selected,\n"
        "#pbRunningList::item:hover, #pbBypassList::item:hover,\n"
        "#pbRunningList::item:pressed, #pbBypassList::item:pressed {\n"
        "  background: transparent;\n"
        "  border: none;\n"
        "  padding: 0px;\n"
        "}\n"
        "#pbSearchEdit, #pbManualInput {\n"
        "  background: %4;\n"
        "  color: %5;\n"
        "  border: 1px solid %3;\n"
        "  border-radius: 7px;\n"
        "  padding: 6px 10px;\n"
        "}\n"
        "#pbSearchEdit:focus, #pbManualInput:focus {\n"
        "  border: 1px solid %6;\n"
        "}\n"
        "#pbSubtleBtn {\n"
        "  background: %2;\n"
        "  color: %5;\n"
        "  border: 1px solid %3;\n"
        "  border-radius: 6px;\n"
        "  padding: 4px 10px;\n"
        "}\n"
        "#pbSubtleBtn:hover:enabled { background: %7; }\n"
        "#pbSubtleBtn:disabled { color: %1; }\n"
        "#pbHintBar {\n"
        "  background: %2;\n"
        "  color: %6;\n"
        "  border: none;\n"
        "  border-top: 1px solid %3;\n"
        "  border-bottom-left-radius: 7px;\n"
        "  border-bottom-right-radius: 7px;\n"
        "  padding: 6px 10px;\n"
        "  text-align: center;\n"
        "}\n"
        "#pbHintBar:hover { background: %7; }\n"
        "#pbPrimaryBtn {\n"
        "  background: %6;\n"
        "  color: %8;\n"
        "  border: 1px solid %6;\n"
        "  border-radius: 6px;\n"
        "  padding: 6px 14px;\n"
        "  font-weight: 600;\n"
        "}\n"
        "#pbPrimaryBtn:hover:enabled { background: %9; }\n"
        "#pbPrimaryBtn:disabled { background: %2; color: %1; border-color: %3; }\n"
        "#pbSaveBtn {\n"
        "  background: %2;\n"
        "  color: %5;\n"
        "  border: 1px solid %3;\n"
        "  border-radius: 6px;\n"
        "  padding: 6px 14px;\n"
        "}\n"
        "#pbSaveBtn:hover:enabled { background: %7; }\n"
        "#pbSaveBtn:disabled { color: %1; }\n"
        "#pbSplitter::handle { background: transparent; }\n"
    )
        .arg(t.muted.name(QColor::HexRgb),
             rgba(softBg),
             rgba(hairline),
             base.name(QColor::HexRgb),
             t.onSurface.name(QColor::HexRgb),
             t.accent.name(QColor::HexRgb),
             rgba(softHover),
             onAccent.name(QColor::HexRgb),
             t.accent.lighter(108).name(QColor::HexRgb)));

    syncFooterAndButtons();
    m_filterBar->update();
    m_masterSwitch->update();
    m_runningList->viewport()->update();
    m_bypassList->viewport()->update();
}

bool DialogProcessBypass::eventFilter(QObject *watched, QEvent *event) {
    if (m_bypassList != nullptr && m_bypassDelegate != nullptr &&
        watched == m_bypassList->viewport() && event->type() == QEvent::Leave) {
        m_bypassDelegate->clearHover();
    } else if (m_searchEdit != nullptr && watched == m_searchEdit && event->type() == QEvent::KeyPress) {
        const auto *ke = static_cast<QKeyEvent *>(event);
        if (ke->key() == Qt::Key_Escape && !m_searchEdit->text().isEmpty()) {
            m_searchEdit->clear();
            return true;
        }
        if (ke->key() == Qt::Key_Down && m_runningList != nullptr && m_runningModel != nullptr &&
            m_runningModel->rowCount() > 0) {
            m_runningList->setFocus();
            m_runningList->setCurrentIndex(m_runningModel->index(0, 0));
            return true;
        }
    } else if (m_runningList != nullptr && watched == m_runningList && event->type() == QEvent::KeyPress) {
        const auto *ke = static_cast<QKeyEvent *>(event);
        if (ke->key() == Qt::Key_Space || ke->key() == Qt::Key_Return || ke->key() == Qt::Key_Enter) {
            const QModelIndex cur = m_runningList->currentIndex();
            if (cur.isValid()) {
                toggleProcessExclusion(cur.row());
                return true;
            }
        }
    } else if (m_bypassList != nullptr && watched == m_bypassList && event->type() == QEvent::KeyPress) {
        const auto *ke = static_cast<QKeyEvent *>(event);
        const QModelIndex cur = m_bypassList->currentIndex();
        if (cur.isValid()) {
            if (ke->key() == Qt::Key_Delete || ke->key() == Qt::Key_Backspace) {
                removeRuleAt(cur.row());
                return true;
            }
            if (ke->key() == Qt::Key_Space || ke->key() == Qt::Key_Return) {
                cycleRuleScopeAt(cur.row());
                return true;
            }
        }
    }
    return QDialog::eventFilter(watched, event);
}

void DialogProcessBypass::refreshProcesses() {
    if (m_refreshing) return;
    m_refreshing = true;
    const int gen = ++m_refreshGeneration;
    m_refreshButton->setEnabled(false);
    m_refreshButton->setText(tr("Scanning..."));

    QPointer<DialogProcessBypass> self(this);
    runOnNewThread([self, gen] {
        const auto scanned = scanProcessesOffThread();
        runOnUiThread([self, gen, scanned] {
            if (!self || gen != self->m_refreshGeneration) return;
            self->m_refreshing = false;
            self->m_refreshButton->setEnabled(true);
            self->m_refreshButton->setText(tr("Refresh"));
            self->m_runningProcesses = scanned.processes;
            self->m_usedFallbackScan = scanned.usedFallback;

            // Refine desktop app classification safely on the UI thread where QIcon::hasThemeIcon is valid,
            // and learn known paths so scope cycling works seamlessly.
            for (auto &proc : self->m_runningProcesses) {
                if (!proc.isDesktopApp && !isSystemPlumbingProcess(proc.name, proc.path) &&
                    (QIcon::hasThemeIcon(proc.name) || QIcon::hasThemeIcon(proc.name.toLower()))) {
                    proc.isDesktopApp = true;
                }
                if (!proc.path.isEmpty()) {
                    if (!self->m_ruleKnownPaths.contains(proc.name)) {
                        self->m_ruleKnownPaths.insert(proc.name, proc.path);
                    }
                    self->m_ruleKnownPaths.insert(proc.path, proc.path);
                }
            }
            self->syncModels();
            self->syncFooterAndButtons();
        });
    });
}

void DialogProcessBypass::onMasterToggled(bool enabled) {
    m_enabled = enabled;
    syncModels();
    syncFooterAndButtons();
}

void DialogProcessBypass::onSearchChanged(const QString &) {
    syncModels();
}

void DialogProcessBypass::onFilterChanged(int) {
    syncModels();
}

void DialogProcessBypass::onAddManualRule() {
    const QString entry = normalizeRuleInput(m_manualInput->text());
    if (entry.isEmpty()) return;
    if (const QString err = ruleValidationError(entry); !err.isEmpty()) {
        m_footerStatusLabel->setText(err);
        return;
    }
    addRule(entry, scopeOfRule(entry) == RuleScope::Path ? entry : QString());
    m_manualInput->clear();
}

void DialogProcessBypass::onClearAllRules() {
    if (m_rules.isEmpty()) return;
    m_rules.clear();
    syncModels();
    syncFooterAndButtons();
}

QString DialogProcessBypass::knownPathForRule(const QString &rule) const {
    if (scopeOfRule(rule) == RuleScope::Path) return rule;
    if (const auto it = m_ruleKnownPaths.constFind(rule); it != m_ruleKnownPaths.cend()) return *it;
    for (const auto &proc : m_runningProcesses) {
        if (!proc.path.isEmpty() && ruleMatchesProcess(rule, proc.name, proc.path)) {
            return proc.path;
        }
    }
    return {};
}

void DialogProcessBypass::addRule(const QString &rule, const QString &knownPath) {
    const QString normalized = normalizeRuleInput(rule);
    if (normalized.isEmpty()) return;
    if (!ruleValidationError(normalized).isEmpty()) return;
    if (!knownPath.isEmpty()) {
        m_ruleKnownPaths.insert(normalized, knownPath);
        m_ruleKnownPaths.insert(QFileInfo(knownPath).fileName(), knownPath);
    }
    const int existing = m_rules.indexOf(normalized);
    if (existing >= 0) {
        const QModelIndex idx = m_bypassModel->index(existing, 0);
        m_bypassList->setCurrentIndex(idx);
        m_bypassList->scrollTo(idx);
        return;
    }
    m_rules.prepend(normalized);
    syncModels();
    syncFooterAndButtons();
    const QModelIndex top = m_bypassModel->index(0, 0);
    if (top.isValid()) {
        m_bypassList->setCurrentIndex(top);
        m_bypassList->scrollTo(top);
    }
}

void DialogProcessBypass::removeRuleAt(int index) {
    if (index < 0 || index >= m_rules.size()) return;
    m_rules.removeAt(index);
    syncModels();
    syncFooterAndButtons();
    if (m_bypassModel->rowCount() > 0) {
        const int nextRow = qMin(index, m_bypassModel->rowCount() - 1);
        m_bypassList->setCurrentIndex(m_bypassModel->index(nextRow, 0));
    }
}

void DialogProcessBypass::cycleRuleScopeAt(int index) {
    if (index < 0 || index >= m_rules.size()) return;
    const QString current = m_rules[index];
    const RuleScope scope = scopeOfRule(current);
    const QString path = knownPathForRule(current);
    if (path.isEmpty()) return;

    const QFileInfo fi(path);
    const QString nameForm = fi.fileName();
    QString folderForm = fi.absolutePath();
    if (!folderForm.endsWith(QLatin1Char('/'))) folderForm += QLatin1Char('/');

    QString next;
    if (scope == RuleScope::Name) {
        next = path;
    } else if (scope == RuleScope::Path) {
        next = (folderForm != QLatin1String("/")) ? folderForm : nameForm;
    } else {
        next = nameForm;
    }
    if (next.isEmpty() || next == current) return;

    m_ruleKnownPaths.insert(next, path);
    m_ruleKnownPaths.insert(nameForm, path);

    const int dup = m_rules.indexOf(next);
    if (dup >= 0 && dup != index) {
        m_rules.removeAt(index);
        syncModels();
        syncFooterAndButtons();
        const int targetRow = m_rules.indexOf(next);
        if (targetRow >= 0) m_bypassList->setCurrentIndex(m_bypassModel->index(targetRow, 0));
        return;
    }

    m_rules[index] = next;
    syncModels();
    syncFooterAndButtons();
    m_bypassList->setCurrentIndex(m_bypassModel->index(index, 0));
}

void DialogProcessBypass::toggleProcessExclusion(int filteredRow) {
    const auto *row = m_runningModel->rowAt(filteredRow);
    if (row == nullptr) return;

    if (!row->bypassed) {
        addRule(row->proc.name, row->proc.path);
        return;
    }

    // Remove direct Name or Path rules covering this process; if covered only by a Folder rule, highlight it.
    QList<int> directIndices;
    int folderIndex = -1;
    for (int i = 0; i < m_rules.size(); ++i) {
        if (!ruleMatchesProcess(m_rules[i], row->proc.name, row->proc.path)) continue;
        if (scopeOfRule(m_rules[i]) == RuleScope::Folder) {
            if (folderIndex < 0) folderIndex = i;
        } else {
            directIndices.append(i);
        }
    }

    if (!directIndices.isEmpty()) {
        for (int i = directIndices.size() - 1; i >= 0; --i) {
            m_rules.removeAt(directIndices[i]);
        }
        syncModels();
        syncFooterAndButtons();
        return;
    }

    if (folderIndex >= 0) {
        const QModelIndex idx = m_bypassModel->index(folderIndex, 0);
        m_bypassList->setCurrentIndex(idx);
        m_bypassList->scrollTo(idx);
        m_footerStatusLabel->setText(
            tr("\"%1\" is covered by folder rule %2. Remove that folder rule on the right to re-enable proxy.")
                .arg(row->proc.name, m_rules[folderIndex]));
    }
}

void DialogProcessBypass::syncModels() {
    const int prevRunningScroll = m_runningList->verticalScrollBar() ? m_runningList->verticalScrollBar()->value() : 0;
    const int prevBypassScroll = m_bypassList->verticalScrollBar() ? m_bypassList->verticalScrollBar()->value() : 0;

    const QString query = m_searchEdit->text().trimmed().toLower();
    const int filterIdx = m_filterBar->currentIndex();

    int totalAll = 0;
    int totalApps = 0;
    int totalBypassed = 0;
    int allQueryMatches = 0;

    QList<ProcessBypassUi::RunningRowView> visibleRunning;
    visibleRunning.reserve(m_runningProcesses.size());

    for (const auto &proc : m_runningProcesses) {
        bool bypassed = false;
        QString matchedRule;
        RuleScope matchedScope = RuleScope::Name;
        for (const QString &rule : m_rules) {
            if (ruleMatchesProcess(rule, proc.name, proc.path)) {
                bypassed = true;
                matchedRule = rule;
                matchedScope = scopeOfRule(rule);
                break;
            }
        }

        totalAll++;
        if (proc.isDesktopApp) totalApps++;
        if (bypassed) totalBypassed++;

        const bool matchesQuery = query.isEmpty() ||
                                  proc.name.toLower().contains(query) ||
                                  proc.path.toLower().contains(query) ||
                                  proc.displayLabel.toLower().contains(query);
        if (!matchesQuery) continue;
        allQueryMatches++;

        if (filterIdx == 1 && !proc.isDesktopApp) continue;
        if (filterIdx == 2 && !bypassed) continue;

        visibleRunning.append({proc, bypassed, matchedRule, matchedScope});
    }

    // Stable ordering: active network -> desktop apps -> others, alphabetical inside each tier.
    // Keeping bypassed state out of the sort key lets clicking a row toggle Direct/Proxy in place without jumping.
    const auto tier = [](const ProcessBypassUi::RunningRowView &r) {
        if (r.proc.isActiveNetwork) return 0;
        if (r.proc.isDesktopApp) return 1;
        return 2;
    };
    std::stable_sort(visibleRunning.begin(), visibleRunning.end(),
                     [&](const ProcessBypassUi::RunningRowView &a, const ProcessBypassUi::RunningRowView &b) {
                         const int ta = tier(a);
                         const int tb = tier(b);
                         if (ta != tb) return ta < tb;
                         const int cmp = a.proc.name.compare(b.proc.name, Qt::CaseInsensitive);
                         if (cmp != 0) return cmp < 0;
                         return a.proc.path < b.proc.path;
                     });

    m_filterBar->setCounts(totalAll, totalApps, totalBypassed);
    m_runningCountBadge->setText(QString::number(totalAll));
    m_runningModel->setRows(std::move(visibleRunning), m_enabled);

    const bool runningEmpty = (m_runningModel->rowCount() == 0);
    m_runningList->setVisible(!runningEmpty);
    m_runningEmptyLabel->setVisible(runningEmpty);
    if (runningEmpty) {
        if (m_refreshing && m_runningProcesses.isEmpty()) {
            m_runningEmptyLabel->setText(tr("Scanning running processes..."));
        } else if (!query.isEmpty()) {
            m_runningEmptyLabel->setText(tr("No running processes match \"%1\".").arg(m_searchEdit->text().trimmed()));
        } else if (filterIdx == 2) {
            m_runningEmptyLabel->setText(tr("None of the currently running processes are bypassed."));
        } else {
            m_runningEmptyLabel->setText(tr("No running processes found."));
        }
    }

    const int hiddenByTab = allQueryMatches - m_runningModel->rowCount();
    if (!query.isEmpty() && filterIdx != 0 && hiddenByTab > 0) {
        m_switchToAllHint->setText(
            tr("Show %n more match(es) in All processes", "", hiddenByTab));
        m_switchToAllHint->show();
    } else {
        m_switchToAllHint->hide();
    }

    // Build right-pane bypass rules model
    QList<ProcessBypassUi::BypassRuleRowView> ruleRows;
    ruleRows.reserve(m_rules.size());
    for (const QString &rule : m_rules) {
        ProcessBypassUi::BypassRuleRowView view;
        view.rule = rule;
        view.scope = scopeOfRule(rule);
        view.iconLookupName = (view.scope == RuleScope::Path) ? QFileInfo(rule).fileName() : rule;

        for (const auto &proc : m_runningProcesses) {
            if (!ruleMatchesProcess(rule, proc.name, proc.path)) continue;
            view.matchedProcessCount++;
            view.matchedPidCount += static_cast<int>(proc.pids.size());
            if (view.iconName.isEmpty() && !proc.iconName.isEmpty()) {
                view.iconName = proc.iconName;
            }
            if (view.scope == RuleScope::Folder && view.iconLookupName == rule) {
                view.iconLookupName = proc.name;
            }
        }
        view.canCycleScope = !knownPathForRule(rule).isEmpty();
        ruleRows.append(view);
    }

    m_bypassCountBadge->setText(QString::number(m_rules.size()));
    m_clearButton->setEnabled(!m_rules.isEmpty());
    m_bypassModel->setRows(std::move(ruleRows), m_enabled);

    const bool bypassEmpty = m_rules.isEmpty();
    m_bypassList->setVisible(!bypassEmpty);
    m_bypassEmptyLabel->setVisible(bypassEmpty);

    if (auto *sb = m_runningList->verticalScrollBar()) sb->setValue(qMin(prevRunningScroll, sb->maximum()));
    if (auto *sb = m_bypassList->verticalScrollBar()) sb->setValue(qMin(prevBypassScroll, sb->maximum()));
}

bool DialogProcessBypass::hasChanges() const {
    return m_enabled != m_snapshot.process_bypass_enable || m_rules != m_snapshot.process_bypass_list;
}

void DialogProcessBypass::syncFooterAndButtons() {
    const auto &t = themeManager()->tokens;
    const bool isRunning = Engine::host() != nullptr && Engine::host()->connection() != nullptr &&
                           Engine::host()->connection()->runningSnapshot() != nullptr;
    const bool dirty = hasChanges();

    m_switchStateLabel->setText(m_enabled ? tr("Enabled") : tr("Paused"));
    m_switchStateLabel->setStyleSheet(QStringLiteral("color: %1;")
                                          .arg((m_enabled ? t.success : t.muted).name(QColor::HexRgb)));

    if (!m_enabled) {
        m_footerStatusLabel->setText(tr("Process bypass is paused. All processes follow normal routing."));
    } else if (dirty && isRunning) {
        m_footerStatusLabel->setText(tr("Reconnect the active profile for updated exclusions to take effect."));
    } else if (m_rules.isEmpty()) {
        m_footerStatusLabel->setText(tr("Add processes to bypass the proxy across all modes."));
    } else if (m_usedFallbackScan) {
        m_footerStatusLabel->setText(
            tr("%n rule(s) active across Tun, System proxy, and Mixed modes. Start a profile to see elevated system processes.",
               "", static_cast<int>(m_rules.size())));
    } else {
        m_footerStatusLabel->setText(
            tr("%n rule(s) active across Tun, System proxy, and Mixed modes.", "", static_cast<int>(m_rules.size())));
    }

    const bool offerReconnect = isRunning && dirty;
    m_saveReconnectButton->setVisible(offerReconnect);
    if (offerReconnect) {
        m_saveButton->setObjectName(QStringLiteral("pbSaveBtn"));
        m_saveButton->setDefault(false);
        m_saveReconnectButton->setDefault(true);
    } else {
        m_saveButton->setObjectName(QStringLiteral("pbPrimaryBtn"));
        m_saveButton->setDefault(true);
        m_saveReconnectButton->setDefault(false);
    }
    m_saveButton->style()->unpolish(m_saveButton);
    m_saveButton->style()->polish(m_saveButton);
}

bool DialogProcessBypass::commitChanges(bool reconnect) {
    Configs::SettingsValues proposed = m_snapshot;
    proposed.process_bypass_enable = m_enabled;
    proposed.process_bypass_list = m_rules;

    if (const auto error = Engine::SettingsService::ApplyEdit(m_snapshot, proposed, {.interactive = true})) {
        MessageBoxWarning(windowTitle(), SettingsApplyErrorText(*error));
        return false;
    }

    if (reconnect && Engine::host() != nullptr && Engine::host()->connection() != nullptr) {
        Engine::host()->connection()->applyPendingRestart();
    }
    return true;
}

void DialogProcessBypass::onSaveClicked() {
    if (commitChanges(false)) accept();
}

void DialogProcessBypass::onSaveAndReconnectClicked() {
    if (commitChanges(true)) accept();
}
