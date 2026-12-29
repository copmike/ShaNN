#include <QStyle>
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFileSystemWatcher>
#include <QFont>
#include <QPalette>
#include <QColor>
#include <QMap>
#include <QPainter>
#include <QRegularExpression>
#include <QScopedValueRollback>
#include <QStyleFactory>
#include <QStyleOptionViewItem>
#include <QStyleHints>
#include <QTableView>
#include <QTimer>

#include <algorithm>
#include <cmath>

#include "include/ui/setting/ThemeManager.hpp"
#include "include/engine/EditLocks.h"
#include "include/global/Configs.hpp"

#include <QGlobalStatic>

Q_GLOBAL_STATIC(ThemeManager, themeManagerInstance)

ThemeManager *themeManager() {
    return themeManagerInstance();
}

extern QString ReadFileText(const QString &path);

struct ThemeColors {
    QColor window, windowText;
    QColor base, alternateBase;
    QColor text;
    QColor button, buttonText;
    QColor brightText;
    QColor highlight, highlightedText;
    QColor link;            // also the running row's header mark
    QColor tooltipBase, tooltipText;
    QColor placeholder;
    QColor disabledText;
    QColor runningRow;      // between the sheet's row stripes and its selection fill
};

static QPalette buildThemePalette(const ThemeColors &c) {
    QPalette p;

    const auto setAll = [&](QPalette::ColorRole role, const QColor &col) {
        p.setColor(QPalette::Active, role, col);
        p.setColor(QPalette::Inactive, role, col);
        p.setColor(QPalette::Disabled, role, col);
    };

    setAll(QPalette::Window,          c.window);
    setAll(QPalette::WindowText,      c.windowText);
    setAll(QPalette::Base,            c.base);
    setAll(QPalette::AlternateBase,   c.alternateBase);
    setAll(QPalette::Text,            c.text);
    setAll(QPalette::Button,          c.button);
    setAll(QPalette::ButtonText,      c.buttonText);
    setAll(QPalette::BrightText,      c.brightText);
    setAll(QPalette::ToolTipBase,     c.tooltipBase);
    setAll(QPalette::ToolTipText,     c.tooltipText);
    setAll(QPalette::Highlight,       c.highlight);
    setAll(QPalette::HighlightedText, c.highlightedText);
    setAll(QPalette::Link,            c.link);
    setAll(QPalette::LinkVisited,     c.link);
    setAll(QPalette::PlaceholderText, c.placeholder);

    // Frames and bevels the stylesheet doesn't cover fall back to Qt's light defaults otherwise.
    setAll(QPalette::Light,    c.button.lighter(130));
    setAll(QPalette::Midlight, c.button.lighter(115));
    setAll(QPalette::Mid,      c.button.darker(130));
    setAll(QPalette::Dark,     c.button.darker(160));
    setAll(QPalette::Shadow,   c.window.darker(180));

    // Must follow setAll(), which wrote the Disabled group too.
    p.setColor(QPalette::Disabled, QPalette::WindowText,      c.disabledText);
    p.setColor(QPalette::Disabled, QPalette::Text,            c.disabledText);
    p.setColor(QPalette::Disabled, QPalette::ButtonText,      c.disabledText);
    p.setColor(QPalette::Disabled, QPalette::HighlightedText, c.disabledText);
    p.setColor(QPalette::Disabled, QPalette::Link,            c.disabledText);

    return p;
}

// The keys define "custom theme".
static const QMap<QString, ThemeColors> &customThemes() {
    static const QMap<QString, ThemeColors> themes = [] {
        QMap<QString, ThemeColors> m;

        m["flatgray"] = {
            .window = "#FFFFFF", .windowText = "#57595B",
            .base = "#FFFFFF", .alternateBase = "#F6F6F6",
            .text = "#57595B",
            .button = "#F2F2F2", .buttonText = "#57595B",
            .brightText = "#FFFFFF",
            .highlight = "#D6D6D6", .highlightedText = "#2D2F31",
            .link = "#2A6CB0",
            .tooltipBase = "#FFFFFF", .tooltipText = "#57595B",
            .placeholder = "#9AA0A6", .disabledText = "#B0B0B0",
            .runningRow = "#CADAEB",
        };

        m["lightblue"] = {
            .window = "#EAF7FF", .windowText = "#386487",
            .base = "#FFFFFF", .alternateBase = "#DAEFFF",
            .text = "#386487",
            .button = "#DEF0FE", .buttonText = "#386487",
            .brightText = "#FFFFFF",
            .highlight = "#C0DCF2", .highlightedText = "#1B3B57",
            .link = "#1D6FB8",
            .tooltipBase = "#EAF7FF", .tooltipText = "#386487",
            .placeholder = "#7F9DB5", .disabledText = "#A6BCCE",
            .runningRow = "#B7D5ED",
        };

        m["softpink"] = {
            .window = "#FFF0FB", .windowText = "#883983",
            .base = "#FFFFFF", .alternateBase = "#FBDDF5",
            .text = "#883983",
            .button = "#FCE1F6", .buttonText = "#883983",
            .brightText = "#FFFFFF",
            .highlight = "#F1C1E7", .highlightedText = "#5A2456",
            .link = "#B92BA6",
            .tooltipBase = "#FFF0FB", .tooltipText = "#883983",
            .placeholder = "#C08BBA", .disabledText = "#CBA6C6",
            .runningRow = "#EEBFE6",
        };

        m["blacksoft"] = {
            .window = "#444444", .windowText = "#DCDCDC",
            .base = "#444444", .alternateBase = "#525252",
            .text = "#DCDCDC",
            .button = "#484848", .buttonText = "#DCDCDC",
            .brightText = "#FFFFFF",
            .highlight = "#646464", .highlightedText = "#FFFFFF",
            .link = "#5AB0FF",
            .tooltipBase = "#484848", .tooltipText = "#DCDCDC",
            .placeholder = "#9A9A9A", .disabledText = "#808080",
            .runningRow = "#4B647C",
        };

        // Mirrors the bundled darkstyle.qss.
        m["qdarkstyle"] = {
            .window = "#19232D", .windowText = "#DFE1E2",
            .base = "#19232D", .alternateBase = "#37414F",
            .text = "#DFE1E2",
            .button = "#455364", .buttonText = "#DFE1E2",
            .brightText = "#FFFFFF",
            .highlight = "#346792", .highlightedText = "#DFE1E2",
            .link = "#6FC0FF",
            .tooltipBase = "#346792", .tooltipText = "#DFE1E2",
            .placeholder = "#9DA9B5", .disabledText = "#788D9C",
            .runningRow = "#2E4A62",
        };

        return m;
    }();
    return themes;
}

static double relLuminance(const QColor &c) {
    const auto channel = [](double v) {
        v /= 255.0;
        return v <= 0.03928 ? v / 12.92 : std::pow((v + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * channel(c.red()) + 0.7152 * channel(c.green()) + 0.0722 * channel(c.blue());
}

static double contrastRatio(const QColor &a, const QColor &b) {
    const double la = relLuminance(a), lb = relLuminance(b);
    return (std::max(la, lb) + 0.05) / (std::min(la, lb) + 0.05);
}

static QColor blendToward(const QColor &from, const QColor &to, double keep) {
    return QColor::fromRgbF(from.redF()   * keep + to.redF()   * (1 - keep),
                            from.greenF() * keep + to.greenF() * (1 - keep),
                            from.blueF()  * keep + to.blueF()  * (1 - keep));
}

// Walks HSL lightness away from `surface` until the ratio is met; hue and saturation survive.
static QColor separate(QColor c, const QColor &surface, double target) {
    const int dir = relLuminance(surface) > 0.5 ? -1 : 1;
    for (int i = 0; i < 24 && contrastRatio(c, surface) < target; ++i) {
        int h, s, l, a;
        c.getHsl(&h, &s, &l, &a);
        const int next = qBound(0, l + dir * 10, 255);
        if (next == l) break;
        c.setHsl(h < 0 ? 0 : h, s, next, a); // getHsl reports -1 for achromatic; s is 0 there anyway
    }
    return c;
}

QColor ContrastSeparated(const QColor &color, const QColor &surface, double ratio) {
    return separate(color, surface, ratio);
}

QColor MutedTint(int hue, const QColor &surface) {
    const QColor muted = QColor::fromHslF(static_cast<float>(qMax(0, hue) % 360) / 360.0f, 0.38f, surface.lightnessF() < 0.5f ? 0.68f : 0.42f);
    return separate(muted, surface, 3.0);
}

QColor SoftSelectionFill(const QStyleOptionViewItem &option) {
    const QPalette::ColorGroup group = !(option.state & QStyle::State_Enabled) ? QPalette::Disabled
                                       : option.state & QStyle::State_Active   ? QPalette::Active
                                                                               : QPalette::Inactive;
    QColor fill = option.palette.color(group, QPalette::Highlight);
    fill.setAlphaF(option.palette.color(QPalette::Base).lightnessF() < 0.5f ? 0.30f : 0.22f);
    return fill;
}

static QColor paletteAccent(const QPalette &pal) {
#if QT_VERSION >= QT_VERSION_CHECK(6, 6, 0)
    return pal.color(QPalette::Active, QPalette::Accent);
#else
    return pal.color(QPalette::Active, QPalette::Highlight);
#endif
}

static QMap<QString, QColor> parseOmarchyColorsToml(const QString &path) {
    QMap<QString, QColor> colors;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) return colors;

    static const QRegularExpression entryRe(QStringLiteral(R"(^\s*([A-Za-z0-9_]+)\s*=\s*["'](#[0-9A-Fa-f]{6})["'])"));
    while (!file.atEnd()) {
        const QString line = QString::fromUtf8(file.readLine());
        // Strip comments outside quotes.
        bool inSingle = false;
        bool inDouble = false;
        QString stripped;
        stripped.reserve(line.size());
        for (const QChar ch : line) {
            if (ch == QLatin1Char('\'') && !inDouble) inSingle = !inSingle;
            else if (ch == QLatin1Char('"') && !inSingle) inDouble = !inDouble;
            else if (ch == QLatin1Char('#') && !inSingle && !inDouble) break;
            stripped.append(ch);
        }
        const auto match = entryRe.match(stripped);
        if (!match.hasMatch()) continue;
        const QColor color(match.captured(2));
        if (color.isValid()) colors.insert(match.captured(1), color);
    }
    return colors;
}

static QColor pickColor(const QMap<QString, QColor> &map, std::initializer_list<const char *> keys, const QColor &fallback) {
    for (const char *key : keys) {
        const auto it = map.constFind(QString::fromLatin1(key));
        if (it != map.cend() && it.value().isValid()) return it.value();
    }
    return fallback;
}

struct OmarchyTheme {
    ThemeColors colors;
    QColor accent;
    QColor danger;
    QColor warning;
    QColor success;
    QColor info;
    QColor tag;
    bool dark = true;
};

static bool loadOmarchyTheme(const QString &path, OmarchyTheme &out) {
    const auto map = parseOmarchyColorsToml(path);
    const QColor bg = map.value(QStringLiteral("background"));
    const QColor fg = map.value(QStringLiteral("foreground"));
    if (!bg.isValid() || !fg.isValid()) return false;

    const bool dark = relLuminance(bg) < 0.5;
    const QColor accent = pickColor(map, {"accent", "color4", "blue"}, QColor(dark ? "#7aa2f7" : "#2a6cb0"));
    const QColor darkerBg = pickColor(map, {"darker_background", "dark_background", "color0"}, dark ? bg.darker(118) : bg.darker(106));
    const QColor lighterBg = pickColor(map, {"lighter_background", "color8"}, dark ? bg.lighter(128) : bg.darker(104));
    const QColor selectionBg = pickColor(map, {"selection_background", "selection"}, blendToward(accent, bg, 0.35));
    const QColor selectionFg = pickColor(map, {"selection_foreground", "bright_foreground"}, fg);
    const QColor muted = pickColor(map, {"muted", "dark_foreground", "color8"}, blendToward(fg, bg, 0.55));
    const QColor brightFg = pickColor(map, {"bright_foreground", "color15"}, dark ? fg.lighter(115) : fg.darker(115));

    out.colors = {
        .window = bg, .windowText = fg,
        .base = darkerBg, .alternateBase = lighterBg,
        .text = fg,
        .button = lighterBg, .buttonText = fg,
        .brightText = brightFg,
        .highlight = selectionBg, .highlightedText = selectionFg,
        .link = accent,
        .tooltipBase = lighterBg, .tooltipText = fg,
        .placeholder = muted,
        .disabledText = muted,
        .runningRow = blendToward(accent, bg, 0.24),
    };
    out.accent = accent;
    out.danger = pickColor(map, {"red", "color1"}, QColor(0xC6, 0x28, 0x28));
    out.success = pickColor(map, {"green", "color2"}, QColor(0x2E, 0x7D, 0x32));
    out.warning = pickColor(map, {"yellow", "color3"}, QColor(0xE0, 0x9B, 0x1A));
    out.info = pickColor(map, {"blue", "color4"}, QColor(0x32, 0x99, 0xFF));
    out.tag = pickColor(map, {"magenta", "color5"}, QColor(0xFB, 0x72, 0x99));
    out.dark = dark;
    return true;
}

static ThemeTokens resolveTokens(const QPalette &pal, const OmarchyTheme *omarchy = nullptr) {
    ThemeTokens t;
    t.surface   = pal.color(QPalette::Active, QPalette::Window);
    t.onSurface = pal.color(QPalette::Active, QPalette::WindowText);

    t.accent  = separate(omarchy ? omarchy->accent : paletteAccent(pal), t.surface, 3.0);
    t.muted   = separate(blendToward(t.onSurface, t.surface, 0.62), t.surface, 4.0);
    t.tag     = separate(omarchy ? omarchy->tag : QColor(0xFB, 0x72, 0x99), t.surface, 4.0);
    t.danger  = separate(omarchy ? omarchy->danger : QColor(0xC6, 0x28, 0x28), t.surface, 4.5);
    // 4.5 would darken it to brown on a light surface; 3.0 keeps it reading as yellow.
    t.warning = separate(omarchy ? omarchy->warning : QColor(0xE0, 0x9B, 0x1A), t.surface, 3.0);
    t.success = separate(omarchy ? omarchy->success : QColor(0x2E, 0x7D, 0x32), t.surface, 4.5);
    t.info    = separate(omarchy ? omarchy->info : QColor(0x32, 0x99, 0xFF), t.surface, 4.0);
    const std::array<QColor, 5> series = omarchy
        ? std::array<QColor, 5>{omarchy->info, omarchy->warning, omarchy->success, omarchy->tag, omarchy->danger}
        : std::array<QColor, 5>{QColor(0x2A, 0x78, 0xD6), QColor(0xEB, 0x68, 0x34), QColor(0x1B, 0xAF, 0x7A),
                                QColor(0xE0, 0x69, 0x9A), QColor(0x5B, 0x4B, 0xC4)};
    for (size_t i = 0; i < series.size(); ++i) t.chartSeries[i] = separate(series[i], t.surface, 3.0);
    t.chartContext = separate(QColor(0x7D, 0x87, 0x96), t.surface, 3.0);
    t.pinnedRow = t.success;
    t.pinnedRow.setAlphaF(0.14f);
    return t;
}

static QColor over(const QColor &top, const QColor &bottom) {
    return top.alpha() == 255 ? top : blendToward(top, bottom, top.alphaF());
}

static RowTextColors readableOn(const ThemeTokens &t, std::initializer_list<QColor> rows) {
    const auto walk = [rows](QColor c) {
        for (const QColor &row : rows) c = separate(c, row, 4.5);
        return c;
    };
    return {walk(t.success), walk(t.warning), walk(t.danger), walk(t.muted), walk(t.info)};
}

// Each kind of row gets its own set: one set for all of them goes pale wherever one background is light.
// darkstyle.qss paints item views unstriped.
static void resolveRowText(ThemeTokens &t, const QPalette &pal, bool unstriped) {
    const QColor base = over(pal.color(QPalette::Active, QPalette::Base), t.surface);
    const QColor stripe = unstriped ? base : over(pal.color(QPalette::Active, QPalette::AlternateBase), base);
    t.rowText = readableOn(t, {base, stripe});
    t.pinnedRowText = readableOn(t, {over(t.pinnedRow, base), over(t.pinnedRow, stripe)});
    if (t.runningRow.isValid()) t.runningRowText = readableOn(t, {t.runningRow});
}

// Literal hex only, so no rule here can resolve against the wrong palette or be served stale
// from QStyleSheetStyle's render-rule cache.
static QString overlayStyleSheet(const ThemeTokens &t) {
    const auto hex = [](const QColor &c) { return c.name(QColor::HexRgb); };
    QString sheet = QStringLiteral(
        "*[colorRole=\"muted\"] { color: %1; }\n"
        "*[colorRole=\"tag\"] { color: %2; }\n"
        "*[colorRole=\"danger\"] { color: %3; }\n"
        "*[colorRole=\"success\"] { color: %4; }\n"
        // The tray menu's connected status line, which TrayMenu marks :read-only.
        "QMenu::item:read-only { color: %5; }\n"
        // Colour only: any border rule makes QStyleSheetStyle replace the native frame.
        "QLineEdit[invalid=\"true\"], QLineEdit[invalid=\"true\"]:focus, QLineEdit[invalid=\"true\"]:hover,\n"
        "QPlainTextEdit[invalid=\"true\"], QTextEdit[invalid=\"true\"],\n"
        "QAbstractSpinBox[invalid=\"true\"], QAbstractSpinBox[invalid=\"true\"]:focus, QAbstractSpinBox[invalid=\"true\"]:hover { color: %3; }\n"
        // A menu-style popup paints its items under the combo's rule, as :active and never :editable or :read-only.
        "QComboBox[invalid=\"true\"]:editable, QComboBox[invalid=\"true\"]:editable:focus, QComboBox[invalid=\"true\"]:editable:hover,\n"
        "QComboBox[invalid=\"true\"]:read-only, QComboBox[invalid=\"true\"]:read-only:focus, QComboBox[invalid=\"true\"]:read-only:hover,\n"
        // Qt polishes a non-editable combo's inactive palette without :read-only.
        "QComboBox[invalid=\"true\"]:!editable:!active { color: %3; }\n"
    ).arg(hex(t.muted), hex(t.tag), hex(t.danger), hex(t.success), hex(MutedTint(t.success.hslHue(), t.surface)));
    return sheet;
}

static QColor paneBorder(const ThemeTokens &t) {
    return separate(blendToward(t.onSurface, t.surface, 0.32), t.surface, 1.9);
}

#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
// The native title bars follow the requested scheme; each request re-reads the whole platform theme, so repeats are skipped.
static void requestColorScheme(Qt::ColorScheme scheme) {
    static auto requested = Qt::ColorScheme::Unknown;
    if (scheme == requested) return;
    requested = scheme;
    qApp->styleHints()->setColorScheme(scheme);
}
#endif

static QStringList omarchyCandidateColorsPaths() {
    const QString home = QDir::homePath();
    const QString stateHome = qEnvironmentVariable("XDG_STATE_HOME", home + QStringLiteral("/.local/state"));
    const QString configHome = qEnvironmentVariable("XDG_CONFIG_HOME", home + QStringLiteral("/.config"));
    return {
        stateHome + QStringLiteral("/omarchy/current/theme/colors.toml"),
        configHome + QStringLiteral("/omarchy/current/theme/colors.toml"),
    };
}

QString ThemeManager::OmarchyColorsPath() {
    for (const QString &candidate : omarchyCandidateColorsPaths()) {
        if (QFileInfo(candidate).isReadable()) return candidate;
    }
    return {};
}

bool ThemeManager::IsOmarchyAvailable() {
    return !OmarchyColorsPath().isEmpty();
}

void ThemeManager::updateOmarchyWatchPaths() {
    if (!m_omarchyWatcher) return;
    const QStringList existing = m_omarchyWatcher->files() + m_omarchyWatcher->directories();
    if (!existing.isEmpty()) m_omarchyWatcher->removePaths(existing);

    const QString home = QDir::homePath();
    const QString stateHome = qEnvironmentVariable("XDG_STATE_HOME", home + QStringLiteral("/.local/state"));
    const QString configHome = qEnvironmentVariable("XDG_CONFIG_HOME", home + QStringLiteral("/.config"));
    const QStringList candidates = {
        stateHome + QStringLiteral("/omarchy/current"),
        stateHome + QStringLiteral("/omarchy/current/theme"),
        stateHome + QStringLiteral("/omarchy/current/theme/colors.toml"),
        configHome + QStringLiteral("/omarchy/current"),
        configHome + QStringLiteral("/omarchy/current/theme"),
        configHome + QStringLiteral("/omarchy/current/theme/colors.toml"),
    };
    for (const QString &path : candidates) {
        if (QFileInfo::exists(path)) m_omarchyWatcher->addPath(path);
    }
}

void ThemeManager::setupOmarchyWatcher() {
    if (m_omarchyWatcher) return;
    m_omarchyWatcher = new QFileSystemWatcher(this);
    m_omarchyReloadTimer = new QTimer(this);
    m_omarchyReloadTimer->setSingleShot(true);
    m_omarchyReloadTimer->setInterval(150);
    connect(m_omarchyReloadTimer, &QTimer::timeout, this, [this] {
        updateOmarchyWatchPaths();
        const QString lower = current_theme.toLower();
        if (lower == QLatin1String("omarchy") || (lower == QLatin1String("system") && qEnvironmentVariableIsEmpty("QT_QPA_PLATFORMTHEME"))) {
            ApplyTheme(current_theme, true);
        }
    });
    const auto schedule = [this] { m_omarchyReloadTimer->start(); };
    connect(m_omarchyWatcher, &QFileSystemWatcher::fileChanged, this, schedule);
    connect(m_omarchyWatcher, &QFileSystemWatcher::directoryChanged, this, schedule);
    updateOmarchyWatchPaths();
}

void ThemeManager::ApplyTheme(const QString &theme, bool force) {
    // A scheme request re-enters through MainWindow's colorSchemeChanged handler; the outer call finishes the job.
    if (applying) return;
    const QScopedValueRollback guard(applying, true);

    if (this->system_style_name.isEmpty()) {
        this->system_style_name = qApp->style()->name();
        this->system_palette = qApp->palette();
    }

    if (this->current_theme == theme && !force) {
        return;
    }

    QFont appFont = qApp->font();
    if (!Engine::IsBeingEdited(Engine::EditTarget::Settings) && Configs::dataManager && Configs::dataManager->settingsRepo) {
        const auto &settings = *Configs::dataManager->settingsRepo;
        if (!settings.font.isEmpty()) appFont.setFamily(settings.font);
        if (settings.font_size > 0) appFont.setPointSize(settings.font_size);
    }

    const auto lowerTheme = theme.toLower();
    const auto &themes = customThemes();
    const bool leavingCustom = themes.contains(current_theme.toLower()) ||
                               current_theme.compare(QLatin1String("omarchy"), Qt::CaseInsensitive) == 0;
    const bool enteringCustom = themes.contains(lowerTheme);
    const ThemeColors colors = themes.value(lowerTheme);

    OmarchyTheme omarchyTheme;
    bool usingOmarchy = false;
    const bool wantsOmarchy = lowerTheme == QLatin1String("omarchy") ||
                              (lowerTheme == QLatin1String("system") && IsOmarchyAvailable() &&
                               qEnvironmentVariableIsEmpty("QT_QPA_PLATFORMTHEME"));
    if (wantsOmarchy) {
        const QString omarchyPath = OmarchyColorsPath();
        if (!omarchyPath.isEmpty()) usingOmarchy = loadOmarchyTheme(omarchyPath, omarchyTheme);
        setupOmarchyWatcher();
        updateOmarchyWatchPaths();
    }

    QString themeSheet;

    if (usingOmarchy) {
        if (leavingCustom) qApp->setStyleSheet("");
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
        // Before restyling: a color-scheme change triggers a platform theme reload that could overwrite the Omarchy palette.
        requestColorScheme(omarchyTheme.dark ? Qt::ColorScheme::Dark : Qt::ColorScheme::Light);
#endif
        if (QStyle *style = QStyleFactory::create(QStringLiteral("Fusion"))) {
            qApp->setStyle(style);
        }
        qApp->setPalette(buildThemePalette(omarchyTheme.colors));
    } else if (enteringCustom) {
        // The whole palette goes on first, or a colour role leaks from Qt or the previous theme.
        qApp->setPalette(buildThemePalette(colors));
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
        // After the palette: Qt darkens a title bar only while the app palette is dark.
        requestColorScheme(colors.windowText.lightness() > colors.window.lightness() ? Qt::ColorScheme::Dark : Qt::ColorScheme::Light);
#endif
        themeSheet = lowerTheme == "qdarkstyle" ? ReadFileText(":/qdarkstyle/dark/darkstyle.qss")
                                                : ReadFileText(":/qss/" + lowerTheme + ".css");
    } else {
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
        // Before restyling: a style takes its palette from the platform theme, which honours the requested scheme.
        requestColorScheme(Qt::ColorScheme::Unknown);
#endif
        if (leavingCustom) {
            // Drop the outgoing sheet before restyling, or its rules paint a frame against the
            // incoming palette. A QStyleFactory style owns its own palette.
            qApp->setStyleSheet("");
            qApp->setPalette(system_palette);
        }
        const QString styleName = lowerTheme == "system" ? system_style_name : theme;
        if (QStyle *style = QStyleFactory::create(styleName)) {
            qApp->setStyle(style);
        }
    }

    m_softTableSelection = false;

    // Inner radius of the pane's one-pixel border; square themes must also clear old masks.
    m_paneCornerRadius = (lowerTheme == "qdarkstyle" ? 3 : 0);

    // After setStyle(), which reinstalls the style's palette. Setting the sheet last is also
    // what clears the render-rule cache; a bare setPalette() does not.
    tokens = resolveTokens(qApp->palette(), usingOmarchy ? &omarchyTheme : nullptr);
    if (usingOmarchy) {
        tokens.runningRow = omarchyTheme.colors.runningRow;
        tokens.onRunningRow = separate(omarchyTheme.colors.link, omarchyTheme.colors.runningRow, 4.5);
        tokens.runningMark = omarchyTheme.colors.link;
        const QColor light = Qt::white, dark(0x1E, 0x1E, 0x1E);
        tokens.onRunningMark = contrastRatio(light, omarchyTheme.colors.link) >= contrastRatio(dark, omarchyTheme.colors.link) ? light : dark;
    } else if (enteringCustom) {
        tokens.runningRow = colors.runningRow;
        tokens.onRunningRow = separate(colors.link, colors.runningRow, 4.5);
        tokens.runningMark = colors.link;
        const QColor light = Qt::white, dark(0x1E, 0x1E, 0x1E);
        tokens.onRunningMark = contrastRatio(light, colors.link) >= contrastRatio(dark, colors.link) ? light : dark;
    }
    resolveRowText(tokens, qApp->palette(), lowerTheme == "qdarkstyle");
    QString sheet = themeSheet + overlayStyleSheet(tokens);
    qApp->setStyleSheet(sheet);

    // Every setStyle() above - setStyleSheet() runs one itself whenever it installs or drops the
    // proxy - refills Qt's per-class platform font table (QMenu/QAbstractItemView/QMessageBox...),
    // which outranks the app font. Re-asserting the font drops the table; the second sheet call is
    // a plain repolish that re-resolves the widgets the table already stamped (#1829).
    qApp->setFont(appFont);
    qApp->setStyleSheet(sheet);

    current_theme = theme;
    standardIcons.clear();
    // Loaded with the restyle, so the next dialog's validation marks don't pay for them.
    for (const auto pixmap : {QStyle::SP_MessageBoxCritical, QStyle::SP_MessageBoxWarning}) standardIcon(pixmap);

    emit themeChanged(theme);
}

QIcon ThemeManager::standardIcon(QStyle::StandardPixmap pixmap) {
    auto it = standardIcons.constFind(pixmap);
    if (it == standardIcons.constEnd()) it = standardIcons.insert(pixmap, QApplication::style()->standardIcon(pixmap));
    return *it;
}
