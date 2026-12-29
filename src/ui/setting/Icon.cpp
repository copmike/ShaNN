#include "include/ui/setting/Icon.hpp"

#include "include/global/Configs.hpp"
#include "include/ui/setting/ThemeManager.hpp"

#include <QApplication>
#include <QColor>
#include <QHash>
#include <QPainter>
#include <QPixmap>

#include <optional>

namespace {
    QHash<Icon::TrayIconStatus, QIcon> g_trayIcons;
    std::optional<bool> g_trayIconsCustom;
    std::optional<bool> g_trayIconsMonochrome;
    QColor g_trayIconsTint;

    QString statusName(Icon::TrayIconStatus status) {
        switch (status) {
            case Icon::TrayIconStatus::None: return QStringLiteral("Off");
            case Icon::TrayIconStatus::Connecting: return QStringLiteral("Connecting");
            case Icon::TrayIconStatus::Running: return QStringLiteral("Throne");
            case Icon::TrayIconStatus::SystemProxy: return QStringLiteral("Proxy");
            case Icon::TrayIconStatus::Vpn: return QStringLiteral("Tun");
        }
        MW_show_log("Icon::GetTrayIcon: Unknown status");
        return QStringLiteral("Off");
    }

    QIcon loadNamedIcon(const QString &name, bool useCustom, const QString &customFallback = {}) {
        if (useCustom) {
            for (const auto &candidate : {name, customFallback}) {
                if (candidate.isEmpty()) continue;
                // QIcon(path).isNull() is not a decode check: a PNG with a valid signature and a corrupt body passes it.
                if (const auto custom = QPixmap(QStringLiteral("icons/") + candidate + QStringLiteral(".png")); !custom.isNull()) return QIcon(custom);
            }
        }
        return QIcon(QStringLiteral(":/Throne/") + name + QStringLiteral(".png"));
    }

    QColor monochromeTint() {
        if (themeManager()->tokens.onSurface.isValid()) return themeManager()->tokens.onSurface;
        return qApp ? qApp->palette().color(QPalette::WindowText) : QColor(Qt::white);
    }

    QIcon loadMonochromeIcon(const QString &name, const QColor &tint) {
        const QString base = QStringLiteral(":/Throne/monochrome/") + name;
        QIcon icon;
        for (const QString &suffix : {QStringLiteral(".png"), QStringLiteral("@2x.png")}) {
            QPixmap src(base + suffix);
            if (src.isNull()) continue;
            if (suffix == QLatin1String("@2x.png")) src.setDevicePixelRatio(2.0);
            QPixmap tinted(src.size());
            tinted.setDevicePixelRatio(src.devicePixelRatio());
            tinted.fill(Qt::transparent);
            QPainter painter(&tinted);
            painter.drawPixmap(0, 0, src);
            painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
            painter.fillRect(tinted.rect(), tint);
            painter.end();
            icon.addPixmap(tinted);
        }
        return icon;
    }
} // namespace

void Icon::InvalidateTrayIconCache() {
    g_trayIcons.clear();
}

QIcon Icon::GetTrayIcon(TrayIconStatus status) {
    const auto &settings = Configs::dataManager->settingsRepo;
    const bool useCustom = settings->use_custom_icons;
    const bool useMonochrome = !useCustom && settings->monochrome_tray_icon;
    const QColor tint = useMonochrome ? monochromeTint() : QColor();
    if (g_trayIconsCustom != useCustom || g_trayIconsMonochrome != useMonochrome || (useMonochrome && g_trayIconsTint != tint)) {
        g_trayIcons.clear();
        g_trayIconsCustom = useCustom;
        g_trayIconsMonochrome = useMonochrome;
        g_trayIconsTint = tint;
    }
    if (const auto it = g_trayIcons.constFind(status); it != g_trayIcons.cend()) return it.value();

    if (useMonochrome) {
        const QIcon icon = loadMonochromeIcon(statusName(status), tint);
        g_trayIcons.insert(status, icon);
        return icon;
    }

    // A custom set without Connecting.png keeps its own Off icon rather than mixing in the bundled one.
    const QString customFallback = status == TrayIconStatus::Connecting ? statusName(TrayIconStatus::None) : QString();
    const QIcon icon = loadNamedIcon(statusName(status), useCustom, customFallback);
    g_trayIcons.insert(status, icon);
    return icon;
}

QIcon Icon::GetTaskbarIcon(TrayIconStatus status) {
    const auto &settings = Configs::dataManager->settingsRepo;
    // The bundled icon only: a custom PNG has no room for the padding macOS adds in the dock.
    if (settings->use_custom_icons && !settings->follow_status_in_taskbar) {
        return QIcon(QStringLiteral(":/Throne/Throne.png"));
    }
    // Keep window/dock icons full-color when monochrome tray icons are enabled.
    if (!settings->use_custom_icons && settings->monochrome_tray_icon) {
        return loadNamedIcon(statusName(status), false);
    }
    return GetTrayIcon(status);
}
