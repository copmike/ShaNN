#include "include/ui/app/GuiStartup.h"

#include <QApplication>
#include <QDeadlineTimer>
#include <QDir>
#include <QFileInfo>
#include <QFontDatabase>
#include <QIcon>
#include <QLocale>
#include <QLocalSocket>
#include <QTranslator>
#include <QUrl>

#include "include/engine/app/InstanceServer.h"
#include "include/global/Configs.hpp"
#include "include/global/Logger.hpp"
#include "include/global/Notice.hpp"

namespace {
    QTranslator *guiStartupTranslator = nullptr;

    void guiStartupLoadTranslate(const QString &locale) {
        // Throne ships no qtbase_*.qm, so Qt's own button and context menu texts are translated through these keys.
        QT_TRANSLATE_NOOP("QPlatformTheme", "OK");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Save");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Save All");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Open");
        QT_TRANSLATE_NOOP("QPlatformTheme", "&Yes");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Yes to &All");
        QT_TRANSLATE_NOOP("QPlatformTheme", "&No");
        QT_TRANSLATE_NOOP("QPlatformTheme", "N&o to All");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Abort");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Retry");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Ignore");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Close");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Cancel");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Discard");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Help");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Apply");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Reset");
        QT_TRANSLATE_NOOP("QPlatformTheme", "Restore Defaults");
        QT_TRANSLATE_NOOP("QGnomeTheme", "&OK");
        QT_TRANSLATE_NOOP("QGnomeTheme", "&Save");
        QT_TRANSLATE_NOOP("QGnomeTheme", "&Cancel");
        QT_TRANSLATE_NOOP("QGnomeTheme", "&Close");
        QT_TRANSLATE_NOOP("QGnomeTheme", "Close without Saving");
        QT_TRANSLATE_NOOP("QWidgetTextControl", "&Undo");
        QT_TRANSLATE_NOOP("QWidgetTextControl", "&Redo");
        QT_TRANSLATE_NOOP("QWidgetTextControl", "Cu&t");
        QT_TRANSLATE_NOOP("QWidgetTextControl", "&Copy");
        QT_TRANSLATE_NOOP("QWidgetTextControl", "Copy &Link Location");
        QT_TRANSLATE_NOOP("QWidgetTextControl", "&Paste");
        QT_TRANSLATE_NOOP("QWidgetTextControl", "Delete");
        QT_TRANSLATE_NOOP("QWidgetTextControl", "Select All");
        QT_TRANSLATE_NOOP("QLineEdit", "&Undo");
        QT_TRANSLATE_NOOP("QLineEdit", "&Redo");
        QT_TRANSLATE_NOOP("QLineEdit", "Cu&t");
        QT_TRANSLATE_NOOP("QLineEdit", "&Copy");
        QT_TRANSLATE_NOOP("QLineEdit", "&Paste");
        QT_TRANSLATE_NOOP("QLineEdit", "Delete");
        QT_TRANSLATE_NOOP("QLineEdit", "Select All");
        QT_TRANSLATE_NOOP("QKeySequenceEdit", "Press shortcut");
        QT_TRANSLATE_NOOP("QKeySequenceEdit", "%1, ...");
        QT_TRANSLATE_NOOP("QAbstractSpinBox", "&Select All");
        QT_TRANSLATE_NOOP("QAbstractSpinBox", "&Step up");
        QT_TRANSLATE_NOOP("QAbstractSpinBox", "Step &down");
        QT_TRANSLATE_NOOP("QScrollBar", "Scroll here");
        QT_TRANSLATE_NOOP("QScrollBar", "Left edge");
        QT_TRANSLATE_NOOP("QScrollBar", "Top");
        QT_TRANSLATE_NOOP("QScrollBar", "Right edge");
        QT_TRANSLATE_NOOP("QScrollBar", "Bottom");
        QT_TRANSLATE_NOOP("QScrollBar", "Page left");
        QT_TRANSLATE_NOOP("QScrollBar", "Page up");
        QT_TRANSLATE_NOOP("QScrollBar", "Page right");
        QT_TRANSLATE_NOOP("QScrollBar", "Page down");
        QT_TRANSLATE_NOOP("QScrollBar", "Scroll left");
        QT_TRANSLATE_NOOP("QScrollBar", "Scroll up");
        QT_TRANSLATE_NOOP("QScrollBar", "Scroll right");
        QT_TRANSLATE_NOOP("QScrollBar", "Scroll down");
        if (guiStartupTranslator != nullptr) {
            guiStartupTranslator->deleteLater();
        }
        guiStartupTranslator = new QTranslator;
        const QString diskPath = QCoreApplication::applicationDirPath()+"/translations/" + locale + ".qm";
        const QString qrcPath = ":/translations/" + locale + ".qm";
        bool loadOK=false;
        if (QFileInfo::exists(diskPath)) {
            loadOK = guiStartupTranslator->load(diskPath);
        }
        if (!loadOK) {
            loadOK = guiStartupTranslator->load(qrcPath);
        }
        if (loadOK) {
            QCoreApplication::installTranslator(guiStartupTranslator);
        }
    }
} // namespace

namespace GuiStartup {
    void LoadEmojiFont() {
#if QT_VERSION >= QT_VERSION_CHECK(6,9,0)
        int fontId = QFontDatabase::addApplicationFont(":/font/notoEmoji");
        if (fontId >= 0)
        {
            QStringList fontFamilies = QFontDatabase::applicationFontFamilies(fontId);
            QFontDatabase::setApplicationEmojiFontFamilies(fontFamilies);
        } else
        {
            qDebug() << "could not load emoji font!";
        }
#endif
    }

    void HandleLaunchLine([[maybe_unused]] QLocalSocket *socket, const QString &line) {
        if (line.startsWith(QLatin1String(kLaunchActionPrefix))) {
            LaunchActions_Submit(line);
        } else if (line.startsWith("throne://")) {
            Deeplink_Submit(line);
        } else if (line.startsWith("file://")) {
            LaunchFiles_Submit({QUrl(line).toLocalFile()});
        }
    }

    bool ShouldRaiseOnLaunch(const QStringList &lines) {
        if (lines.isEmpty()) return true;
        const QLatin1String prefix(kLaunchActionPrefix);
        for (const auto &line : lines) {
            if (!line.startsWith(prefix)) return true;
        }
        return false;
    }

    void SetupIconTheme() {
        QIcon::setFallbackSearchPaths(QStringList{
            ":/icon",
        });

        if (QIcon::themeName().isEmpty()) {
            QIcon::setThemeName("breeze");
        }
    }

    QString TranslationLocale() {
        switch (Configs::dataManager->settingsRepo->language) {
            case 1:
                return {};
            case 2:
                return "zh_CN";
            case 3:
                return "fa_IR";
            case 4:
                return "ru_RU";
            case 5:
                return "ar_SA";
            default:
                break;
        }
        // One variant per language is shipped, so zh_SG, ru_KZ or fa_AF match by language, not by name (#2212).
        // Windows reports no script, so Chinese takes the one its territory implies; Traditional stays English.
        const QLocale system = QLocale::system();
        switch (system.language()) {
            case QLocale::Chinese:
                return QLocale(system.language(), system.script(), system.territory()).script() == QLocale::SimplifiedHanScript
                           ? "zh_CN" : QString();
            case QLocale::Persian:
                return "fa_IR";
            case QLocale::Russian:
                return "ru_RU";
            case QLocale::Arabic:
                return "ar_SA";
            default:
                return {};
        }
    }

    void LoadTranslator() {
        const QString translation = TranslationLocale();
        // Following the system keeps its regional formats even when the shipped translation is another variant.
        QLocale::setDefault(Configs::dataManager->settingsRepo->language == 0 ? QLocale(QLocale::system().name()) : QLocale(translation));
        QGuiApplication::tr("QT_LAYOUT_DIRECTION");
        guiStartupLoadTranslate(translation);
    }
} // namespace GuiStartup
