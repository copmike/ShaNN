#pragma once

#include <QString>
#include <QStringList>

class QApplication;
class QLocalSocket;

namespace Engine {
    class InstanceServer;
}

// The window-only half of startup, called from main() in order.
namespace GuiStartup {
    void LoadEmojiFont();

    void HandleLaunchLine(QLocalSocket *socket, const QString &line);

    bool ShouldRaiseOnLaunch(const QStringList &lines);

    void SetupIconTheme();

    // The shipped translation the language setting resolves to ("zh_CN", "fa_IR", "ru_RU", "ar_SA"), or empty for English.
    QString TranslationLocale();

    void LoadTranslator();
} // namespace GuiStartup
