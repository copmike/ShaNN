#include <csignal>
#include <cstdio>
#include <memory>

#include <QApplication>
#include <QDeadlineTimer>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QUrl>
#include <QTranslator>
#include <QMessageBox>
#include <QLocalSocket>
#include <QLocalServer>
#include <QThread>
#include <QDateTime>


#include "include/global/Configs.hpp"
#include "include/global/Logger.hpp"
#include "include/global/Notice.hpp"

#include "include/engine/EngineHost.h"
#include "include/engine/app/Bootstrap.h"
#include "include/engine/app/ConfigDump.h"
#include "include/engine/app/DataDirLock.h"
#include "include/engine/app/ExitCodes.h"
#include "include/engine/app/InstanceServer.h"
#include "include/sys/Process.hpp"
#include "include/ui/app/GuiStartup.h"
#include "include/ui/mainwindow.h"
#include "include/stats/traffic/TrafficStatsManager.hpp"
#include "include/api/RPC.h"
#include "NkrVersion.h"

#ifdef Q_OS_LINUX
#include <include/sys/linux/coreDump.h>
#include <qfontdatabase.h>
#endif
#ifdef Q_OS_UNIX
#include <QSocketNotifier>
#include <cerrno>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#endif

void signal_handler(int signum) {
    Q_UNUSED(signum)
    // The running teardown quits on its own; re-entering it from one of its nested loops would deadlock on mu_exit.
    if (Engine::Bootstrap::ExitInProgress()) return;
    if (auto *h = Engine::host()) h->shutdown();
    QCoreApplication::quit();
}

int main(int argc, char* argv[]) {
    for (int i = 1; i < argc; ++i) {
        if (argv[i] == nullptr) continue;
        if (std::strcmp(argv[i], "--version") == 0 || std::strcmp(argv[i], "-version") == 0) {
            std::printf("ShaNN %s\n", NKR_VERSION);
            return 0;
        }
        if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0 || std::strcmp(argv[i], "-help") == 0) {
            std::printf(
                "ShaNN %s\n"
                "Usage: shann [options] [throne://... | file]\n\n"
                "Quick switcher & remote actions (sent to running instance without raising main window):\n"
                "  --profiles              Toggle profile selection popup\n"
                "  --routing               Toggle routing profile popup\n"
                "  --mode                  Toggle connection mode popup (System proxy / Tun / Proxy only)\n"
                "  --toggle-system-proxy   Toggle System proxy\n"
                "  --toggle-tun            Toggle Tun mode\n"
                "  --toggle-connection     Start or stop the active profile\n\n"
                "Startup options:\n"
                "  -tray                   Start minimized to tray\n"
                "  -appdata [dir]          Use application config directory (or custom dir)\n"
                "  -debug                  Enable debug logging\n"
                "  --version               Print version and exit\n"
                "  -h, --help              Print this help and exit\n",
                NKR_VERSION);
            return 0;
        }
    }

    Logging::InstallQtMessageHandler();

    auto launch = Engine::Bootstrap::PreScan(argc, argv);
    if (launch.mode == Engine::Bootstrap::Mode::DumpConfigs) return Engine::RunConfigDump(argc, argv);

#ifdef Q_OS_LINUX
    enable_core_dumps();
#endif

    QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication::setQuitOnLastWindowClosed(false);
    QApplication a(argc, argv);
    QGuiApplication::setDesktopFileName(QStringLiteral("shann"));

    SetNoticeSink([](const Notice &n) { ShowPassiveWarning(n.title, n.text); });
    Engine::Bootstrap::SetSoftwareNames();

    GuiStartup::LoadEmojiFont();

    QStringList arguments = QApplication::arguments();
    const Engine::Bootstrap::RelaunchParent relaunchParent(arguments);
    // Must run before the working directory moves below: argument paths may be relative to it.
    const QString launchDeeplink = Deeplink_ExtractFromArgs(arguments);
    const QStringList launchFiles = LaunchFiles_ExtractFromArgs(arguments, QDir::current());
    const QStringList launchActions = LaunchActions_ExtractFromArgs(arguments);

    QDir::setCurrent(QApplication::applicationDirPath());

    const auto dataDir = Engine::Bootstrap::ResolveDataDir(arguments, QDir(QCoreApplication::applicationDirPath()));
    const QDir &wd = dataDir.wd;
    Configs::SetBasePath(wd.absolutePath());

    const auto serverName = Engine::Bootstrap::InstanceServerName(wd);
    qDebug() << "server name: " << serverName;
    QStringList launchPayload;
    if (!launchDeeplink.isEmpty()) launchPayload << launchDeeplink;
    for (const auto &file : launchFiles) launchPayload << QUrl::fromLocalFile(file).toString();
    launchPayload << launchActions;

    // Before the temp wipe and initDB: the owner of the lock owns the data dir.
    Engine::DataDirLock dataDirLock;
    const auto claim = Engine::Bootstrap::ClaimDataDir(dataDirLock, dataDir, serverName, "gui", launchPayload, relaunchParent);
    if (claim.outcome == Engine::Bootstrap::ClaimOutcome::HandedOff) return 0;
    if (claim.outcome == Engine::Bootstrap::ClaimOutcome::HeldByOther) {
        const auto pid = claim.ownerPid;
        // An autostart must not leave a box behind.
        if (!arguments.contains("-tray")) {
            const QString who = pid > 0 ? QObject::tr("Another ShaNN instance (PID %1)").arg(pid) : QObject::tr("Another ShaNN instance");
            QMessageBox::warning(nullptr, "ShaNN", QObject::tr("%1 is using this data directory:\n%2").arg(who, QDir::toNativeSeparators(wd.absolutePath())));
        }
        return 0;
    }

    // Listening before initDB lets a second launch hand off while migrations run; its payload waits in the pending buffers.
    Engine::InstanceServer server(serverName, QLocalServer::WorldAccessOption);
    if (!server.listen()) {
        // Logging::Init has not run yet, so the file log never sees this.
        const QString error = QString("Failed to start the instance server %1: %2").arg(serverName, server.errorString());
        std::fputs(qPrintable(error + '\n'), stderr);
        Engine::Bootstrap::WarnDroppedPayload(launchPayload);
        QMessageBox::critical(nullptr, "ShaNN", error);
        return 1;
    }
    // Not before this point: until the data dir is ours there is nothing to tear down, and the default action ends the waits above.
#ifdef Q_OS_UNIX
    Engine::Bootstrap::InstallTerminationHandlers(signal_handler);
#endif
    server.setHandlers(GuiStartup::HandleLaunchLine, [](QLocalSocket *, const QStringList &lines) {
        if (GuiStartup::ShouldRaiseOnLaunch(lines)) {
            MW_dialog_message(MwMessage::Raise, {});
        }
    });
    server.installQuitCleanup();

    try {
        Engine::Bootstrap::OpenDataDir(dataDir, arguments);
    } catch (const std::exception &e) {
        const QString error = Engine::Bootstrap::DescribeDatabaseFailure(dataDir, e).text;
        std::fputs(qPrintable(error + '\n'), stderr);
        QMessageBox::critical(nullptr, "ShaNN", error);
        return 1;
    }
    Engine::Bootstrap::PrepareRuntime();

    LogThread = new QThread;
    LogThread->start();

    GuiStartup::SetupIconTheme();

    if (Configs::dataManager->settingsRepo->start_minimal) Configs::dataManager->settingsRepo->flag_tray = true;
    // Launching straight into a quick switcher or toggle action keeps the main window in the tray.
    if (!launchActions.isEmpty() && launchDeeplink.isEmpty() && launchFiles.isEmpty()) {
        Configs::dataManager->settingsRepo->flag_tray = true;
    }
    // Without a tray icon a hidden window has no way back, so autostart's -tray is dropped too.
    if (Configs::dataManager->settingsRepo->disable_tray) Configs::dataManager->settingsRepo->flag_tray = false;

    GuiStartup::LoadTranslator();

    // Must follow the single-instance check: opening the log earlier moves the running instance's file away and fakes a crash marker.
    Engine::Bootstrap::StartLogging(dataDir);

    API::defaultClient = new API::Client();

    Configs_sys::SetIsolatedChildren(true);
    Engine::EngineHost::create();
    auto *window = UI_InitMainWindow();
    Engine::host()->init(window, window);

    Configs::dataManager->RunDeferredMaintenance();

    if (Logging::PreviousSessionCrashed()) {
        MW_show_log(QObject::tr("[Warn] ShaNN did not shut down cleanly last time. "
                                "Diagnostics were saved to: %1").arg(Logging::LogDir()));
    }

    // The Flush calls replay whatever arrived before the window existed.
    if (!launchDeeplink.isEmpty()) Deeplink_Submit(launchDeeplink);
    Deeplink_FlushPending();
    LaunchFiles_Submit(launchFiles);
    LaunchFiles_FlushPending();
    for (const auto &action : launchActions) LaunchActions_Submit(action);
    LaunchActions_FlushPending();

#ifdef Q_OS_UNIX
    // Only right before exec(): a nested loop ahead of it would consume the signal while quit() is still a no-op.
    Engine::Bootstrap::ArmTerminationHandlers([] { signal_handler(0); });
#endif
    return QApplication::exec();
}
