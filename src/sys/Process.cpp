#include "include/sys/Process.hpp"
#include "include/global/Configs.hpp"
#include "include/sys/KillSwitch.hpp"

#ifdef Q_OS_UNIX
#include <signal.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace Configs_sys {
    namespace {
        std::atomic<bool> g_processIsolateChildren{false};
        constexpr const char *kManagerVars[] = {
            "NOTIFY_SOCKET", "WATCHDOG_USEC", "WATCHDOG_PID", "LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "CREDENTIALS_DIRECTORY",
        };
        // The only THRONE_* variables the core reads (core/main.go, core/internal/guard).
        constexpr const char *kCoreVars[] = {"THRONE_CORE_SOCKET", "THRONE_CORE_DEBUG", "THRONE_GUARD"};

        bool isCoreEnvVar(const QString &name) {
            for (const char *kept : kCoreVars) {
                if (name.compare(QLatin1String(kept), Qt::CaseSensitive) == 0) return true;
            }
            return false;
        }
    }

    QProcessEnvironment ChildEnvironment(QProcessEnvironment env) {
        for (const char *name : kManagerVars) env.remove(QString::fromLatin1(name));
        for (const auto &name : env.keys()) {
            if (name.startsWith(QLatin1String("THRONE_"), Qt::CaseSensitive) && !isCoreEnvVar(name)) env.remove(name);
        }
        return env;
    }

    void SetIsolatedChildren(bool enabled) { g_processIsolateChildren.store(enabled); }

    void IsolateChild(QProcess *process) {
#ifdef Q_OS_UNIX
        // Runs in the child between fork and exec: async-signal-safe calls only.
        if (g_processIsolateChildren.load()) process->setChildProcessModifier([] { ::setpgid(0, 0); });
#else
        Q_UNUSED(process);
#endif
    }

    void KillChildGroup(QProcess *process) {
#ifdef Q_OS_UNIX
        const auto pid = static_cast<pid_t>(process->processId());
        // A group id is not reused while any member lives; ESRCH (setpgid not run yet, or all gone) is harmless.
        if (g_processIsolateChildren.load() && pid > 0) ::kill(-pid, SIGKILL);
#else
        Q_UNUSED(process);
#endif
    }

    CoreProcess::~CoreProcess() {
    }

    void CoreProcess::Kill(int waitMs) {
        KillChildGroup(this);
        kill();
        waitForFinished(waitMs);
    }

    CoreProcess::CoreProcess(const QString &core_path, const QString &socketName, bool debugMode)
        : m_socketName(socketName), m_debugMode(debugMode) {
        program = core_path;
    }

    void CoreProcess::Start() {
        if (started) return;
        started = true;
        ++generation;
        failed_to_start = false;

        auto env = ChildEnvironment();
        env.insert("THRONE_CORE_SOCKET", m_socketName);
        // Turns an unrecovered Go panic into a real abort, so all goroutine stacks are dumped.
        env.insert("GOTRACEBACK", "crash");
        if (m_debugMode) env.insert("THRONE_CORE_DEBUG", "1");
        // Points Xray's asset loader at our writable config dir, so a geoip.dat/geosite.dat downloaded later is found with no core restart.
        env.insert("XRAY_LOCATION_ASSET", Configs::GetBasePath());
        // Never inherited: only guard_identity decides, or an identity exit would repeat with the flag already handled.
        env.remove("THRONE_GUARD");
        guard_identity = Configs::dataManager->settingsRepo->kill_switch && !Sys::KillSwitch::instance()->identityUnsupported();
        if (guard_identity) env.insert("THRONE_GUARD", "1");
        setProcessEnvironment(env);
        IsolateChild(this);
        start(program, {});
    }

    void CoreProcess::Restart() {
        restarting = true;
        KillChildGroup(this);
        kill();
        waitForFinished(500);
        started = false;
        Start();
        restarting = false;
    }

} // namespace Configs_sys
