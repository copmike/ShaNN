#pragma once

#include <functional>

#include <QLocalServer>
#include <QString>
#include <QStringList>

class QLocalSocket;

namespace Engine {
    // The single-instance socket: a later launch hands over its payload, one url per line.
    class InstanceServer {
    public:
        using LineHandler = std::function<void(QLocalSocket *socket, const QString &line)>;
        using CompleteHandler = std::function<void(QLocalSocket *socket, const QStringList &lines)>;

        // Declare it after the app object: the server's parent is the app.
        InstanceServer(const QString &name, QLocalServer::SocketOptions options);

        InstanceServer(const InstanceServer &) = delete;
        InstanceServer &operator=(const InstanceServer &) = delete;

        bool listen();

        void close();

        [[nodiscard]] QString errorString() const;

        [[nodiscard]] const QString &name() const { return m_name; }

        // onComplete runs once the peer disconnects and every non-empty payload line has been delivered to onLine.
        void setHandlers(LineHandler onLine, CompleteHandler onComplete);

        // aboutToQuit: stop listening, remove the socket, Logging::Shutdown. Connect it before anything else hooks aboutToQuit.
        void installQuitCleanup();

        // Client side; false when nothing answered within 250 ms.
        static bool HandOff(const QString &serverName, const QStringList &payload);

    private:
        QString m_name;
        QLocalServer m_server;
    };
} // namespace Engine
