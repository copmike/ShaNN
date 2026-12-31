#include "include/engine/app/InstanceServer.h"

#include <memory>

#include <QByteArray>
#include <QCoreApplication>
#include <QDebug>
#include <QLocalSocket>

#include "include/global/Logger.hpp"

namespace Engine {
    InstanceServer::InstanceServer(const QString &name, QLocalServer::SocketOptions options)
        : m_name(name), m_server(QCoreApplication::instance()) {
        m_server.setSocketOptions(options);
    }

    bool InstanceServer::listen() {
        return m_server.listen(m_name);
    }

    void InstanceServer::close() {
        m_server.close();
    }

    QString InstanceServer::errorString() const {
        return m_server.errorString();
    }

    void InstanceServer::setHandlers(LineHandler onLine, CompleteHandler onComplete) {
        QObject::connect(&m_server, &QLocalServer::newConnection, QCoreApplication::instance(),
                         [this, onLine = std::move(onLine), onComplete = std::move(onComplete)] {
            auto s = m_server.nextPendingConnection();
            qDebug() << "Another instance tried to wake us up on " << m_name << s;
            // One url or action per line; guard against QLocalSocket emitting disconnected() synchronously inside readAll().
            auto pending = std::make_shared<QByteArray>();
            auto lines = std::make_shared<QStringList>();
            auto peerClosed = std::make_shared<bool>(false);
            auto completed = std::make_shared<bool>(false);
            auto reading = std::make_shared<bool>(false);
            auto emitLine = [s, lines, onLine](const QString &line) {
                if (line.isEmpty()) return;
                lines->append(line);
                if (onLine) onLine(s, line);
            };
            auto drain = [s, pending, lines, peerClosed, completed, reading, emitLine, onComplete]() {
                if (*reading) return;
                *reading = true;
                while (true) {
                    const QByteArray chunk = s->readAll();
                    if (!chunk.isEmpty()) pending->append(chunk);
                    while (true) {
                        const auto at = pending->indexOf('\n');
                        if (at < 0) break;
                        emitLine(QString::fromUtf8(pending->first(at)).trimmed());
                        pending->remove(0, at + 1);
                    }
                    if (s->bytesAvailable() == 0) break;
                }
                *reading = false;
                if ((*peerClosed || s->state() == QLocalSocket::UnconnectedState) && !*completed) {
                    *completed = true;
                    emitLine(QString::fromUtf8(*pending).trimmed());
                    pending->clear();
                    if (onComplete) onComplete(s, *lines);
                }
            };
            QObject::connect(s, &QLocalSocket::readyRead, s, [drain] { drain(); });
            QObject::connect(s, &QLocalSocket::disconnected, s, [peerClosed, drain] {
                *peerClosed = true;
                drain();
            });
            QObject::connect(s, &QLocalSocket::disconnected, s, &QLocalSocket::deleteLater);
            drain();
            if (s->state() == QLocalSocket::UnconnectedState) {
                *peerClosed = true;
                drain();
                s->deleteLater();
            }
        });
    }

    void InstanceServer::installQuitCleanup() {
        QObject::connect(QCoreApplication::instance(), &QCoreApplication::aboutToQuit, &m_server, [this]
        {
            m_server.close();
            QLocalServer::removeServer(m_name);
            // Every quit path lands here; missing it is reported as a crash next start.
            Logging::Shutdown();
        });
    }

    // Framing is one url per line, so paths go over as file:// urls: a newline in a name would break it.
    bool InstanceServer::HandOff(const QString &serverName, const QStringList &payload) {
        QLocalSocket socket;
        socket.connectToServer(serverName);
        if (!socket.waitForConnected(250)) return false;
        qDebug() << "Another instance answered on" << serverName;
        if (!payload.isEmpty()) {
            socket.write((payload.join('\n') + '\n').toUtf8());
            socket.flush();
            socket.waitForBytesWritten(250);
        }
        socket.disconnectFromServer();
        return true;
    }
} // namespace Engine
