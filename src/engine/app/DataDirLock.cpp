#include "include/engine/app/DataDirLock.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QStringList>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Engine {
    namespace {
        constexpr qint64 MAX_OWNER_RECORD = 4096;

        QByteArray OwnerRecord(const QString &mode) {
            return QJsonDocument(QJsonObject{
                {"mode", mode},
                {"pid", QCoreApplication::applicationPid()},
                {"started", QDateTime::currentSecsSinceEpoch()},
            }).toJson(QJsonDocument::Compact);
        }

        QJsonObject ParseOwnerRecord(const QByteArray &data) {
            const auto doc = QJsonDocument::fromJson(data.trimmed());
            return doc.isObject() ? doc.object() : QJsonObject{};
        }
    } // namespace

    QString DataDirLock::LockPath(const QString &configDir) {
        return QDir(configDir).absoluteFilePath(".lock");
    }

    DataDirLock::~DataDirLock() {
        release();
    }

    bool DataDirLock::isHeld() const {
        return fd >= 0;
    }

    DataDirLock::Result DataDirLock::tryAcquire(const QString &configDir, const QString &mode) {
        release();
        error.clear();
        const QString path = LockPath(configDir);
        const QByteArray record = OwnerRecord(mode);
        const QByteArray nativePath = QFile::encodeName(path);
        // Whoever owns the data dir could aim the truncate below at another file through a link; O_NONBLOCK keeps a FIFO from hanging.
        const int f = ::open(nativePath.constData(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
        if (f < 0) {
            const int code = errno;
            error = QString("could not open %1: %2")
                        .arg(path, code == ELOOP ? QStringLiteral("it is a symbolic link") : QString::fromLocal8Bit(std::strerror(code)));
            return Result::Failed;
        }
        struct stat st{};
        if (::fstat(f, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
            ::close(f);
            error = QString("could not open %1: it is not a regular file with a single link").arg(path);
            return Result::Failed;
        }
        if (::flock(f, LOCK_EX | LOCK_NB) != 0) {
            const int code = errno;
            ::close(f);
            if (code == EWOULDBLOCK) return Result::Busy;
            error = QString("could not lock %1: %2").arg(path, QString::fromLocal8Bit(std::strerror(code)));
            return Result::Failed;
        }
        fd = f;
        if (::ftruncate(f, 0) != 0) {
            error = QString("could not truncate %1: %2").arg(path, QString::fromLocal8Bit(std::strerror(errno)));
            return Result::Acquired;
        }
        qint64 offset = 0;
        while (offset < record.size()) {
            const auto n = ::pwrite(f, record.constData() + offset, static_cast<size_t>(record.size() - offset), static_cast<off_t>(offset));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                error = QString("could not write the owner record to %1: %2").arg(path, QString::fromLocal8Bit(std::strerror(errno)));
                break;
            }
            offset += n;
        }
        return Result::Acquired;
    }

    void DataDirLock::release() {
        if (fd < 0) return;
        ::flock(fd, LOCK_UN);
        ::close(fd);
        fd = -1;
    }

    QJsonObject DataDirLock::ReadOwner(const QString &configDir) {
        const QString path = LockPath(configDir);
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly)) return {};
        return ParseOwnerRecord(file.read(MAX_OWNER_RECORD));
    }

    QString DataDirLock::DescribeOwner(const QJsonObject &owner) {
        const QString mode = owner.value("mode").toString();
        const qint64 pid = owner.value("pid").toInteger();
        const qint64 started = owner.value("started").toInteger();
        QStringList details;
        if (pid > 0) details << QString("PID %1").arg(pid);
        if (started > 0) details << "since " + QDateTime::fromSecsSinceEpoch(started).toString("yyyy-MM-dd HH:mm:ss");
        QString text = mode.isEmpty() ? QStringLiteral("another Throne") : mode;
        if (!details.isEmpty()) text += " (" + details.join(", ") + ")";
        return text;
    }
} // namespace Engine
