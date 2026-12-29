#include "include/global/DeviceDetailsHelper.hpp"

#include "include/global/Logger.hpp"

#include <QString>
#include <QSysInfo>
#include <QFile>
#include <QDir>
#include <QMutex>
#include <QSaveFile>
#include <QUuid>
#include <vector>   
#include <string>

namespace {
    QMutex g_deviceDetailsStoreMutex;
    QString g_deviceDetailsStoreDir;

    QString deviceDetailsStoreDir() {
        QMutexLocker locker(&g_deviceDetailsStoreMutex);
        return g_deviceDetailsStoreDir;
    }

    // The machine-id format: 32 hex digits ("uninitialized" and an empty file fail).
    bool deviceDetailsIsMachineId(const QString &id) {
        if (id.size() != 32) return false;
        for (const QChar c : id) {
            const char16_t u = c.unicode();
            if (!((u >= u'0' && u <= u'9') || (u >= u'a' && u <= u'f') || (u >= u'A' && u <= u'F'))) return false;
        }
        return true;
    }

    // Unix without a usable machine-id: a generated ID kept in <configDir>/hwid, so the x-hwid header stays the same across runs.
    QString deviceDetailsPersistedId() {
        const QString dir = deviceDetailsStoreDir();
        if (dir.isEmpty()) return {};
        const QString path = QDir(dir).absoluteFilePath(QStringLiteral("hwid"));
        QFile existing(path);
        if (existing.open(QIODevice::ReadOnly)) {
            const QString id = QString::fromLatin1(existing.read(256)).trimmed();
            if (deviceDetailsIsMachineId(id)) return id;
        }
        const QString id = QUuid::createUuid().toString(QUuid::Id128);
        QSaveFile file(path);
        if (file.open(QIODevice::WriteOnly)) {
            file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
            file.write(id.toLatin1() + '\n');
            if (file.commit()) {
                LOG_INFO(QStringLiteral("no usable /etc/machine-id; generated a device ID in %1").arg(path));
                return id;
            }
        }
        // A per-run ID would count as a new device on every launch; sending none is the lesser harm.
        LOG_WARN(QStringLiteral("no usable /etc/machine-id, and %1 cannot be written (%2); subscriptions are fetched without a device ID")
                     .arg(path, file.errorString()));
        return {};
    }

#ifdef Q_OS_LINUX
    QString deviceDetailsMachineId(const QString &path) {
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) return {};
        const QString id = QString::fromUtf8(file.read(256)).trimmed();
        return deviceDetailsIsMachineId(id) ? id : QString();
    }
#endif
} // namespace

void SetDeviceIdStore(const QString &configDir) {
    QMutexLocker locker(&g_deviceDetailsStoreMutex);
    g_deviceDetailsStoreDir = configDir;
}

DeviceDetails GetDeviceDetails() {
    static const DeviceDetails details = []() {
        DeviceDetails d;

    #ifdef Q_OS_LINUX
        QString mid = deviceDetailsMachineId(QStringLiteral("/etc/machine-id"));
        if (mid.isEmpty()) mid = deviceDetailsMachineId(QStringLiteral("/var/lib/dbus/machine-id"));
        if (mid.isEmpty()) mid = deviceDetailsPersistedId();
        d.hwid = mid;
        d.os = QStringLiteral("Linux");
        d.osVersion = QSysInfo::kernelVersion();
        d.model = QSysInfo::prettyProductName();
    #else
        d.hwid = QSysInfo::machineUniqueId();
        if (d.hwid.isEmpty()) d.hwid = deviceDetailsPersistedId();
        d.os = QSysInfo::productType();
        d.osVersion = QSysInfo::productVersion();
        d.model = QSysInfo::prettyProductName();
    #endif
        return d;
    }();
    return details;
}
