#pragma once

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>

namespace libcore { struct ServiceTestResult; }   // struct in the generated libcore.pb.h

namespace Engine::ServiceChecks {
    struct Category {
        QString id;
        QString name;
        QString icon;
    };

    struct Check {
        QString id;
        QString name;
        QString category;
    };

    struct Definitions {
        // ServiceTestRequest.checks; empty runs the core's embedded copy.
        QByteArray text;
        // Both in definition order.
        QList<Category> categories;
        QList<Check> checks;
        // Set when the core could not describe any definitions; nothing can run then.
        QString error;
    };

    // Blocking, never on the UI thread. When remote updates are enabled, refreshes the downloaded copy at most once a day
    // for the configured URL; for the default URL picks it only when its revision is newer than the embedded copy, and for
    // a custom URL accepts any valid v1 copy.
    Definitions Prepare();

    // Blocking, never on the UI thread. What Prepare() would pick, without refreshing.
    Definitions Current();

    // The check ids in definition order, minus the ones turned off in the settings.
    QStringList Enabled(const Definitions &definitions);

    // The profiles.service_checks document for one profile's result.
    QString ResultJson(const libcore::ServiceTestResult &result, const QList<Category> &categories, qint64 checkedAt);
} // namespace Engine::ServiceChecks
