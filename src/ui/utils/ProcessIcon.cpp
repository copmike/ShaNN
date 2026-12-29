#include "include/ui/utils/ProcessIcon.h"

#include <QFileIconProvider>
#include <QFileInfo>
#include <QHash>

namespace {
    // Never destroyed: icons must not outlive the application object at exit.
    QFileIconProvider &processIconProvider() {
        static auto *provider = new QFileIconProvider;
        return *provider;
    }

    QIcon genericProgramIcon() {
        const QString executable = QStringLiteral("application-x-executable");
        if (QIcon::hasThemeIcon(executable)) return QIcon::fromTheme(executable);
        return processIconProvider().icon(QAbstractFileIconProvider::File);
    }

    QIcon lookupProgramIcon(const QString &path) {
        if (path.isEmpty()) return {};
        // Binaries carry no icon here, and icon themes usually name an app's icon after its binary.
        const QString name = QFileInfo(path).fileName();
        for (const QString &candidate : {name, name.toLower()}) {
            if (QIcon::hasThemeIcon(candidate)) return QIcon::fromTheme(candidate);
        }
        return {};
    }
} // namespace

QIcon ProcessIcon::ForPath(const QString &path) {
    static auto *cache = new QHash<QString, QIcon>;
    if (const auto cached = cache->constFind(path); cached != cache->cend()) return *cached;
    QIcon icon = lookupProgramIcon(path);
    if (icon.isNull()) {
        static const auto *generic = new QIcon(genericProgramIcon());
        icon = *generic;
    }
    cache->insert(path, icon);
    return icon;
}

void ProcessIcon::DropCachedPixmaps() {
}
