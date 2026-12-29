#include "include/database/SettingsRepo.h"
#include "NkrVersion.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>

#include "include/database/SettingsSchema.h"

namespace Configs {
    SettingsRepo::SettingsRepo(Database& database) : db(database) {
        url_scheme_auto_register = UrlScheme_AutoRegisterByDefault();
        createTables();
        loadAllSettings();
        saveAllSettings();
    }

    void SettingsRepo::createTables() const {
        db.execThrow(R"(
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        )");
    }

    void SettingsRepo::loadAllSettings() {
        const auto query = db.queryThrow("SELECT key, value FROM settings");
        while (query->executeStep()) {
            const QString key = QString::fromStdString(query->getColumn(0).getText());
            std::string raw = query->getColumn(1).getText();
            const QString str = QString::fromStdString(raw);
            stored[key] = std::move(raw);
            if (const auto *entry = SettingsSchema::Find(key)) SettingsSchema::Parse(*this, *entry, str);
        }
    }

    std::vector<std::pair<QString, std::string>> SettingsRepo::serializeAll() const {
        std::vector<std::pair<QString, std::string>> keyValues;
        keyValues.reserve(SettingsSchema::Keys().size());
        for (const auto& key : SettingsSchema::Keys()) keyValues.emplace_back(key.name, SettingsSchema::Serialize(*this, key));
        return keyValues;
    }

    QStringList SettingsRepo::saveAllSettings() {
        std::lock_guard lock(saveMutex);
        QStringList changedKeys;
        std::vector<std::pair<std::string, std::string>> writes;
        for (auto& [key, value] : serializeAll()) {
            const auto it = stored.constFind(key);
            const bool changed = it == stored.cend() || *it != value;
            if (!changed && !unsaved.contains(key)) continue;
            if (changed) changedKeys << key;
            writes.emplace_back(key.toStdString(), value);
            stored[key] = std::move(value);
        }
        if (noSave || writes.empty()) return changedKeys;
        if (db.execBatchSettingsReplace(writes)) {
            unsaved.clear();
        } else {
            for (const auto& [key, value] : writes) unsaved.insert(QString::fromStdString(key));
        }
        return changedKeys;
    }

    static QStringView SubStrBefore(QStringView str, QStringView sub) {
        const qsizetype pos = str.indexOf(sub);
        return pos == -1 ? str : str.left(pos);
    }

    QString SettingsRepo::GetUserAgent(bool isDefault) const {
        if (user_agent.isEmpty() || isDefault) {
            const QStringView version = SubStrBefore(QStringLiteral(NKR_VERSION), u"-");
            if (version.contains(u'.')) {
                return QStringLiteral("Throne/") + version.toString();
            }
            return QStringLiteral("Throne/1.0.0");
        }
        return user_agent;
    }

    bool SettingsRepo::Save(QStringList *changedKeys) {
        QStringList changed = saveAllSettings();
        const bool any = !changed.isEmpty();
        if (any) ++revision;
        if (changedKeys != nullptr) *changedKeys = std::move(changed);
        return any;
    }

    QStringList SettingsRepo::GetExtraCorePaths() const {
        return extraCorePaths;
    }

    bool SettingsRepo::AddExtraCorePath(const QString &path) {
        if (extraCorePaths.contains(path)) {
            return false;
        }
        extraCorePaths.append(path);
        return true;
    }
}
