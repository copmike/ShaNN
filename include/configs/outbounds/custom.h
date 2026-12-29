#pragma once
#include <QJsonArray>
#include "include/configs/common/Outbound.h"

namespace Configs
{
    // Xray outbounds that lead to no server.
    bool IsXrayInfraProtocol(const QString& protocol);

    class Custom : public outbound
    {
    public:
        bool HasServerEndpoint() override { return false; }

        static constexpr auto CustomXrayOutbound = "xrayoutbound";
        static constexpr auto CustomXrayFullConfig = "xrayfullconfig";

        QString config;
        QString type;

        bool ParseFromJson(const QJsonObject &object) override {
            if (object.isEmpty()) return false;
            if (object.contains("name")) name = object["name"].toString();
            if (object.contains("subtype")) type = object["subtype"].toString().trimmed();
            if (object.contains("config")) config = object["config"].toString();
            return true;
        }

        QJsonObject ExportToJson() override {
            QJsonObject object;
            object["name"] = name;
            object["type"] = "custom";
            object["subtype"] = type;
            object["config"] = config;
            return object;
        }

        QString GetAddress() override;

        QString DisplayAddress() override;

        QString DisplayType() override {
            if (type == CustomXrayOutbound) {
                auto protocol = QString2QJsonObject(config)["protocol"].toString();
                if (!protocol.isEmpty()) protocol[0] = protocol[0].toUpper();
                return protocol.isEmpty() ? "Custom Outbound" : "Custom " + protocol + " Outbound";
            }
            if (type == CustomXrayFullConfig) {
                return "Custom Config";
            }
            return type;
        }

        SecurityInfo GetSecurity() override;

        QJsonObject ExportIdentity() override;

        void StripForeignState(Validation::Issues &issues) override;

        void Validate(Validation::Issues &issues) override;

        bool IsXrayFullConfig() override { return type == CustomXrayFullConfig; }

        QStringList GetXrayFullConfigServerDomains() {
            QStringList domains;
            if (type != CustomXrayFullConfig) return domains;
            const auto outbounds = QString2QJsonObject(config)["outbounds"].toArray();
            for (const auto &v : outbounds) {
                auto settings = v.toObject()["settings"].toObject();
                auto collect = [&](const QString &key) {
                    for (const auto &s : settings[key].toArray()) {
                        auto addr = s.toObject()["address"].toString();
                        if (!addr.isEmpty()) domains << addr;
                    }
                };
                if (settings.contains("vnext")) collect("vnext");
                if (settings.contains("servers")) collect("servers");
                if (settings.contains("address")) {
                    auto addr = settings["address"].toString();
                    if (!addr.isEmpty()) domains << addr;
                }
            }
            return domains;
        }

        BuildResult Build() override {
            if (type == CustomXrayOutbound) {
                auto outbound = QString2QJsonObject(config);
                UpgradeXrayOutbound(outbound);
                return {outbound, ""};
            }
            if (type == CustomXrayFullConfig) {
                auto root = QString2QJsonObject(config);
                UpgradeXrayConfig(root);
                return {root, ""};
            }
            return {{}, QObject::tr("Unsupported custom profile subtype \"%1\".").arg(type)};
        }
    };

    namespace Checks {
        QString CustomConfig(const QString &subtype, const QString &text);
    }

    bool StripXrayStreamKeyLog(QJsonObject &stream, const QString &at, Validation::Issues &issues);
}
