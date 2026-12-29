#pragma once
#include <QCoreApplication>
#include "include/configs/common/Outbound.h"

namespace Configs {
    class direct : public outbound {
    public:
        QJsonObject finalmask;
        QJsonObject sockopt;
        QJsonObject closeSettings;

        QString DisplayType() override { return QObject::tr("Direct"); }

        bool HasServerEndpoint() override { return false; }

        SecurityInfo GetSecurity() override { return {}; }

        QString DisplayAddress() override {
            if (!bind_interface.isEmpty()) return "Bind NIC: " + bind_interface;
            if (const auto dm = sockopt.value("dialMode").toString().trimmed(); !dm.isEmpty()) return "dialMode: " + dm;
            return "Empty";
        }

        bool ParseFromJson(const QJsonObject& object) override {
            if (object.isEmpty()) return false;
            if (object.contains("tag")) name = object["tag"].toString();
            if (object.contains("bind_interface")) bind_interface = object["bind_interface"].toString().trimmed();
            if (object["protocol"].toString() == "freedom") {
                const auto settings = object["settings"].toObject();
                if (settings["close"].isObject()) closeSettings = settings["close"].toObject();
                const auto ss = object["streamSettings"].toObject();
                if (ss["finalmask"].isObject()) finalmask = ss["finalmask"].toObject();
                if (ss["sockopt"].isObject()) sockopt = ss["sockopt"].toObject();
            } else {
                if (object["finalmask"].isObject()) finalmask = object["finalmask"].toObject();
                if (object["sockopt"].isObject()) sockopt = object["sockopt"].toObject();
                if (object["close"].isObject()) closeSettings = object["close"].toObject();
                else if (object["settings"].toObject()["close"].isObject()) closeSettings = object["settings"].toObject()["close"].toObject();
            }
            if (auto iface = sockopt.take("interface").toString().trimmed(); !iface.isEmpty() && bind_interface.isEmpty()) {
                bind_interface = iface;
            }
            return true;
        }

        QString ExportToLink() override { return {}; }

        QJsonObject ExportToJson() override {
            QJsonObject object;
            object["type"] = "direct";
            if (!name.isEmpty()) object["tag"] = name;
            if (!bind_interface.isEmpty()) object["bind_interface"] = bind_interface;
            if (!finalmask.isEmpty()) object["finalmask"] = finalmask;
            if (!sockopt.isEmpty()) object["sockopt"] = sockopt;
            if (!closeSettings.isEmpty()) object["close"] = closeSettings;
            return object;
        }

        void Validate(Validation::Issues& issues) override {
            using Validation::Severity;
            const auto add = [&issues](Severity severity, const QString& field, const QString& message, const QString& value = {}) {
                if (!message.isEmpty()) issues.append({severity, field, message, value});
            };
            Checks::XrayFinalmask(issues, QStringLiteral("streamSettings.finalmask."), finalmask, false);
            if (!sockopt.isEmpty()) {
                const auto dialMode = sockopt.value("dialMode").toString();
                add(Severity::Error, QStringLiteral("streamSettings.sockopt.dialMode"), Checks::XrayDialMode(dialMode), dialMode);
                add(Severity::Warning, QStringLiteral("streamSettings.sockopt.dialMode"),
                    Checks::XrayDialModeWarning(dialMode, QStringLiteral("none"), QString(), finalmask), dialMode);
                if (sockopt.value("fallback").isObject()) {
                    add(Severity::Error, QStringLiteral("streamSettings.sockopt.fallback"),
                        Checks::XraySockoptFallback(sockopt.value("fallback").toObject()));
                }
                for (const auto* key : {"tcpHandshakeTimeout", "tcpKeepAliveCount", "tcpUserTimeout"}) {
                    if (sockopt.contains(QLatin1String(key)) && sockopt.value(QLatin1String(key)).toInt() < 0) {
                        add(Severity::Error, QStringLiteral("streamSettings.sockopt.") + QLatin1String(key),
                            QCoreApplication::translate("Validation", "Cannot be negative."),
                            sockopt.value(QLatin1String(key)).toVariant().toString());
                    }
                }
            }
            if (!closeSettings.isEmpty()) {
                add(Severity::Error, QStringLiteral("settings.close"), Checks::XrayFreedomClose(closeSettings));
            }
        }

        BuildResult Build() override {
            QJsonObject object;
            object["protocol"] = "freedom";
            QJsonObject settings;
            if (!closeSettings.isEmpty()) settings["close"] = closeSettings;
            object["settings"] = settings;
            QJsonObject streamObj;
            if (!finalmask.isEmpty()) streamObj["finalmask"] = finalmask;
            if (!sockopt.isEmpty()) streamObj["sockopt"] = sockopt;
            streamObj = WithXrayBindInterface(streamObj, bind_interface);
            if (!streamObj.isEmpty()) object["streamSettings"] = streamObj;
            return {object, ""};
        }
    };
}
