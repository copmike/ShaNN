#include "include/configs/outbounds/socks.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QUrlQuery>

#include "include/configs/ParseDiagnostics.h"
#include "include/configs/common/utils.h"
#include "include/global/Utils.hpp"

namespace Configs {
    namespace Checks {
        QString SocksAuth(int version, const QString &username, const QString &password)
        {
            if (password.isEmpty()) return {};
            if (version == 4) return QCoreApplication::translate("Validation", "SOCKS4 sends no password, so it is ignored.");
            if (username.isEmpty()) return QCoreApplication::translate("Validation", "Enter a user name too; without one the password is not sent.");
            return {};
        }
    }

    bool socks::ParseFromLink(const QString& link)
    {
        auto url = QUrl(link);
        if (!url.isValid()) return false;
        outbound::ParseFromLink(link);
        version = (url.scheme() == "socks4" || url.scheme() == "socks4a") ? 4 : 5;
        if (!url.password().isEmpty() || !url.userName().isEmpty()) {
            username = url.userName();
            password = url.password();
            if (password.isEmpty() && !username.isEmpty()) {
                QString decoded = DecodeB64IfValid(username);
                if (decoded.contains(':')) {
                    username = SubStrBefore(decoded, ":");
                    password = SubStrAfter(decoded, ":");
                }
            }
        }
        if (server_port == 0) server_port = 1080;
        return !server.isEmpty();
    }

    bool socks::ParseFromJson(const QJsonObject& object)
    {
        if (object.isEmpty()) return false;
        const bool isXray = object["protocol"].toString() == "socks";
        if (!isXray && object["type"].toString() != "socks") return false;
        outbound::ParseFromJson(object);
        if (isXray) {
            const auto srv = object["settings"].toObject()["servers"].toArray().at(0).toObject();
            if (srv.contains("address")) server = toAceHost(srv["address"].toString());
            if (srv.contains("port")) server_port = srv["port"].toInt();
            const auto user = srv["users"].toArray().at(0).toObject();
            if (!user.isEmpty()) {
                username = user["user"].toString();
                password = user["pass"].toString();
            }
            if (auto iface = object["streamSettings"].toObject()["sockopt"].toObject()["interface"].toString(); !iface.isEmpty()) {
                bind_interface = iface;
            }
            return true;
        }
        if (object.contains("username")) username = object["username"].toString();
        if (object.contains("password")) password = object["password"].toString();
        return true;
    }

    QString socks::ExportToLink()
    {
        QUrl url;
        QUrlQuery query;
        url.setScheme(version == 4 ? "socks4" : "socks5");
        url.setHost(server);
        url.setPort(server_port);
        if (!name.isEmpty()) url.setFragment(name, QUrl::DecodedMode);
        if (!username.isEmpty()) url.setUserName(username);
        if (!password.isEmpty()) url.setPassword(password);
        mergeUrlQuery(query, outbound::ExportToLink());
        if (!query.isEmpty()) url.setQuery(query);
        return url.toString(QUrl::FullyEncoded);
    }

    QJsonObject socks::ExportToJson()
    {
        QJsonObject srv{{"address", server}, {"port", server_port}};
        if (!username.isEmpty()) {
            srv["users"] = QJsonArray{QJsonObject{{"user", username}, {"pass", password}}};
        }
        QJsonObject object{
            {"protocol", "socks"},
            {"settings", QJsonObject{{"servers", QJsonArray{srv}}}},
        };
        if (!name.isEmpty()) object["tag"] = name;
        auto streamObj = WithXrayBindInterface(QJsonObject{}, bind_interface);
        if (!streamObj.isEmpty()) object["streamSettings"] = streamObj;
        return object;
    }

    BuildResult socks::Build()
    {
        auto obj = ExportToJson();
        obj.remove("tag");
        return {obj, ""};
    }

    QString socks::DisplayType()
    {
        return "Socks";
    }

    void socks::Validate(Validation::Issues &issues)
    {
        outbound::Validate(issues);
        if (auto message = Checks::SocksAuth(version, username, password); !message.isEmpty()) {
            issues.append({Validation::Severity::Warning, "password", message});
        }
    }
}
