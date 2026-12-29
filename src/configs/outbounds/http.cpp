#include "include/configs/outbounds/http.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QUrlQuery>

#include "include/configs/common/utils.h"
#include "include/global/Utils.hpp"

namespace Configs {
    namespace Checks {
        QString HttpAuth(const QString &username, const QString &password)
        {
            if (password.isEmpty() || !username.isEmpty()) return {};
            return QCoreApplication::translate("Validation", "Enter a user name too; without one the password is not sent.");
        }
    }

    bool http::ParseFromLink(const QString& link)
    {
        auto url = QUrl(link);
        if (!url.isValid()) return false;
        auto query = QUrlQuery(url.query());
        outbound::ParseFromLink(link);
        username = url.userName();
        password = url.password();
        if (password.isEmpty() && !username.isEmpty()) {
            QString decoded = DecodeB64IfValid(username);
            if (decoded.contains(':')) {
                username = SubStrBefore(decoded, ":");
                password = SubStrAfter(decoded, ":");
            }
        }
        if (username.isEmpty() && !password.isEmpty()) username = password;
        if (url.scheme() == "https" || ReadLinkSecurity(query).EnablesTls()) {
            streamSetting->ParseFromLink(link);
            if (streamSetting->security == "none") streamSetting->security = "tls";
        }
        if (server_port == 0) server_port = streamSetting->security == "tls" ? 443 : 80;
        return true;
    }

    bool http::ParseFromJson(const QJsonObject& object)
    {
        if (object.isEmpty()) return false;
        const bool isXray = object["protocol"].toString() == "http";
        if (!isXray && object["type"].toString() != "http") return false;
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
            if (const auto ss = object["streamSettings"].toObject(); !ss.isEmpty()) streamSetting->ParseFromJson(ss);
            if (auto iface = streamSetting->sockopt.take("interface").toString(); !iface.isEmpty()) bind_interface = iface;
            return true;
        }
        if (object.contains("username")) username = object["username"].toString();
        if (object.contains("password")) password = object["password"].toString();
        return true;
    }

    QString http::ExportToLink()
    {
        QUrl url;
        QUrlQuery query;
        url.setScheme(streamSetting->security == "tls" ? "https" : "http");
        url.setHost(server);
        url.setPort(server_port);
        if (!name.isEmpty()) url.setFragment(name, QUrl::DecodedMode);
        if (!username.isEmpty()) url.setUserName(username);
        if (!password.isEmpty()) url.setPassword(password);
        mergeUrlQuery(query, streamSetting->ExportToLink());
        mergeUrlQuery(query, outbound::ExportToLink());
        if (!query.isEmpty()) url.setQuery(query);
        return url.toString(QUrl::FullyEncoded);
    }

    QJsonObject http::ExportToJson()
    {
        QJsonObject srv{{"address", server}, {"port", server_port}};
        if (!username.isEmpty()) {
            srv["users"] = QJsonArray{QJsonObject{{"user", username}, {"pass", password}}};
        }
        QJsonObject object{
            {"protocol", "http"},
            {"settings", QJsonObject{{"servers", QJsonArray{srv}}}},
        };
        if (!name.isEmpty()) object["tag"] = name;
        auto streamObj = WithXrayBindInterface(streamSetting->ExportToJson(), bind_interface);
        if (!streamObj.isEmpty()) object["streamSettings"] = streamObj;
        return object;
    }

    BuildResult http::Build()
    {
        QJsonObject srv{{"address", server}, {"port", server_port}};
        if (!username.isEmpty()) {
            srv["users"] = QJsonArray{QJsonObject{{"user", username}, {"pass", password}}};
        }
        QJsonObject object{
            {"protocol", "http"},
            {"settings", QJsonObject{{"servers", QJsonArray{srv}}}},
        };
        const auto stream = streamSetting->Build(DisplayTypeAndName());
        if (!stream.error.isEmpty()) return {{}, stream.error};
        auto streamObj = WithXrayBindInterface(stream.object, bind_interface);
        if (!streamObj.isEmpty()) object["streamSettings"] = streamObj;
        return {object, ""};
    }

    QString http::DisplayType()
    {
        return "HTTP";
    }

    void http::Validate(Validation::Issues &issues)
    {
        outbound::Validate(issues);
        if (auto message = Checks::HttpAuth(username, password); !message.isEmpty()) {
            issues.append({Validation::Severity::Warning, "password", message});
        }
    }
}
