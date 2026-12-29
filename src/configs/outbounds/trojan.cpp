#include "include/configs/outbounds/trojan.h"

#include <QJsonArray>
#include <QUrlQuery>

#include "include/configs/common/utils.h"
#include "include/global/Utils.hpp"

namespace Configs {
    bool Trojan::ParseFromLink(const QString& link)
    {
        auto url = QUrl(link);
        if (!url.isValid()) return false;
        const auto query = QUrlQuery(url.query());

        outbound::ParseFromLink(link);
        password = url.password().isEmpty() ? url.userName() : url.userName() + ':' + url.password();
        if (server_port == 0) server_port = 443;
        if (!streamSetting->ParseFromLink(link)) return false;
        if (streamSetting->security == "none" && query.queryItemValue("security", QUrl::FullyDecoded).trimmed().isEmpty()) {
            streamSetting->security = "tls";
        }
        if (const auto host = streamSetting->NameFromLinkHost(server); !host.isEmpty()) streamSetting->TLS->serverName = host;
        multiplex->ParseFromLink(link);
        return true;
    }

    bool Trojan::ParseFromJson(const QJsonObject& object)
    {
        if (object.isEmpty()) return false;
        const bool isXray = object["protocol"].toString() == "trojan";
        if (!isXray && object["type"].toString() != "trojan") return false;
        outbound::ParseFromJson(object);
        if (isXray) {
            const auto settings = object["settings"].toObject();
            const auto srv = settings["servers"].toArray().at(0).toObject();
            if (srv.contains("address")) server = toAceHost(srv["address"].toString());
            if (srv.contains("port")) server_port = srv["port"].toInt();
            if (srv.contains("password")) password = srv["password"].toString();
            if (const auto ss = object["streamSettings"].toObject(); !ss.isEmpty()) streamSetting->ParseFromJson(ss);
            if (auto iface = streamSetting->sockopt.take("interface").toString(); !iface.isEmpty()) bind_interface = iface;
            if (const auto muxObj = object["mux"].toObject(); !muxObj.isEmpty()) multiplex->ParseFromJson(muxObj);
            return true;
        }
        if (object.contains("password")) password = object["password"].toString();
        if (const auto ss = object["streamSettings"].toObject(); !ss.isEmpty()) streamSetting->ParseFromJson(ss);
        if (const auto muxObj = object["mux"].toObject(); !muxObj.isEmpty()) multiplex->ParseFromJson(muxObj);
        return true;
    }

    QString Trojan::ExportToLink()
    {
        QUrl url;
        QUrlQuery query;
        url.setHost(server);
        url.setPort(server_port);
        url.setScheme("trojan");
        if (!name.isEmpty()) url.setFragment(name, QUrl::DecodedMode);
        url.setUserName(password);
        mergeUrlQuery(query, streamSetting->ExportToLink());
        if (!streamSetting->NameFromLinkHost(server).isEmpty()) query.addQueryItem("sni", queryText(server));
        mergeUrlQuery(query, multiplex->ExportToLink());
        mergeUrlQuery(query, outbound::ExportToLink());
        if (!query.isEmpty()) url.setQuery(query);
        return url.toString(QUrl::FullyEncoded);
    }

    QJsonObject Trojan::ExportToJson()
    {
        QJsonObject object;
        if (!name.isEmpty()) object["tag"] = name;
        object["protocol"] = "trojan";
        object["settings"] = QJsonObject{
            {"servers", QJsonArray{QJsonObject{
                {"address", server},
                {"port", server_port},
                {"password", password},
            }}},
        };
        auto streamObj = WithXrayBindInterface(streamSetting->ExportToJson(), bind_interface);
        if (!streamObj.isEmpty()) object["streamSettings"] = streamObj;
        if (auto muxObj = multiplex->ExportToJson(); !muxObj.isEmpty()) object["mux"] = muxObj;
        return object;
    }

    BuildResult Trojan::Build()
    {
        QJsonObject object;
        object["protocol"] = "trojan";
        object["settings"] = QJsonObject{
            {"servers", QJsonArray{QJsonObject{
                {"address", server},
                {"port", server_port},
                {"password", password},
            }}},
        };
        const auto stream = streamSetting->Build(DisplayTypeAndName());
        if (!stream.error.isEmpty()) return {{}, stream.error};
        auto streamObj = WithXrayBindInterface(stream.object, bind_interface);
        if (!streamObj.isEmpty()) object["streamSettings"] = streamObj;
        BindXrayDownloadLeg(object, bind_interface);
        const auto network = NormalizeXrayNetwork(streamSetting->network);
        const bool muxDefaultOn = streamSetting->IsXdns() || (network != "xhttp" && Configs::dataManager->settingsRepo->xray_mux_default_on);
        if (auto muxObj = multiplex->BuildMux(muxDefaultOn); !muxObj.isEmpty()) {
            object["mux"] = muxObj;
        }
        return {object, ""};
    }

    QString Trojan::DisplayType()
    {
        return "Trojan";
    }

    void Trojan::Validate(Validation::Issues &issues)
    {
        outbound::Validate(issues);
        if (auto message = Validation::Required(password); !message.isEmpty()) issues.append({Validation::Severity::Error, "password", message});
    }
}
