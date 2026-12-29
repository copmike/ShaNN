#include "include/configs/outbounds/vmess.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QUrlQuery>

#include "include/configs/ParseDiagnostics.h"
#include "include/configs/common/utils.h"
#include "include/global/Utils.hpp"

namespace Configs {
    namespace {
        QString vmessImportSecurity(const QString &raw)
        {
            const QString value = raw.trimmed().toLower();
            if (value.isEmpty()) return QStringLiteral("auto");
            if (vmessSecurity.contains(value)) return value;
            ParseDiag::Warn("security", QCoreApplication::translate("Validation", "Unknown security, so auto was used. Use auto, none, zero, aes-128-gcm, chacha20-poly1305 or aes-128-cfb."), raw.trimmed());
            return QStringLiteral("auto");
        }

        QString v2rayNText(const QJsonValue& value)
        {
            if (value.isObject()) return QJsonObject2QString(value.toObject(), true);
            if (!value.isArray()) return value.toVariant().toString().trimmed();
            QStringList items;
            for (const auto& item : value.toArray()) items << item.toVariant().toString().trimmed();
            return items.join(',');
        }
    }

    bool vmess::ParseFromLink(const QString& link)
    {
        const QString payload = SubStrBefore(SubStrAfter(link, "vmess://"), "#");
        QString linkN = DecodeB64IfValid(payload);
        if (linkN.isEmpty()) linkN = DecodeB64IfValid(payload, QByteArray::Base64UrlEncoding);
        if (!linkN.isEmpty()) {
            auto objN = QString2QJsonObject(linkN);
            if (!objN.isEmpty()) {
                uuid = objN["id"].toString();
                server = toAceHost(objN["add"].toString());
                server_port = objN["port"].toVariant().toInt();
                name = objN["ps"].toString();
                alter_id = objN["aid"].toVariant().toInt();

                QString scy = objN["scy"].toString();
                if (!scy.isEmpty()) security = vmessImportSecurity(scy);

                QUrlQuery streamQuery;
                const QString net = NormalizeXrayNetwork(objN["net"].toString());
                if (!net.isEmpty()) streamQuery.addQueryItem("type", queryText(net));
                const QString host = v2rayNText(objN.value("host"));
                if (!host.isEmpty()) streamQuery.addQueryItem("host", queryText(host));
                const QString path = v2rayNText(objN.value("path"));
                if (!path.isEmpty()) {
                    streamQuery.addQueryItem(net == "grpc" ? "serviceName" : "path", queryText(path));
                }
                const QString tlsMode = objN["tls"].toString().trimmed().toLower();
                if (tlsMode == "tls" || tlsMode == "reality") {
                    streamQuery.addQueryItem("security", tlsMode);
                    for (const auto& key : {QStringLiteral("sni"), QStringLiteral("alpn"), QStringLiteral("fp"),
                                            QStringLiteral("cs"), QStringLiteral("pcs"), QStringLiteral("pinSHA256"),
                                            QStringLiteral("ech"), QStringLiteral("pbk"), QStringLiteral("sid"),
                                            QStringLiteral("pqv"), QStringLiteral("vcn")}) {
                        if (const auto value = v2rayNText(objN.value(key)); !value.isEmpty()) {
                            streamQuery.addQueryItem(key, queryLiteral(value));
                        }
                    }
                    const auto insecure = v2rayNText(objN.contains("insecure") ? objN.value("insecure") : objN.value("allowInsecure"));
                    if (IsLinkFlagOn(insecure)) streamQuery.addQueryItem("allowInsecure", "1");
                }
                const auto fm = v2rayNText(objN.contains("fm") ? objN.value("fm") : objN.value("finalmask"));
                if (!fm.isEmpty()) streamQuery.addQueryItem("fm", queryLiteral(fm));
                if (const auto dm = v2rayNText(objN.value("dialMode")); !dm.isEmpty()) streamQuery.addQueryItem("dialMode", queryText(dm));
                const QString streamLink = "vmess://x@127.0.0.1:1?" + streamQuery.toString(QUrl::FullyEncoded);
                streamSetting->ParseFromLink(streamLink);
                if (const auto h = streamSetting->NameFromLinkHost(server); !h.isEmpty()) streamSetting->TLS->serverName = h;
                if (const auto extra = objN["throneExtra"].toString(); !extra.isEmpty()) {
                    const QString extraLink = "vmess://x@127.0.0.1:1?" + extra;
                    streamSetting->ParseFromLink(extraLink);
                    multiplex->ParseFromLink(extraLink);
                    outbound::ParseFromLink(extraLink);
                }
                return !(uuid.isEmpty() || server.isEmpty());
            }
        }

        auto url = QUrl(link);
        if (!url.isValid()) return false;
        auto query = QUrlQuery(url.query());

        outbound::ParseFromLink(link);
        uuid = url.userName();
        if (server_port == 0) server_port = 443;
        security = vmessImportSecurity(query.queryItemValue("encryption", QUrl::FullyDecoded));
        if (!streamSetting->ParseFromLink(link)) return false;
        if (const auto h = streamSetting->NameFromLinkHost(server); !h.isEmpty()) streamSetting->TLS->serverName = h;
        multiplex->ParseFromLink(link);
        return !(uuid.isEmpty() || server.isEmpty());
    }

    bool vmess::ParseFromJson(const QJsonObject& object)
    {
        if (object.isEmpty()) return false;
        const bool isXray = object["protocol"].toString() == "vmess";
        if (!isXray && object["type"].toString() != "vmess") return false;
        outbound::ParseFromJson(object);
        if (isXray) {
            const auto settings = object["settings"].toObject();
            if (settings.contains("vnext")) {
                const auto vnext = settings["vnext"].toArray().at(0).toObject();
                if (vnext.contains("address")) server = toAceHost(vnext["address"].toString());
                if (vnext.contains("port")) server_port = vnext["port"].toInt();
                const auto user = vnext["users"].toArray().at(0).toObject();
                if (user.contains("id")) uuid = user["id"].toString();
                if (user.contains("security")) security = vmessImportSecurity(user["security"].toString());
                if (user.contains("alterId")) alter_id = user["alterId"].toInt();
            } else {
                if (settings.contains("address")) server = toAceHost(settings["address"].toString());
                if (settings.contains("port")) server_port = settings["port"].toInt();
                if (settings.contains("id")) uuid = settings["id"].toString();
                if (settings.contains("security")) security = vmessImportSecurity(settings["security"].toString());
                if (settings.contains("alterId")) alter_id = settings["alterId"].toInt();
            }
            if (const auto ss = object["streamSettings"].toObject(); !ss.isEmpty()) streamSetting->ParseFromJson(ss);
            if (auto iface = streamSetting->sockopt.take("interface").toString(); !iface.isEmpty()) bind_interface = iface;
            if (const auto muxObj = object["mux"].toObject(); !muxObj.isEmpty()) multiplex->ParseFromJson(muxObj);
            if (const auto mpObj = settings["multiplex"]; mpObj.isObject()) multiplex->ParseFromMultiplex(mpObj.toObject());
            return true;
        }
        if (object.contains("uuid")) uuid = object["uuid"].toString();
        if (object.contains("security")) security = vmessImportSecurity(object["security"].toString());
        if (object.contains("alter_id")) alter_id = object["alter_id"].toInt();
        if (object.contains("alter-id")) alter_id = object["alter-id"].toInt();
        if (const auto ss = object["streamSettings"].toObject(); !ss.isEmpty()) streamSetting->ParseFromJson(ss);
        if (const auto muxObj = object["mux"].toObject(); !muxObj.isEmpty()) multiplex->ParseFromJson(muxObj);
        return true;
    }

    QString vmess::ExportToLink()
    {
        const auto network = NormalizeXrayNetwork(streamSetting->network);
        QString host, path;
        if (network == "ws") {
            host = streamSetting->ws->host;
            path = streamSetting->ws->path;
        } else if (network == "httpupgrade") {
            host = streamSetting->httpupgrade->host;
            path = streamSetting->httpupgrade->path;
        } else if (network == "xhttp") {
            host = streamSetting->xhttp->host;
            path = streamSetting->xhttp->path;
        } else if (network == "grpc") {
            host = streamSetting->grpc->authority;
            path = streamSetting->grpc->serviceName;
        }
        QUrlQuery extra;
        mergeUrlQuery(extra, streamSetting->ExportToLink());
        mergeUrlQuery(extra, multiplex->ExportToLink());
        mergeUrlQuery(extra, outbound::ExportToLink());

        QJsonObject object{
            {"v", "2"},
            {"ps", name},
            {"add", server},
            {"port", QString::number(server_port)},
            {"id", uuid},
            {"aid", QString::number(alter_id)},
            {"scy", security.isEmpty() ? QStringLiteral("auto") : security},
            {"net", network == "raw" ? QStringLiteral("tcp") : network},
            {"type", QStringLiteral("none")},
            {"host", host},
            {"path", path},
            {"tls", streamSetting->security == "tls" ? QStringLiteral("tls") : streamSetting->security == "reality" ? QStringLiteral("reality") : QString()},
            {"sni", streamSetting->security == "reality" ? streamSetting->reality->serverName : streamSetting->TLS->serverName},
            {"alpn", streamSetting->TLS->alpn.join(',')},
            {"fp", streamSetting->security == "reality" ? streamSetting->reality->fingerprint : streamSetting->TLS->fingerprint},
        };
        if (const auto dm = streamSetting->sockopt.value("dialMode").toString().trimmed(); !dm.isEmpty()) {
            object["dialMode"] = dm;
        }
        if (streamSetting->TLS->allowInsecure) object["allowInsecure"] = QStringLiteral("1");
        if (!extra.isEmpty()) object["throneExtra"] = extra.toString(QUrl::FullyEncoded);
        const auto payload = QJsonDocument(object).toJson(QJsonDocument::Compact).toBase64();
        return QStringLiteral("vmess://") + QString::fromLatin1(payload);
    }

    QJsonObject vmess::ExportToJson()
    {
        QJsonObject object;
        if (!name.isEmpty()) object["tag"] = name;
        object["protocol"] = "vmess";
        QJsonObject user{
            {"id", uuid},
            {"security", security.isEmpty() ? QStringLiteral("auto") : security},
            {"alterId", alter_id},
        };
        object["settings"] = QJsonObject{
            {"vnext", QJsonArray{QJsonObject{
                {"address", server},
                {"port", server_port},
                {"users", QJsonArray{user}},
            }}},
        };
        auto streamObj = WithXrayBindInterface(streamSetting->ExportToJson(), bind_interface);
        if (!streamObj.isEmpty()) object["streamSettings"] = streamObj;
        if (auto muxObj = multiplex->ExportToJson(); !muxObj.isEmpty()) object["mux"] = muxObj;
        return object;
    }

    BuildResult vmess::Build()
    {
        QJsonObject object;
        object["protocol"] = "vmess";
        QJsonObject user{
            {"id", uuid},
            {"security", security.isEmpty() ? QStringLiteral("auto") : security},
            {"alterId", alter_id},
        };
        QJsonObject settings{
            {"vnext", QJsonArray{QJsonObject{
                {"address", server},
                {"port", server_port},
                {"users", QJsonArray{user}},
            }}},
        };
        object["settings"] = settings;
        const auto stream = streamSetting->Build(DisplayTypeAndName());
        if (!stream.error.isEmpty()) return {{}, stream.error};
        auto streamObj = WithXrayBindInterface(stream.object, bind_interface);
        if (!streamObj.isEmpty()) object["streamSettings"] = streamObj;
        BindXrayDownloadLeg(object, bind_interface);
        const auto network = NormalizeXrayNetwork(streamSetting->network);
        const bool muxDefaultOn = streamSetting->IsXdns() || (network != "xhttp" && Configs::dataManager->settingsRepo->xray_mux_default_on);
        if (auto muxObj = multiplex->BuildMux(muxDefaultOn); !muxObj.isEmpty()) {
            settings["multiplex"] = muxObj;
            object["settings"] = settings;
        }
        return {object, ""};
    }

    QString vmess::DisplayType()
    {
        return "VMess";
    }

    void vmess::Validate(Validation::Issues &issues)
    {
        outbound::Validate(issues);
        using Validation::Severity;
        if (auto message = Validation::Required(uuid); !message.isEmpty()) issues.append({Severity::Error, "uuid", message});
        if (auto message = Validation::OneOf(security, vmessSecurity); !message.isEmpty()) issues.append({Severity::Error, "security", message, security});
    }

    SecurityInfo vmess::GetSecurity()
    {
        auto info = outbound::GetSecurity();
        if (info.level == SecurityLevel::None && security != "none" && security != "zero") {
            info.label = QObject::tr("Insecure");
            info.level = SecurityLevel::Weak;
        }
        return info;
    }
}
