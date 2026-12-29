#include "include/configs/outbounds/shadowsocks.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QRegularExpression>
#include <QUrlQuery>
#include <algorithm>
#include <optional>

#include "include/configs/ParseDiagnostics.h"
#include "include/configs/common/utils.h"
#include "include/global/Utils.hpp"

namespace Configs {
    namespace {
        QString shadowsocksDecodeBase64(const QString &text) {
            auto decoded = DecodeB64IfValid(text, QByteArray::Base64UrlEncoding);
            if (decoded.isEmpty()) decoded = DecodeB64IfValid(text, QByteArray::Base64Encoding);
            return QString::fromUtf8(decoded);
        }

        QString shadowsocksMethodName(const QString &method) {
            const QString name = method.trimmed().toLower();
            if (name == "chacha20-poly1305") return QStringLiteral("chacha20-ietf-poly1305");
            if (name == "xchacha20-poly1305") return QStringLiteral("xchacha20-ietf-poly1305");
            return name;
        }

        QString shadowsocksKeyMessage(const QString &key, int bytes) {
            if (std::any_of(key.begin(), key.end(), [](QChar c) { return c.isSpace(); }))
                return QCoreApplication::translate("Validation", "Must not contain spaces.");
            return Validation::Base64Key(key, bytes);
        }
    }

    namespace Checks {
        QString ShadowsocksPassword(const QString &method, const QString &password) {
            if (method == "none" || method == "plain") return {};
            const bool aes128 = method == "2022-blake3-aes-128-gcm";
            const bool chacha = method == "2022-blake3-chacha20-poly1305";
            if (!aes128 && !chacha && method != "2022-blake3-aes-256-gcm") return password.isEmpty() ? Validation::Required(password) : QString();
            const QStringList keys = password.split(u':');
            if (chacha && keys.size() > 1)
                return QCoreApplication::translate("Validation", "2022-blake3-chacha20-poly1305 takes a single key; several keys joined with : need an AES 2022 method.");
            for (qsizetype i = 0; i < keys.size(); ++i) {
                const QString message = shadowsocksKeyMessage(keys[i], aes128 ? 16 : 32);
                if (message.isEmpty()) continue;
                if (keys.size() == 1) return message;
                return QCoreApplication::translate("Validation", "Item %1: %2").arg(QString::number(i + 1), message);
            }
            return {};
        }
    }

    bool shadowsocks::ParseFromLink(const QString& link)
    {
        QUrl url;
        std::optional<QPair<QString, QString>> legacyUserInfo;
        const QString withoutFragment = SubStrBefore(link, "#");
        if (SubStrBefore(withoutFragment, "?").contains("@")) {
            url = QUrl(link);
        } else {
            QString body = SubStrAfter(withoutFragment, "://");
            QString linkQuery;
            if (const auto mark = body.indexOf(u'?'); mark >= 0) {
                linkQuery = body.mid(mark + 1);
                body.truncate(mark);
                if (body.endsWith(u'/')) body.chop(1);
            }
            QString linkN = shadowsocksDecodeBase64(body);
            if (linkN.isEmpty()) {
                ParseDiag::Error("userinfo", QCoreApplication::translate("Validation", "The link is neither ss://method:password@host:port nor valid base64."));
                return false;
            }
            static const QRegularExpression legacyPattern(QRegularExpression::anchoredPattern(QStringLiteral("(.+?):(.*)@(.+?):(\\d+)")),
                                                          QRegularExpression::DotMatchesEverythingOption);
            if (const auto match = legacyPattern.match(linkN); match.hasMatch()) {
                legacyUserInfo = QPair<QString, QString>{match.captured(1), match.captured(2)};
                QString host = match.captured(3);
                if (host.contains(u':') && !host.startsWith(u'[')) host = u'[' + host + u']';
                linkN = host + u':' + match.captured(4);
            }
            if (!linkQuery.isEmpty()) linkN += (linkN.contains(u'?') ? u'&' : u'?') + linkQuery;
            if (link.contains("#")) linkN += "#" + SubStrAfter(link, "#");
            url = QUrl("https://" + linkN);
        }
        if (!url.isValid()) return false;
        auto query = QUrlQuery(url.query());
        outbound::ParseFromLink(url.toString());

        const auto [linkMethod, linkPassword] = legacyUserInfo ? *legacyUserInfo : UserInfoPair(url);
        if (!legacyUserInfo && linkPassword.isEmpty()) {
            auto method_password = shadowsocksDecodeBase64(url.userName());
            if (method_password.isEmpty() || !method_password.contains(':')) {
                ParseDiag::Error("userinfo", QCoreApplication::translate("Validation", "The decoded userinfo must be method:password, for example aes-256-gcm:secret."));
                return false;
            }
            method = SubStrBefore(method_password, ":");
            password = SubStrAfter(method_password, ":");
        } else {
            method = linkMethod;
            password = linkPassword;
        }
        method = shadowsocksMethodName(method);
        ReadLinkUdpOverTcp(query, uot);
        streamSetting->ParseFromLink(url.toString());
        multiplex->ParseFromLink(url.toString());
        return !server.isEmpty();
    }

    bool shadowsocks::ParseFromJson(const QJsonObject& object)
    {
        if (object.isEmpty()) return false;
        const bool isXray = object["protocol"].toString() == "shadowsocks";
        if (!isXray && object["type"].toString() != "shadowsocks") return false;
        outbound::ParseFromJson(object);
        if (isXray) {
            const auto srv = object["settings"].toObject()["servers"].toArray().at(0).toObject();
            if (srv.contains("address")) server = toAceHost(srv["address"].toString());
            if (srv.contains("port")) server_port = srv["port"].toInt();
            if (srv.contains("method")) method = shadowsocksMethodName(srv["method"].toString());
            if (srv.contains("password")) password = srv["password"].toString();
            if (srv.contains("uot")) uot = srv["uot"].toBool();
            if (const auto ss = object["streamSettings"].toObject(); !ss.isEmpty()) streamSetting->ParseFromJson(ss);
            if (auto iface = streamSetting->sockopt.take("interface").toString(); !iface.isEmpty()) bind_interface = iface;
            if (const auto muxObj = object["mux"].toObject(); !muxObj.isEmpty()) multiplex->ParseFromJson(muxObj);
            return true;
        }
        if (object.contains("method")) method = shadowsocksMethodName(object["method"].toString());
        if (object.contains("password")) password = object["password"].toString();
        int uotVer = 0;
        if (object.contains("udp_over_tcp")) ReadUdpOverTcp(object["udp_over_tcp"], uot, uotVer);
        if (const auto ss = object["streamSettings"].toObject(); !ss.isEmpty()) streamSetting->ParseFromJson(ss);
        if (const auto muxObj = object["mux"].toObject(); !muxObj.isEmpty()) multiplex->ParseFromJson(muxObj);
        return true;
    }

    bool shadowsocks::ParseFromSIP008(const QJsonObject& object)
    {
        if (object.isEmpty()) return false;
        outbound::ParseFromJson(object);
        if (object.contains("remarks")) name = object["remarks"].toString();
        if (object.contains("method")) method = shadowsocksMethodName(object["method"].toString());
        if (object.contains("password")) password = object["password"].toString();
        int uotVer = 0;
        if (object.contains("uot")) ReadUdpOverTcp(object["uot"], uot, uotVer);
        return !server.isEmpty();
    }

    QString shadowsocks::ExportToLink()
    {
        QUrl url;
        QUrlQuery query;
        url.setScheme("ss");
        if (method.startsWith("2022-")) {
            url.setUserName(method);
            url.setPassword(password);
        } else {
            auto method_password = method + ":" + password;
            url.setUserName(method_password.toUtf8().toBase64(QByteArray::Base64Option::Base64UrlEncoding));
        }
        url.setHost(server);
        url.setPort(server_port);
        if (!name.isEmpty()) url.setFragment(name, QUrl::DecodedMode);
        if (uot) query.addQueryItem("uot", "1");
        mergeUrlQuery(query, streamSetting->ExportToLink());
        mergeUrlQuery(query, multiplex->ExportToLink());
        mergeUrlQuery(query, outbound::ExportToLink());
        if (!query.isEmpty()) url.setQuery(query);
        return url.toString(QUrl::FullyEncoded);
    }

    QJsonObject shadowsocks::ExportToJson()
    {
        QJsonObject object;
        if (!name.isEmpty()) object["tag"] = name;
        object["protocol"] = "shadowsocks";
        QJsonObject srv{
            {"address", server},
            {"port", server_port},
            {"method", method},
            {"password", password},
        };
        if (uot) srv["uot"] = true;
        object["settings"] = QJsonObject{{"servers", QJsonArray{srv}}};
        auto streamObj = WithXrayBindInterface(streamSetting->ExportToJson(), bind_interface);
        if (!streamObj.isEmpty()) object["streamSettings"] = streamObj;
        if (auto muxObj = multiplex->ExportToJson(); !muxObj.isEmpty()) object["mux"] = muxObj;
        return object;
    }

    BuildResult shadowsocks::Build()
    {
        QJsonObject object;
        object["protocol"] = "shadowsocks";
        QJsonObject srv{
            {"address", server},
            {"port", server_port},
            {"method", method},
            {"password", password},
        };
        if (uot) srv["uot"] = true;
        object["settings"] = QJsonObject{{"servers", QJsonArray{srv}}};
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

    QString shadowsocks::DisplayType()
    {
        return "Shadowsocks";
    }

    SecurityInfo shadowsocks::GetSecurity()
    {
        auto info = outbound::GetSecurity();
        if (info.level == SecurityLevel::Secure) return info;
        if (method != "none" && method != "plain") {
            info.label = QObject::tr("Encrypted");
            info.level = SecurityLevel::Secure;
        }
        return info;
    }

    void shadowsocks::Validate(Validation::Issues &issues)
    {
        outbound::Validate(issues);
        using Validation::Severity;
        if (auto message = Validation::OneOf(method, shadowsocksMethods); !message.isEmpty()) {
            issues.append({Severity::Error, "method", message, method});
        }
        if (auto message = Checks::ShadowsocksPassword(method, password); !message.isEmpty()) {
            issues.append({Severity::Error, "password", message});
        }
    }
}
