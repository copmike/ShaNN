#include "include/configs/common/Outbound.h"
#include "include/configs/common/utils.h"

#include <QCoreApplication>

namespace Configs {
    QString DisplayTransportName(const QString& type)
    {
        if (type.isEmpty() || type == "tcp" || type == "raw") return {};
        if (type == "ws") return "WebSocket";
        if (type == "grpc") return "gRPC";
        if (type == "http") return "HTTP";
        if (type == "httpupgrade") return "HTTPUpgrade";
        if (type == "xhttp") return "XHTTP";
        if (type == "kcp" || type == "mkcp") return "mKCP";
        if (type == "xdrive") return "XDRIVE";
        if (type == "hysteria") return "Hysteria2";
        return type.toUpper();
    }

    SecurityInfo WithPrivateServer(SecurityInfo info, const QString& host)
    {
        if (info.isDangerous() && !info.publicLeg && IsPrivateHost(host)) {
            info.label = QObject::tr("Private");
            info.level = SecurityLevel::Secure;
            info.compromised = false;
        }
        return info;
    }

    SecurityInfo WithXrayDownloadLeg(SecurityInfo info, const QString& host, const QList<QJsonObject>& leg)
    {
        if (leg.isEmpty() || info.level == SecurityLevel::Unknown) return info;
        const auto protection = XrayStreamProtection(leg);
        if (protection == XrayProtection::Verified || IsPrivateHost(XrayDownloadLegServer(leg))) return info;
        const auto level = protection == XrayProtection::Plain ? SecurityLevel::None : SecurityLevel::Weak;
        if (info.isDangerous() && !IsPrivateHost(host) && info.level <= level) return info;
        info.label = protection == XrayProtection::Plain ? QObject::tr("Raw download") : QObject::tr("Insecure TLS download");
        info.level = level;
        info.caVerified = false;
        info.publicLeg = true;
        return info;
    }

    QJsonObject WithXrayBindInterface(QJsonObject stream, const QString& iface)
    {
        if (iface.isEmpty()) return stream;
        auto sockopt = stream.value("sockopt").toObject();
        sockopt["interface"] = iface;
        stream["sockopt"] = sockopt;
        return stream;
    }

    SecurityInfo outbound::EffectiveSecurity()
    {
        auto info = GetSecurity();
        if (!info.isDangerous()) return info;
        return WithPrivateServer(info, GetAddress());
    }

    SecurityInfo outbound::GetSecurity()
    {
        SecurityInfo info;
        if (!HasXrayStream()) {
            info.label = QObject::tr("Raw");
            info.level = SecurityLevel::None;
            return info;
        }
        auto stream = GetXrayStream();
        info.transport = stream->IsXdns() ? QStringLiteral("XDNS") : DisplayTransportName(stream->network);
        if (stream->security == "reality") {
            info.label = QObject::tr("Reality");
            info.level = SecurityLevel::Secure;
        } else if (stream->security == "tls") {
            const auto& tls = *stream->TLS;
            info.label = QObject::tr("TLS");
            info.level = SecurityLevel::Secure;
            if (!XrayTlsPinsPeer(tls.pinnedPeerCertSha256, tls.verifyPeerCertByName)) {
                info.caVerified = true;
            }
        } else {
            info.label = QObject::tr("Raw");
            info.level = SecurityLevel::None;
        }
        return info;
    }

    QString outbound::DisplaySecurity()
    {
        auto info = EffectiveSecurity();
        if (info.label.isEmpty()) return {};
        auto text = info.transport.isEmpty() ? info.label
                                             : QStringLiteral("%1+%2").arg(info.transport, info.label);
        if (info.isDangerous()) return QStringLiteral("⚠️ ") + text;
        return text;
    }

    bool outbound::ParseFromLink(const QString& link)
    {
        auto url = QUrl(link);
        if (!url.isValid()) {
            if (!url.errorString().startsWith("Invalid port"))
                return false;
            server_port = 0;
        } else {
            server_port = url.port(0);
        }

        if (url.hasFragment()) name = url.fragment(QUrl::FullyDecoded);
        server = url.host(QUrl::FullyEncoded);
        if (const auto zone = server.indexOf(QStringLiteral("%25")); zone > 0 && server.contains(u':')) {
            server = server.left(zone) + u'%' + PercentDecodeLenient(server.mid(zone + 3));
        }
        const auto query = QUrlQuery(url.query());
        if (query.hasQueryItem("bind_interface")) {
            bind_interface = query.queryItemValue("bind_interface", QUrl::FullyDecoded).trimmed();
        }
        return true;
    }

    bool outbound::ParseFromJson(const QJsonObject& object)
    {
        if (object.isEmpty()) return false;
        if (object.contains("tag")) name = object["tag"].toString();
        if (object.contains("server")) server = toAceHost(object["server"].toString());
        if (object.contains("server_port")) server_port = object["server_port"].toInt();
        if (object.contains("bind_interface")) bind_interface = object["bind_interface"].toString().trimmed();
        return true;
    }

    QString outbound::ExportToLink()
    {
        QUrlQuery query;
        if (!bind_interface.isEmpty()) query.addQueryItem("bind_interface", queryText(bind_interface));
        return query.toString();
    }

    QJsonObject outbound::ExportToJson()
    {
        QJsonObject object;
        if (!name.isEmpty()) object["tag"] = name;
        if (!server.isEmpty()) object["server"] = server;
        if (server_port > 0) object["server_port"] = server_port;
        if (!bind_interface.isEmpty()) object["bind_interface"] = bind_interface;
        return object;
    }

    QJsonObject outbound::ExportIdentity()
    {
        if (server.isEmpty()) return ExportToJson();

        QJsonObject object;
        object["server"] = server;
        object["server_port"] = server_port;
        if (HasXrayStream()) {
            if (auto s = GetXrayStream()->ExportIdentity(); !s.isEmpty()) object["stream"] = s;
        }
        return object;
    }

    void outbound::Validate(Validation::Issues &issues)
    {
        using Validation::Severity;
        const auto add = [&issues](Severity severity, const QString& field, const QString& message, const QString& value = {}) {
            if (!message.isEmpty()) issues.append({severity, field, message, value});
        };
        const auto address = GetAddress().trimmed();
        if (HasServerEndpoint()) {
            if (address.isEmpty()) {
                if (!ServerAddressOptional()) add(Severity::Error, "server", QCoreApplication::translate("Validation", "The server address is missing."));
            } else {
                add(Severity::Error, "server", Validation::Host(address), address);
            }
            if (const auto port = GetPort().trimmed(); Validation::ToInt(port).value_or(0) == 0) {
                if (!ServerPortOptional()) add(Severity::Error, "server_port", QCoreApplication::translate("Validation", "The server port is missing."));
            } else {
                add(Severity::Error, "server_port", Validation::Port(port), port);
            }
        }
        if (HasXrayStream()) GetXrayStream()->Validate(issues, address);
        if (HasXrayMultiplex()) GetXrayMultiplex()->Validate(issues);
    }

    BuildResult outbound::Build()
    {
        return {{}, "Build() not implemented for this outbound"};
    }
}
