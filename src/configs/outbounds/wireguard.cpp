#include "include/configs/outbounds/wireguard.h"

#include <QCoreApplication>
#include <QHostAddress>
#include <QJsonArray>
#include <QRegularExpression>
#include <QUrlQuery>

#include "include/configs/ParseDiagnostics.h"
#include "include/configs/common/utils.h"
#include "include/configs/common/xrayStreamSetting.h"
#include "include/global/Utils.hpp"

#include <limits>

namespace Configs {
    namespace {
        constexpr qint64 kWireguardIntMax = std::numeric_limits<int>::max();

        QString queryVal(const QUrlQuery& query, const QString& key) {
            return query.queryItemValue(key, QUrl::FullyDecoded);
        }

        void splitEndpoint(const QString& endpoint, QString& host, int& port) {
            const auto ep = endpoint.trimmed();
            if (ep.startsWith(u'[')) {
                const auto close = ep.indexOf(u']');
                if (close > 0) {
                    host = ep.mid(1, close - 1);
                    if (close + 1 < ep.size() && ep[close + 1] == u':') {
                        port = ep.mid(close + 2).toInt();
                    }
                    return;
                }
            }
            const auto colon = ep.lastIndexOf(u':');
            if (colon > 0 && ep.indexOf(u':') == colon) {
                host = ep.left(colon);
                port = ep.mid(colon + 1).toInt();
            } else {
                host = ep;
            }
        }
    }

    namespace Checks {
        QString WireguardReserved(const QString& text, QList<int>* bytes) {
            if (bytes != nullptr) bytes->clear();
            QString t = text.trimmed();
            if (t.startsWith(u'[') && t.endsWith(u']')) t = t.mid(1, t.size() - 2).trimmed();
            if (t.isEmpty()) return {};
            static const QRegularExpression separators(QStringLiteral("[\\s,;-]+"));
            QList<int> values;
            for (const auto& part : t.split(separators, Qt::SkipEmptyParts)) {
                const auto value = Validation::ToInt(part);
                if (!value || *value < 0 || *value > 255) {
                    values.clear();
                    break;
                }
                values << int(*value);
            }
            if (values.size() != 3) return QCoreApplication::translate("Validation", "Use three numbers from 0 to 255, for example 12,34,56.");
            if (bytes != nullptr) *bytes = values;
            return {};
        }

        QString WireguardKeepalive(const QString& text) {
            return Validation::Int(text, 0, kWireguardIntMax);
        }
    }

    bool Peer::ParseFromLink(const QString&) { return false; }

    bool Peer::ParseFromJson(const QJsonObject& object) {
        if (object.isEmpty()) return false;
        if (object.contains("endpoint")) {
            splitEndpoint(object["endpoint"].toString(), address, port);
        } else {
            if (object.contains("address")) address = toAceHost(object["address"].toString());
            if (object.contains("port")) port = object["port"].toInt();
        }
        if (object.contains("publicKey")) public_key = object["publicKey"].toString();
        else if (object.contains("public_key")) public_key = object["public_key"].toString();
        if (object.contains("preSharedKey")) pre_shared_key = object["preSharedKey"].toString();
        else if (object.contains("pre_shared_key")) pre_shared_key = object["pre_shared_key"].toString();
        if (object.contains("keepAlive")) persistent_keepalive = QString::number(object["keepAlive"].toInt());
        else if (object.contains("persistent_keepalive_interval")) persistent_keepalive = object["persistent_keepalive_interval"].toVariant().toString();
        if (object.contains("reserved") && object["reserved"].isArray()) {
            reserved = QJsonArray2QListInt(object["reserved"].toArray());
        }
        return true;
    }

    QString Peer::ExportToLink() { return {}; }

    QJsonObject Peer::ExportToJson() {
        QJsonObject obj;
        if (!address.isEmpty()) obj["endpoint"] = ::DisplayAddress(address, port);
        if (!public_key.isEmpty()) obj["publicKey"] = public_key;
        if (!pre_shared_key.isEmpty()) obj["preSharedKey"] = pre_shared_key;
        if (const auto ka = Validation::ToInt(persistent_keepalive); ka && *ka > 0) obj["keepAlive"] = int(*ka);
        return obj;
    }

    BuildResult Peer::Build() {
        return {ExportToJson(), ""};
    }

    bool wireguard::ParseFromLink(const QString& link) {
        auto url = QUrl(link);
        if (!url.isValid()) return false;
        auto query = QUrlQuery(url.query());
        outbound::ParseFromLink(link);
        private_key = url.userName();
        peer->address = server;
        peer->port = server_port > 0 ? server_port : 51820;
        if (query.hasQueryItem("publickey")) peer->public_key = queryVal(query, "publickey");
        if (query.hasQueryItem("presharedkey")) peer->pre_shared_key = queryVal(query, "presharedkey");
        if (query.hasQueryItem("address")) {
            address = queryVal(query, "address").split(',', Qt::SkipEmptyParts);
            for (auto& a : address) a = a.trimmed();
        }
        if (query.hasQueryItem("mtu")) mtu = queryVal(query, "mtu").toInt();
        if (query.hasQueryItem("reserved")) Checks::WireguardReserved(queryVal(query, "reserved"), &peer->reserved);
        if (query.hasQueryItem("keepalive")) peer->persistent_keepalive = queryVal(query, "keepalive");
        finalmask = ReadLinkFinalmask(query);
        return !private_key.isEmpty() && !peer->public_key.isEmpty() && !peer->address.isEmpty();
    }

    bool wireguard::ParseFromJson(const QJsonObject& object) {
        if (object.isEmpty()) return false;
        const bool isXray = object["protocol"].toString() == "wireguard";
        if (!isXray && object["type"].toString() != "wireguard") return false;
        outbound::ParseFromJson(object);
        if (isXray) {
            const auto settings = object["settings"].toObject();
            private_key = settings["secretKey"].toString();
            mtu = settings["mtu"].toInt(1420);
            workers = settings["workers"].toInt(0);
            address = JsonStringList(settings["address"], "address");
            if (settings.contains("reserved") && settings["reserved"].isArray()) {
                peer->reserved = QJsonArray2QListInt(settings["reserved"].toArray());
            }
            if (const auto peers = settings["peers"].toArray(); !peers.isEmpty()) {
                peer->ParseFromJson(peers.at(0).toObject());
            }
            const auto stream = object["streamSettings"].toObject();
            if (auto iface = stream["sockopt"].toObject()["interface"].toString(); !iface.isEmpty()) {
                bind_interface = iface;
            }
            if (stream["finalmask"].isObject()) {
                finalmask = stream["finalmask"].toObject();
                UpgradeXrayFinalmask(finalmask);
            }
            return true;
        }
        private_key = object["private_key"].toString();
        mtu = object["mtu"].toInt(1420);
        address = JsonStringList(object["address"], "address");
        if (const auto peers = object["peers"].toArray(); !peers.isEmpty()) {
            peer->ParseFromJson(peers.at(0).toObject());
        }
        if (object["finalmask"].isObject()) {
            finalmask = object["finalmask"].toObject();
            UpgradeXrayFinalmask(finalmask);
        }
        return true;
    }

    QString wireguard::ExportToLink() {
        QUrl url;
        QUrlQuery query;
        url.setScheme("wg");
        url.setUserName(private_key);
        url.setHost(peer->address);
        url.setPort(peer->port);
        if (!name.isEmpty()) url.setFragment(name, QUrl::DecodedMode);
        if (!peer->public_key.isEmpty()) query.addQueryItem("publickey", queryLiteral(peer->public_key));
        if (!peer->pre_shared_key.isEmpty()) query.addQueryItem("presharedkey", queryLiteral(peer->pre_shared_key));
        if (!address.isEmpty()) query.addQueryItem("address", queryText(address.join(',')));
        if (mtu > 0) query.addQueryItem("mtu", QString::number(mtu));
        if (!peer->reserved.isEmpty()) {
            QStringList res;
            for (int b : peer->reserved) res << QString::number(b);
            query.addQueryItem("reserved", res.join(','));
        }
        if (!peer->persistent_keepalive.isEmpty()) query.addQueryItem("keepalive", queryText(peer->persistent_keepalive));
        if (!finalmask.isEmpty()) query.addQueryItem(QStringLiteral("fm"), queryLiteral(QJsonObject2QString(finalmask, true)));
        mergeUrlQuery(query, outbound::ExportToLink());
        if (!query.isEmpty()) url.setQuery(query);
        return url.toString(QUrl::FullyEncoded);
    }

    QJsonObject wireguard::ExportToJson() {
        QJsonObject settings{
            {"secretKey", private_key},
            {"address", QListStr2QJsonArray(address)},
            {"peers", QJsonArray{peer->ExportToJson()}},
        };
        if (mtu > 0) settings["mtu"] = mtu;
        if (workers > 0) settings["workers"] = workers;
        if (peer->reserved.size() == 3) settings["reserved"] = QListInt2QJsonArray(peer->reserved);
        QJsonObject object{
            {"protocol", "wireguard"},
            {"settings", settings},
        };
        if (!name.isEmpty()) object["tag"] = name;
        QJsonObject streamObj;
        if (!finalmask.isEmpty()) streamObj["finalmask"] = finalmask;
        streamObj = WithXrayBindInterface(streamObj, bind_interface);
        if (!streamObj.isEmpty()) object["streamSettings"] = streamObj;
        return object;
    }

    QJsonObject wireguard::ExportIdentity() {
        return QJsonObject{
            {"endpoint", ::DisplayAddress(peer->address, peer->port)},
            {"publicKey", peer->public_key},
        };
    }

    BuildResult wireguard::Build() {
        auto obj = ExportToJson();
        obj.remove("tag");
        auto settings = obj["settings"].toObject();
        // Always use Xray's userspace netstack; kernel TUN on Linux creates a wg interface without IPv4 routes and conflicts with TUN mode.
        settings["noKernelTun"] = true;
        obj["settings"] = settings;
        return {obj, ""};
    }

    void wireguard::SetPort(int newPort) { peer->port = newPort; }
    QString wireguard::GetPort() { return QString::number(peer->port); }
    void wireguard::SetAddress(QString newAddr) { peer->address = std::move(newAddr); }
    QString wireguard::GetAddress() { return peer->address; }
    QString wireguard::DisplayAddress() { return ::DisplayAddress(peer->address, peer->port); }
    QString wireguard::DisplayType() { return "WireGuard"; }

    SecurityInfo wireguard::GetSecurity() {
        SecurityInfo info;
        info.label = QObject::tr("Encrypted");
        info.level = SecurityLevel::Secure;
        return info;
    }

    void wireguard::Validate(Validation::Issues& issues) {
        outbound::Validate(issues);
        using Validation::Severity;
        if (auto msg = Validation::Base64Key(private_key, 32); !msg.isEmpty()) issues.append({Severity::Error, "secretKey", msg});
        if (auto msg = Validation::Base64Key(peer->public_key, 32); !msg.isEmpty()) issues.append({Severity::Error, "publicKey", msg});
        if (!peer->pre_shared_key.isEmpty()) {
            if (auto msg = Validation::Base64Key(peer->pre_shared_key, 32); !msg.isEmpty()) issues.append({Severity::Error, "preSharedKey", msg});
        }
        if (auto msg = Checks::WireguardKeepalive(peer->persistent_keepalive); !msg.isEmpty()) {
            issues.append({Severity::Error, "keepAlive", msg, peer->persistent_keepalive});
        }
        Checks::XrayFinalmask(issues, QStringLiteral("streamSettings.finalmask."), finalmask, false);
    }
}
