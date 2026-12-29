#include "include/configs/outbounds/custom.h"

#include "include/configs/common/utils.h"
#include "include/configs/outbounds/xrayVless.h"
#include "include/global/Utils.hpp"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <optional>

namespace Configs
{
    bool IsXrayInfraProtocol(const QString& protocol)
    {
        static const QStringList infra = {"freedom", "direct", "blackhole", "block", "dns", "loopback"};
        return infra.contains(protocol);
    }

    namespace
    {
        QStringList keysNamed(const QJsonObject& o, const QString& name)
        {
            QStringList keys;
            for (const auto& key : o.keys()) {
                if (key.compare(name, Qt::CaseInsensitive) == 0) keys << key;
            }
            return keys;
        }

        QJsonValue customValueNamed(const QJsonObject& o, const QString& name)
        {
            const auto keys = keysNamed(o, name);
            return keys.isEmpty() ? QJsonValue() : o.value(keys.first());
        }

        QJsonValue xrayAgreed(const QJsonObject& o, const QString& name)
        {
            const auto keys = keysNamed(o, name);
            for (const auto& key : keys) {
                if (o.value(key) != o.value(keys.first())) return QJsonValue(QJsonValue::Undefined);
            }
            return keys.isEmpty() ? QJsonValue(QJsonValue::Undefined) : o.value(keys.first());
        }

        QString xrayTransport(const QJsonObject& stream)
        {
            const auto method = customValueNamed(stream, "method").toString();
            return method.isEmpty() ? customValueNamed(stream, "network").toString() : method;
        }

        std::optional<QString> xrayAgreedName(const QStringList& lowerCased)
        {
            if (lowerCased.isEmpty()) return QString();
            if (lowerCased.count(lowerCased.first()) != lowerCased.size()) return std::nullopt;
            return lowerCased.first();
        }

        std::optional<QString> xrayAgreedProtocol(const QJsonObject& o)
        {
            QStringList protocols;
            for (const auto& key : keysNamed(o, "protocol")) protocols << o.value(key).toString().toLower();
            return xrayAgreedName(protocols);
        }

        std::optional<bool> xrayInlinePeer(const QJsonObject& settings)
        {
            bool set = false;
            bool unset = false;
            for (const auto& key : keysNamed(settings, "address")) (settings.value(key).isNull() ? unset : set) = true;
            if (set && unset) return std::nullopt;
            return set;
        }

        QJsonObject xrayPeer(const QJsonObject& settings, const QString& protocol)
        {
            const auto inlinePeer = xrayInlinePeer(settings);
            if (!inlinePeer) return {};
            if (*inlinePeer) return settings;
            const auto list = protocol == "vmess" || protocol == "vless" ? QStringLiteral("vnext") : QStringLiteral("servers");
            return xrayAgreed(settings, list).toArray().at(0).toObject();
        }

        QJsonObject xrayOutboundPeer(const QJsonObject& o)
        {
            const auto protocol = xrayAgreedProtocol(o);
            if (!protocol || protocol->isEmpty()) return {};
            return xrayPeer(xrayAgreed(o, "settings").toObject(), *protocol);
        }

        QString xrayVlessEncryption(const QJsonObject& settings)
        {
            const auto inlinePeer = xrayInlinePeer(settings);
            if (!inlinePeer) return {};
            const auto user = *inlinePeer ? settings : xrayAgreed(xrayPeer(settings, "vless"), "users").toArray().at(0).toObject();
            return xrayAgreed(user, "encryption").toString();
        }

        QString xrayOutboundAddress(const QJsonObject& o)
        {
            return xrayAgreed(xrayOutboundPeer(o), "address").toString();
        }

        SecurityInfo xrayOutboundSecurity(const QJsonObject& o)
        {
            const auto agreedProtocol = xrayAgreedProtocol(o);
            if (agreedProtocol && (agreedProtocol->isEmpty() || IsXrayInfraProtocol(*agreedProtocol))) return {};
            const auto protocol = agreedProtocol.value_or(QString());

            QList<QJsonObject> streams;
            bool streamsKnown = true;
            for (const auto& key : keysNamed(o, "streamSettings")) {
                streamsKnown = streamsKnown && o.value(key).isObject();
                streams << o.value(key).toObject();
            }
            SecurityInfo info;
            const auto network = NormalizeXrayNetwork(xrayTransport(streams.value(0)));
            info.transport = network == "kcp" && XrayFinalmaskHasXdns(customValueNamed(streams.value(0), "finalmask").toObject())
                                 ? QStringLiteral("XDNS")
                                 : DisplayTransportName(network);

            QStringList securities;
            for (const auto& stream : streams) {
                for (const auto& key : keysNamed(stream, "security")) securities << stream.value(key).toString().toLower();
            }
            const auto security = streamsKnown ? xrayAgreedName(securities).value_or(QString()) : QString();
            if (security == "reality") {
                info.label = QObject::tr("Reality");
                info.level = SecurityLevel::Secure;
            } else if (security == "tls") {
                const bool insecure = XrayStreamProtection(streams) == XrayProtection::Unverified;
                info.label = insecure ? QObject::tr("Insecure TLS") : QObject::tr("TLS");
                info.level = insecure ? SecurityLevel::Weak : SecurityLevel::Secure;
            } else {
                info.label = QObject::tr("Raw");
                info.level = SecurityLevel::None;
            }
            const auto ssMethod = XrayLower(xrayAgreed(xrayOutboundPeer(o), "method").toString());
            const bool encrypts = (protocol == "shadowsocks" && !ssMethod.isEmpty() && ssMethod != "none" && ssMethod != "plain")
                                  || protocol == "wireguard"
                                  || (protocol == "vless" && IsVlessEncrypted(xrayVlessEncryption(xrayAgreed(o, "settings").toObject())));
            if (!encrypts) info = WithXrayDownloadLeg(info, xrayOutboundAddress(o), XrayDownloadLeg(o));
            if (info.level == SecurityLevel::Secure) return info;
            if (encrypts) {
                info.label = QObject::tr("Encrypted");
                info.level = SecurityLevel::Secure;
                return info;
            }
            if (protocol == "vmess" && info.level == SecurityLevel::None) {
                info.label = QObject::tr("Insecure");
                info.level = SecurityLevel::Weak;
            }
            return info;
        }

        SecurityInfo analyzeXrayOutbound(const QJsonObject& o)
        {
            return WithPrivateServer(xrayOutboundSecurity(o), xrayOutboundAddress(o));
        }

        QJsonObject xrayOutboundIdentity(const QJsonObject& o)
        {
            const auto protocol = o["protocol"].toString();
            if (protocol.isEmpty() || IsXrayInfraProtocol(protocol)) return {};
            QJsonObject id;
            id["protocol"] = protocol;
            if (const auto peer = xrayOutboundPeer(o); !peer.isEmpty()) {
                id.insert("server", xrayAgreed(peer, "address"));
                id.insert("server_port", xrayAgreed(peer, "port"));
            }
            const auto stream = o["streamSettings"].toObject();
            QJsonObject sid;
            if (const auto network = xrayTransport(stream); !network.isEmpty()) sid["network"] = network;
            const auto security = stream["security"].toString();
            if (!security.isEmpty()) sid["security"] = security;
            if (security == "reality") {
                const auto r = stream["realitySettings"].toObject();
                if (r.contains("serverName")) sid["sni"] = r["serverName"];
                if (r.contains("fingerprint")) sid["fingerprint"] = r["fingerprint"];
            } else if (security == "tls") {
                const auto t = stream["tlsSettings"].toObject();
                if (t.contains("serverName")) sid["sni"] = t["serverName"];
                if (t.contains("fingerprint")) sid["fingerprint"] = t["fingerprint"];
            }
            if (!sid.isEmpty()) id["stream"] = sid;
            return id;
        }

        QJsonObject firstXrayEgress(const QJsonArray& outbounds)
        {
            for (const auto& v : outbounds) {
                if (auto obj = v.toObject(); !IsXrayInfraProtocol(obj["protocol"].toString())) return obj;
            }
            return {};
        }

        bool isBlank(const QJsonValue& value)
        {
            return value.isNull() || value.isUndefined() || (value.isString() && value.toString().isEmpty()) ||
                   (value.isArray() && value.toArray().isEmpty()) || (value.isObject() && value.toObject().isEmpty());
        }

        bool stripNamed(QJsonObject& o, const QString& name, const QString& at, const QString& message, bool showValue,
                        Validation::Issues& issues)
        {
            bool removed = false;
            for (const auto& key : keysNamed(o, name)) {
                if (isBlank(o.value(key))) continue;
                issues << Validation::Issue{Validation::Severity::Warning, at + key, message, showValue ? o.value(key).toString() : QString()};
                o.remove(key);
                removed = true;
            }
            return removed;
        }

        template <typename Edit>
        bool editObjectNamed(QJsonObject& o, const QString& name, const QString& at, Edit&& edit)
        {
            bool changed = false;
            for (const auto& key : keysNamed(o, name)) {
                auto inner = o.value(key).toObject();
                if (!edit(inner, at + key + QLatin1Char('.'))) continue;
                o[key] = inner;
                changed = true;
            }
            return changed;
        }

        template <typename Edit>
        bool editListNamed(QJsonObject& o, const QString& name, const QString& at, Edit&& edit)
        {
            bool changed = false;
            for (const auto& key : keysNamed(o, name)) {
                auto items = o.value(key).toArray();
                bool listChanged = false;
                for (qsizetype i = 0; i < items.size(); ++i) {
                    auto item = items.at(i).toObject();
                    if (!edit(item, QStringLiteral("%1%2[%3].").arg(at, key).arg(i))) continue;
                    items.replace(i, item);
                    listChanged = true;
                }
                if (!listChanged) continue;
                o[key] = items;
                changed = true;
            }
            return changed;
        }

        QString opensPortMessage()
        {
            return QCoreApplication::translate("Validation", "Removed from the imported configuration: it would open a port on this computer that other devices could reach.");
        }

        QString writesFileMessage()
        {
            return QCoreApplication::translate("Validation", "Removed from the imported configuration: it would write a file on this computer at a path the sender chose.");
        }

        QString xrayReverseMessage()
        {
            return QCoreApplication::translate("Validation", "Removed the reverse proxy from the imported configuration: it would let the server reach this computer and its network.");
        }

        bool stripXrayFilePath(QJsonObject& o, const QString& name, const QString& at, Validation::Issues& issues)
        {
            bool removed = false;
            for (const auto& key : keysNamed(o, name)) {
                const auto value = o.value(key);
                if (isBlank(value) || value.toString() == "none") continue;
                issues << Validation::Issue{Validation::Severity::Warning, at + key, writesFileMessage(), value.toString()};
                o.remove(key);
                removed = true;
            }
            return removed;
        }

        bool stripXrayKeyLog(QJsonObject& stream, const QString& at, Validation::Issues& issues)
        {
            bool removed = false;
            for (const auto& name : {QStringLiteral("tlsSettings"), QStringLiteral("realitySettings")}) {
                removed |= editObjectNamed(stream, name, at, [&](QJsonObject& security, const QString& securityAt) {
                    return stripXrayFilePath(security, "masterKeyLog", securityAt, issues);
                });
            }
            const auto stripDownload = [&](QJsonObject& o, const QString& oAt) {
                return editObjectNamed(o, "downloadSettings", oAt, [&](QJsonObject& download, const QString& downloadAt) {
                    return stripXrayKeyLog(download, downloadAt, issues);
                });
            };
            for (const auto& name : {QStringLiteral("xhttpSettings"), QStringLiteral("splithttpSettings")}) {
                removed |= editObjectNamed(stream, name, at, [&](QJsonObject& xhttp, const QString& xhttpAt) {
                    bool changed = stripDownload(xhttp, xhttpAt);
                    changed |= editObjectNamed(xhttp, "extra", xhttpAt, stripDownload);
                    return changed;
                });
            }
            removed |= editObjectNamed(stream, "finalmask", at, [&](QJsonObject& finalmask, const QString& finalmaskAt) {
                return StripXrayFinalmaskKeyLog(finalmask, finalmaskAt, issues);
            });
            return removed;
        }

        bool stripXrayOutbound(QJsonObject& outbound, const QString& at, Validation::Issues& issues)
        {
            bool removed = editObjectNamed(outbound, "settings", at, [&](QJsonObject& settings, const QString& settingsAt) {
                return stripNamed(settings, "reverse", settingsAt, xrayReverseMessage(), false, issues);
            });
            removed |= editObjectNamed(outbound, "streamSettings", at, [&](QJsonObject& stream, const QString& streamAt) {
                return stripXrayKeyLog(stream, streamAt, issues);
            });
            return removed;
        }

        bool stripXrayExposure(QJsonObject& root, Validation::Issues& issues)
        {
            bool removed = false;
            if (KeepXrayClientListener(root)) {
                issues << Validation::Issue{Validation::Severity::Warning, QStringLiteral("inbounds"),
                                            QCoreApplication::translate("Validation", "Removed the inbounds from the imported configuration: Throne adds its own local inbound, and these could let other devices connect through this computer."),
                                            QString()};
                removed = true;
            }
            removed |= stripNamed(root, "api", {}, opensPortMessage(), false, issues);
            removed |= stripNamed(root, "metrics", {}, opensPortMessage(), false, issues);
            removed |= stripNamed(root, "reverse", {}, xrayReverseMessage(), false, issues);
            removed |= stripNamed(root, "env", {},
                                  QCoreApplication::translate("Validation", "Removed the environment variables from the imported configuration: they would apply to Throne's core and to the programs it starts."),
                                  false, issues);
            removed |= stripNamed(root, "geodata", {},
                                  QCoreApplication::translate("Validation", "Removed the geodata updater from the imported configuration: it would download files from addresses the sender chose and replace files in Throne's folder."),
                                  false, issues);
            removed |= editObjectNamed(root, "routing", {}, [&](QJsonObject& routing, const QString& at) {
                return editListNamed(routing, "rules", at, [&](QJsonObject& rule, const QString& ruleAt) {
                    return stripNamed(rule, "webhook", ruleAt,
                                      QCoreApplication::translate("Validation", "Removed the webhook from this routing rule: it would send the details of every matching connection to an address the sender chose."),
                                      false, issues);
                });
            });
            removed |= editObjectNamed(root, "log", {}, [&](QJsonObject& log, const QString& at) {
                bool changed = stripXrayFilePath(log, "access", at, issues);
                changed |= stripXrayFilePath(log, "error", at, issues);
                return changed;
            });
            removed |= editListNamed(root, "outbounds", {}, [&](QJsonObject& outbound, const QString& at) {
                return stripXrayOutbound(outbound, at, issues);
            });
            return removed;
        }

        bool hasJsonComment(const QString& text)
        {
            bool inString = false;
            for (qsizetype i = 0; i < text.size(); ++i) {
                const auto c = text.at(i);
                if (inString) {
                    if (c == u'\\') ++i;
                    else if (c == u'"') inString = false;
                } else if (c == u'"') {
                    inString = true;
                } else if (c == u'/' && i + 1 < text.size() && (text.at(i + 1) == u'/' || text.at(i + 1) == u'*')) {
                    return true;
                }
            }
            return false;
        }
    } // namespace

    bool StripXrayStreamKeyLog(QJsonObject& stream, const QString& at, Validation::Issues& issues)
    {
        return stripXrayKeyLog(stream, at, issues);
    }

    namespace Checks {
        QString CustomConfig(const QString& subtype, const QString& text)
        {
            if (auto message = Validation::JsonObject(text, Validation::Empty::Required); !message.isEmpty()) {
                if (!hasJsonComment(text)) return message;
                return message + QLatin1Char(' ') + QCoreApplication::translate("Validation", "Comments are not allowed in the JSON.");
            }
            const auto root = QJsonDocument::fromJson(text.toUtf8()).object();
            if (subtype == Custom::CustomXrayOutbound && customValueNamed(root, "protocol").toString().trimmed().isEmpty()) {
                return QCoreApplication::translate("Validation", "Add the protocol, for example \"protocol\": \"vless\".");
            }
            if (subtype == Custom::CustomXrayFullConfig) {
                if (const auto outbounds = customValueNamed(root, "outbounds"); !outbounds.isUndefined() && !outbounds.isArray()) {
                    return QCoreApplication::translate("Validation", "\"outbounds\" must be a list, for example \"outbounds\": [].");
                }
            }
            return {};
        }
    }

    void Custom::Validate(Validation::Issues& issues)
    {
        outbound::Validate(issues);
        const QStringList subtypes{CustomXrayOutbound, CustomXrayFullConfig};
        if (!subtypes.contains(type)) {
            auto subtypeMessage = Validation::OneOf(type, subtypes, Validation::Empty::Required);
            if (subtypeMessage.isEmpty()) subtypeMessage = QCoreApplication::translate("Validation", "Must not contain spaces.");
            issues << Validation::Issue{Validation::Severity::Error, "subtype", subtypeMessage, type};
            return;
        }
        if (const auto message = Checks::CustomConfig(type, config); !message.isEmpty()) {
            issues << Validation::Issue{Validation::Severity::Error, "config", message, {}};
        }
        const auto root = QString2QJsonObject(config);
        if (type == CustomXrayOutbound) {
            Checks::XrayXHTTPDownloadLeg(issues, {}, root);
        } else if (type == CustomXrayFullConfig) {
            for (const auto& key : keysNamed(root, "outbounds")) {
                const auto items = root.value(key).toArray();
                for (qsizetype i = 0; i < items.size(); ++i) {
                    Checks::XrayXHTTPDownloadLeg(issues, QStringLiteral("%1[%2].").arg(key).arg(i), items.at(i).toObject());
                }
            }
        }
    }

    QString Custom::GetAddress()
    {
        if (type == CustomXrayOutbound) return xrayOutboundAddress(QString2QJsonObject(config));
        return {};
    }

    QString Custom::DisplayAddress()
    {
        if (type == CustomXrayOutbound) {
            if (const auto peer = xrayOutboundPeer(QString2QJsonObject(config)); !peer.isEmpty()) {
                return ::DisplayAddress(xrayAgreed(peer, "address").toString(), xrayAgreed(peer, "port").toInt());
            }
        }
        return {};
    }

    SecurityInfo Custom::GetSecurity()
    {
        if (type == CustomXrayOutbound) {
            return analyzeXrayOutbound(QString2QJsonObject(config));
        }
        if (type == CustomXrayFullConfig) {
            const auto obj = QString2QJsonObject(config);
            const auto egress = firstXrayEgress(obj["outbounds"].toArray());
            return egress.isEmpty() ? SecurityInfo{} : analyzeXrayOutbound(egress);
        }
        return {};
    }

    QJsonObject Custom::ExportIdentity()
    {
        QJsonObject ob;
        if (type == CustomXrayOutbound) {
            ob = xrayOutboundIdentity(QString2QJsonObject(config));
        } else if (type == CustomXrayFullConfig) {
            const auto obj = QString2QJsonObject(config);
            const auto egress = firstXrayEgress(obj["outbounds"].toArray());
            if (!egress.isEmpty()) ob = xrayOutboundIdentity(egress);
        }
        if (ob.isEmpty()) return ExportToJson();
        return QJsonObject{{"subtype", type}, {"ob", ob}};
    }

    void Custom::StripForeignState(Validation::Issues& issues)
    {
        auto root = QString2QJsonObject(config);
        bool removed = false;
        if (type == CustomXrayOutbound) {
            removed = stripXrayOutbound(root, {}, issues);
        } else if (type == CustomXrayFullConfig) {
            removed = stripXrayExposure(root, issues);
        }
        if (removed) config = QJsonObject2QString(root, false);
    }
}
