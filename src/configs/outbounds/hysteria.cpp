#include "include/configs/outbounds/hysteria.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QRegularExpression>
#include <QUrl>
#include <QUrlQuery>

#include <algorithm>
#include <cmath>
#include <limits>
#include <optional>
#include <utility>

#include "include/configs/ParseDiagnostics.h"
#include "include/configs/common/utils.h"
#include "include/global/Utils.hpp"

namespace Configs {
    namespace {
        constexpr qint64 kNsPerSec = 1000LL * 1000 * 1000;
        constexpr qint64 kHysteriaMinHopNs = 5LL * kNsPerSec;

        void hysteriaReport(Validation::Issues &issues, const QString &field, const QString &message,
                            Validation::Severity severity = Validation::Severity::Error, const QString &value = {}) {
            if (!message.isEmpty()) issues << Validation::Issue{severity, field, message, value};
        }

        std::optional<Validation::PortRangeStyle> hysteriaRangeStyle(const QString &item) {
            if (item.contains(u':')) return Validation::PortRangeStyle{Validation::RangeSep::Colon, false, true, false};
            if (item.contains(u'-')) return Validation::PortRangeStyle{Validation::RangeSep::Dash, false, true, false};
            return std::nullopt;
        }

        QString hysteriaHopDuration(const QString &value) {
            const auto trimmed = value.trimmed();
            const bool digits = !trimmed.isEmpty() && std::all_of(trimmed.cbegin(), trimmed.cend(), [](QChar c) {
                return c >= u'0' && c <= u'9';
            });
            return digits ? trimmed + u's' : trimmed;
        }

        QString hysteriaObfsType(const QString &type) {
            const auto t = type.trimmed().toLower();
            return t == u"none" || t == u"plain" ? QString() : t;
        }

        void hysteriaDropBadGeckoSizes(int &minSize, int &maxSize) {
            if (!ParseDiag::Active()) return;
            const auto message = Checks::HysteriaGeckoSizes(minSize, maxSize);
            if (AcceptOptional("obfs.min_packet_size", message, QStringLiteral("%1/%2").arg(minSize).arg(maxSize))) return;
            minSize = 0;
            maxSize = 0;
        }

        QStringList hysteriaNormalizePorts(const QStringList &rawPorts) {
            QStringList out;
            for (const auto &raw : rawPorts) {
                auto item = raw.trimmed();
                if (item.isEmpty()) continue;
                item.replace(u':', u'-');
                out << item;
            }
            return out;
        }

        int hysteriaFirstPort(const QStringList &ports) {
            for (const auto &raw : ports) {
                const auto item = raw.trimmed();
                if (item.isEmpty()) continue;
                const auto part = item.section(QRegularExpression(QStringLiteral("[-:]")), 0, 0).trimmed();
                if (const auto num = Validation::ToInt(part); num && *num >= 1 && *num <= 65535) {
                    return static_cast<int>(*num);
                }
            }
            return 0;
        }

        // Case-insensitive lookup matching Go's encoding/json.
        QJsonValue hysteriaJsonField(const QJsonObject &object, const QString &key) {
            if (const auto it = object.constFind(key); it != object.constEnd()) return it.value();
            for (auto it = object.constBegin(); it != object.constEnd(); ++it) {
                if (it.key().compare(key, Qt::CaseInsensitive) == 0) return it.value();
            }
            return QJsonValue(QJsonValue::Undefined);
        }

        // Xray's Int32Range: integer or "a-b" (reversed bounds swapped); unset is {0, 0}.
        std::optional<std::pair<int, int>> hysteriaXrayRange(const QJsonValue &value) {
            if (value.isUndefined() || value.isNull()) return std::pair{0, 0};
            if (value.isDouble()) {
                const double number = value.toDouble();
                if (number != std::trunc(number) || std::abs(number) > std::numeric_limits<int>::max()) return std::nullopt;
                const int n = static_cast<int>(number);
                return std::pair{n, n};
            }
            if (!value.isString()) return std::nullopt;
            const auto text = value.toString().trimmed();
            if (text.isEmpty()) return std::pair{0, 0};
            static const QRegularExpression range(QStringLiteral("^(\\d{1,9})(?:-(\\d{1,9}))?$"));
            const auto match = range.match(text);
            if (!match.hasMatch()) return std::nullopt;
            const int from = match.captured(1).toInt();
            const int to = match.captured(2).isEmpty() ? from : match.captured(2).toInt();
            return std::pair{std::min(from, to), std::max(from, to)};
        }

        // Converts bandwidth strings like "55", "55Mbps", "1 Gbps" into integer Mbps (rounded down, min 1 when > 0).
        int hysteriaParseBandwidthMbps(const QString &raw, const QString &field = {}) {
            const auto text = raw.trimmed().toLower();
            if (text.isEmpty()) return 0;
            static const QRegularExpression re(QStringLiteral("^(\\d+(?:\\.\\d+)?)\\s*([a-z]*)$"));
            const auto match = re.match(text);
            if (!match.hasMatch()) {
                if (!field.isEmpty()) {
                    ParseDiag::Warn(field, QCoreApplication::translate("Validation", "Invalid bandwidth value \"%1\"; ignored.").arg(raw), raw);
                }
                return 0;
            }
            const double val = match.captured(1).toDouble();
            const QString unit = match.captured(2);
            double mbps = 0;
            if (unit.isEmpty() || unit == "m" || unit == "mb" || unit == "mbps") {
                mbps = val;
            } else if (unit == "b" || unit == "bps") {
                mbps = val / 1e6;
            } else if (unit == "k" || unit == "kb" || unit == "kbps") {
                mbps = val / 1e3;
            } else if (unit == "g" || unit == "gb" || unit == "gbps") {
                mbps = val * 1e3;
            } else if (unit == "t" || unit == "tb" || unit == "tbps") {
                mbps = val * 1e6;
            } else {
                if (!field.isEmpty()) {
                    ParseDiag::Warn(field, QCoreApplication::translate("Validation", "Invalid bandwidth unit \"%1\"; ignored.").arg(unit), raw);
                }
                return 0;
            }
            if (mbps <= 0) return 0;
            const double clamped = std::min(mbps, static_cast<double>(std::numeric_limits<int>::max()));
            return std::max(1, static_cast<int>(std::llround(clamped)));
        }

        int hysteriaJsonBandwidthMbps(const QJsonValue &value, const QString &field = {}) {
            if (value.isString()) return hysteriaParseBandwidthMbps(value.toString(), field);
            if (value.isDouble()) {
                const double bps = value.toDouble();
                if (bps <= 0) return 0;
                return hysteriaParseBandwidthMbps(QString::number(bps, 'f', 0) + QStringLiteral("bps"), field);
            }
            return 0;
        }

        // Normalizes comma-separated SHA-256 certificate pins into lowercase 64-char hex for Xray-core.
        QString hysteriaNormalizePins(const QString &raw) {
            if (raw.trimmed().isEmpty()) return {};
            QStringList out;
            for (const auto &entry : raw.split(u',', Qt::SkipEmptyParts)) {
                auto pin = entry.trimmed();
                if (pin.isEmpty()) continue;
                if (pin.startsWith(QLatin1String("sha256/"), Qt::CaseInsensitive)) {
                    pin = pin.mid(7).trimmed();
                }
                const auto hex = QString(pin).remove(u':').remove(u'-');
                QString normalized;
                if (Validation::Hex(hex, 64, 64, true, Validation::Empty::Required).isEmpty()) {
                    normalized = hex.toLower();
                } else {
                    const auto stdDecoded = QByteArray::fromBase64Encoding(
                        pin.toLatin1(), QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors);
                    const auto urlDecoded = QByteArray::fromBase64Encoding(
                        pin.toLatin1(), QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals | QByteArray::AbortOnBase64DecodingErrors);
                    if (stdDecoded && stdDecoded.decoded.size() == 32) {
                        normalized = QString::fromLatin1(stdDecoded.decoded.toHex());
                    } else if (urlDecoded && urlDecoded.decoded.size() == 32) {
                        normalized = QString::fromLatin1(urlDecoded.decoded.toHex());
                    } else {
                        // Keep invalid raw text so Validate() flags it.
                        normalized = pin;
                    }
                }
                if (!out.contains(normalized)) out << normalized;
            }
            return out.join(u',');
        }

        // IPv6-safe authority port-list extractor: cuts "20000-30000,40000" out so QUrl can parse the host and first port.
        QString hysteriaCutPortList(const QString &link, QString &ports) {
            const auto schemeEnd = link.indexOf(QStringLiteral("://"));
            if (schemeEnd < 0) return link;
            const qsizetype from = schemeEnd + 3;
            qsizetype end = link.size();
            for (qsizetype i = from; i < link.size(); ++i) {
                const auto c = link.at(i);
                if (c == u'/' || c == u'?' || c == u'#') {
                    end = i;
                    break;
                }
            }
            qsizetype host = from;
            if (const auto at = link.lastIndexOf(u'@', end - 1); at >= from) host = at + 1;
            qsizetype colon = -1;
            if (host < end && link.at(host) == u'[') {
                if (const auto closing = link.indexOf(u']', host); closing > host && closing + 1 < end && link.at(closing + 1) == u':') {
                    colon = closing + 1;
                }
            } else if (const auto last = link.lastIndexOf(u':', end - 1); last >= host) {
                colon = last;
            }
            if (colon < 0) return link;
            const auto text = link.mid(colon + 1, end - colon - 1);
            static const QRegularExpression separator(QStringLiteral("[,-]"));
            const auto listed = text.indexOf(separator);
            if (listed < 0) return link;
            ports = text;
            const auto first = text.left(listed).trimmed();
            return link.left(colon) + (Validation::Port(first).isEmpty() ? QStringLiteral(":") + first : QString()) + link.mid(end);
        }

        QString hysteriaDurationToSecondsString(const QString &interval, const QString &intervalMax) {
            const auto parseSec = [](const QString &raw) -> qint64 {
                if (raw.trimmed().isEmpty()) return 0;
                const auto ns = Validation::ParseDurationNs(hysteriaHopDuration(raw));
                if (!ns || *ns <= 0) return 0;
                return std::max<qint64>(1, *ns / kNsPerSec);
            };
            const qint64 minSec = parseSec(interval);
            const qint64 maxSec = parseSec(intervalMax);
            if (minSec > 0 && maxSec > minSec) return QStringLiteral("%1-%2").arg(minSec).arg(maxSec);
            if (minSec > 0) return QString::number(minSec);
            if (maxSec > 0) return QString::number(maxSec);
            return {};
        }

        // Extracts udphop, salamander/gecko, and typed quicParams from an Xray finalmask object.
        // When onlyIfUnset is true (link import), plain query params take precedence.
        void hysteriaExtractFinalmask(hysteria &out, const QJsonObject &finalmask, bool onlyIfUnset) {
            QJsonObject remainder = finalmask;
            QJsonArray keptUdp;
            const auto udp = hysteriaJsonField(finalmask, QStringLiteral("udp")).toArray();
            for (const auto &entry : udp) {
                const auto mask = entry.toObject();
                const auto type = XrayLower(hysteriaJsonField(mask, QStringLiteral("type")).toString());
                const auto settings = hysteriaJsonField(mask, QStringLiteral("settings")).toObject();
                if (type == QLatin1String("salamander")) {
                    const auto pass = hysteriaJsonField(settings, QStringLiteral("password")).toString();
                    const auto size = hysteriaXrayRange(hysteriaJsonField(settings, QStringLiteral("packetSize")));
                    const bool gecko = size && size->second > 0;
                    if (!onlyIfUnset || out.obfs.isEmpty()) out.obfs = pass;
                    if (!onlyIfUnset || out.obfs_type.isEmpty()) out.obfs_type = gecko ? QStringLiteral("gecko") : QStringLiteral("salamander");
                    if (gecko && (!onlyIfUnset || (out.min_packet_size == 0 && out.max_packet_size == 0))) {
                        out.min_packet_size = size->first;
                        out.max_packet_size = size->second;
                    }
                    continue;
                }
                if (type == QLatin1String("udphop")) {
                    const auto remotePorts = hysteriaJsonField(settings, QStringLiteral("remotePorts")).toString().trimmed();
                    if (!remotePorts.isEmpty() && (!onlyIfUnset || out.server_ports.isEmpty())) {
                        out.server_ports = hysteriaNormalizePorts(remotePorts.split(u','));
                    }
                    if (const auto interval = hysteriaXrayRange(hysteriaJsonField(settings, QStringLiteral("interval")));
                        interval && interval->second > 0 && (!onlyIfUnset || out.hop_interval.isEmpty())) {
                        if (interval->first > 0) out.hop_interval = QString::number(interval->first) + u's';
                        if (interval->second > interval->first) out.hop_interval_max = QString::number(interval->second) + u's';
                    }
                    continue;
                }
                keptUdp.append(mask);
            }
            for (const auto &key : remainder.keys()) {
                if (key.compare(QLatin1String("udp"), Qt::CaseInsensitive) == 0) remainder.remove(key);
            }
            if (!keptUdp.isEmpty()) remainder["udp"] = keptUdp;

            QJsonObject keptQuic;
            const auto quic = hysteriaJsonField(finalmask, QStringLiteral("quicParams")).toObject();
            for (auto it = quic.constBegin(); it != quic.constEnd(); ++it) {
                const auto lower = it.key().toLower();
                if (lower == QLatin1String("brutalup")) {
                    if (!onlyIfUnset || out.up_mbps == 0) out.up_mbps = hysteriaJsonBandwidthMbps(it.value());
                } else if (lower == QLatin1String("brutaldown")) {
                    if (!onlyIfUnset || out.down_mbps == 0) out.down_mbps = hysteriaJsonBandwidthMbps(it.value());
                } else if (lower == QLatin1String("bbrprofile")) {
                    const auto profile = it.value().toString().trimmed().toLower();
                    if ((!onlyIfUnset || out.bbr_profile.isEmpty()) && !profile.isEmpty()
                        && KeepOnImport("finalmask.quicParams.bbrProfile", profile, Validation::Rules::OneOf(hysteriaBBRProfiles))) {
                        out.bbr_profile = profile;
                    }
                } else if (lower == QLatin1String("disablechromeparrot")) {
                    if (!onlyIfUnset || !out.disable_chrome_parrot) out.disable_chrome_parrot = it.value().toBool();
                } else {
                    keptQuic[it.key()] = it.value();
                }
            }
            for (const auto &key : remainder.keys()) {
                if (key.compare(QLatin1String("quicParams"), Qt::CaseInsensitive) == 0) remainder.remove(key);
            }
            if (!keptQuic.isEmpty()) remainder["quicParams"] = keptQuic;
            out.extra_finalmask = remainder;
        }

        QJsonObject hysteriaBuildFinalmask(const hysteria &h) {
            QJsonObject finalmask = h.extra_finalmask;
            QJsonArray udp;
            // udphop implements HandleDial(), so Xray requires it at index 0.
            if (!h.server_ports.isEmpty()) {
                QJsonObject hopSettings{
                    {"mode", QStringLiteral("intervalremote")},
                    {"remotePorts", hysteriaNormalizePorts(h.server_ports).join(u',')},
                };
                if (const auto interval = hysteriaDurationToSecondsString(h.hop_interval, h.hop_interval_max); !interval.isEmpty()) {
                    hopSettings["interval"] = interval;
                }
                udp.append(QJsonObject{{"type", QStringLiteral("udphop")}, {"settings", hopSettings}});
            }
            for (const auto &extra : h.extra_finalmask.value(QStringLiteral("udp")).toArray()) {
                udp.append(extra);
            }
            if (h.ObfsActive()) {
                const auto obfsType = h.obfs_type.trimmed().toLower();
                QJsonObject salSettings{{"password", h.obfs}};
                if (obfsType == QLatin1String("gecko")) {
                    const int minSize = h.min_packet_size > 0 ? h.min_packet_size : kHysteriaGeckoDefaultMinPacket;
                    const int maxSize = h.max_packet_size > 0 ? h.max_packet_size : kHysteriaGeckoDefaultMaxPacket;
                    salSettings["packetSize"] = QStringLiteral("%1-%2").arg(minSize).arg(maxSize);
                }
                udp.append(QJsonObject{{"type", QStringLiteral("salamander")}, {"settings", salSettings}});
            }
            if (!udp.isEmpty()) finalmask["udp"] = udp;
            else finalmask.remove(QStringLiteral("udp"));

            QJsonObject quic = finalmask.value(QStringLiteral("quicParams")).toObject();
            if (h.up_mbps > 0) quic["brutalUp"] = QStringLiteral("%1 mbps").arg(h.up_mbps);
            if (h.down_mbps > 0) quic["brutalDown"] = QStringLiteral("%1 mbps").arg(h.down_mbps);
            if (hysteriaBBRProfiles.contains(h.bbr_profile)) quic["bbrProfile"] = h.bbr_profile;
            if (h.disable_chrome_parrot) quic["disableChromeParrot"] = true;
            if (!quic.isEmpty()) finalmask["quicParams"] = quic;
            else finalmask.remove(QStringLiteral("quicParams"));

            return finalmask;
        }
    } // namespace

    namespace Checks {
        QString HysteriaPortItem(const QString &item) {
            const QString t = item.trimmed();
            if (t.isEmpty()) return {};
            const auto style = hysteriaRangeStyle(t);
            return style ? Validation::PortRange(t, *style) : Validation::Port(t);
        }

        QString HysteriaPortItemOrder(const QString &item) {
            const QString t = item.trimmed();
            const auto style = hysteriaRangeStyle(t);
            return style ? Validation::PortRangeOrder(t, *style) : QString();
        }

        QString HysteriaHopInterval(const QString &text) {
            return Validation::Duration(hysteriaHopDuration(text));
        }

        QString HysteriaHopMinimum(bool hopping, const QString &interval) {
            if (!hopping || interval.trimmed().isEmpty()) return {};
            const auto ns = Validation::ParseDurationNs(hysteriaHopDuration(interval));
            if (!ns || *ns >= kHysteriaMinHopNs) return {};
            return QCoreApplication::translate("Validation", "The hop interval must be at least 5s.");
        }

        QString HysteriaHopMaximum(bool hopping, const QString &interval, const QString &intervalMax) {
            if (!hopping || interval.trimmed().isEmpty() || intervalMax.trimmed().isEmpty()) return {};
            const auto minNs = Validation::ParseDurationNs(hysteriaHopDuration(interval));
            const auto maxNs = Validation::ParseDurationNs(hysteriaHopDuration(intervalMax));
            if (!minNs || !maxNs || *maxNs >= *minNs) return {};
            return QCoreApplication::translate("Validation", "The maximum hop interval must be at least the hop interval.");
        }

        QString HysteriaGeckoSizes(qint64 minSize, qint64 maxSize) {
            if (minSize < 0 || minSize > 2048 || maxSize < 0 || maxSize > 2048) {
                return QCoreApplication::translate("Validation", "Gecko packet sizes must be between 0 and 2048 bytes (0 uses the default 512 / 1200).");
            }
            const qint64 effMin = minSize > 0 ? minSize : kHysteriaGeckoDefaultMinPacket;
            const qint64 effMax = maxSize > 0 ? maxSize : kHysteriaGeckoDefaultMaxPacket;
            if (effMin > effMax) {
                return QCoreApplication::translate("Validation", "Gecko minimum packet size cannot exceed the maximum packet size.");
            }
            return {};
        }
    } // namespace Checks

    bool hysteria::ParseFromLink(const QString &link) {
        QString portList;
        const auto parsedLink = hysteriaCutPortList(link, portList);
        auto url = QUrl(parsedLink);
        if (!url.isValid()) {
            if (url.errorString().startsWith("Invalid port")) {
                ParseDiag::Error("server_port", QCoreApplication::translate("Validation", "Must be a port number from 1 to 65535."));
            }
            return false;
        }
        const auto scheme = url.scheme().toLower();
        if (scheme != QLatin1String("hysteria2") && scheme != QLatin1String("hy2")) return false;

        auto query = QUrlQuery(url.query());
        outbound::ParseFromLink(parsedLink);
        if (!portList.isEmpty()) {
            server_ports = hysteriaNormalizePorts(portList.split(u','));
        }

        password = url.password().isEmpty() ? url.userName() : url.userName() + u':' + url.password();
        if (query.hasQueryItem("obfs-password")) {
            obfs = query.queryItemValue("obfs-password", QUrl::FullyDecoded);
        }

        const auto sizeKey = [&query](const QString &snake, const QString &camel) {
            return query.hasQueryItem(snake) ? snake : query.hasQueryItem(camel) ? camel : QString();
        };
        const auto minKey = sizeKey(QStringLiteral("min_packet_size"), QStringLiteral("minPacketSize"));
        const auto maxKey = sizeKey(QStringLiteral("max_packet_size"), QStringLiteral("maxPacketSize"));
        if (query.hasQueryItem("obfs")) {
            obfs_type = hysteriaObfsType(query.queryItemValue("obfs", QUrl::FullyDecoded));
        } else if (!minKey.isEmpty() || !maxKey.isEmpty()) {
            obfs_type = QStringLiteral("gecko");
        } else if (!obfs.isEmpty()) {
            obfs_type = QStringLiteral("salamander");
        } else {
            obfs_type.clear();
        }
        for (const auto &[key, target] : {std::pair{minKey, &min_packet_size}, std::pair{maxKey, &max_packet_size}}) {
            if (key.isEmpty()) continue;
            const auto value = query.queryItemValue(key, QUrl::FullyDecoded).trimmed();
            if (KeepOnImport(key, value, Validation::Rules::Int(0, 2048))) *target = value.toInt();
        }

        for (const auto *key : {"mport", "mports"}) {
            if (!query.hasQueryItem(key)) continue;
            if (const auto ports = hysteriaNormalizePorts(query.queryItemValue(key, QUrl::FullyDecoded).split(u',')); !ports.isEmpty()) {
                server_ports = ports;
            }
        }
        if (query.hasQueryItem("hop_interval")) {
            const auto raw = query.queryItemValue("hop_interval", QUrl::FullyDecoded).trimmed();
            const auto value = hysteriaHopDuration(raw);
            if (KeepOnImport("hop_interval", value, Validation::Rules::Duration())) hop_interval = value;
        }
        if (query.hasQueryItem("hop_interval_max")) {
            const auto raw = query.queryItemValue("hop_interval_max", QUrl::FullyDecoded).trimmed();
            const auto value = hysteriaHopDuration(raw);
            if (KeepOnImport("hop_interval_max", value, Validation::Rules::Duration())) hop_interval_max = value;
        }
        if (query.hasQueryItem("upmbps")) {
            up_mbps = hysteriaParseBandwidthMbps(query.queryItemValue("upmbps", QUrl::FullyDecoded), QStringLiteral("upmbps"));
        }
        if (query.hasQueryItem("downmbps")) {
            down_mbps = hysteriaParseBandwidthMbps(query.queryItemValue("downmbps", QUrl::FullyDecoded), QStringLiteral("downmbps"));
        }
        ReadChecked(query, QStringLiteral("bbr_profile"), bbr_profile, Validation::Rules::OneOf(hysteriaBBRProfiles));
        ReadQueryFlag(query, QStringLiteral("disable_chrome_parrot"), disable_chrome_parrot);
        ReadQueryInt(query, QStringLiteral("udp_idle_timeout"), udp_idle_timeout, 2, 600);

        tls->ParseFromLink(parsedLink);
        tls->pinnedPeerCertSha256 = hysteriaNormalizePins(tls->pinnedPeerCertSha256);

        if (const auto dm = query.queryItemValue("dialMode", QUrl::FullyDecoded).trimmed(); !dm.isEmpty()) {
            sockopt["dialMode"] = dm;
        }
        if (query.hasQueryItem("fm") || query.hasQueryItem("finalmask")) {
            hysteriaExtractFinalmask(*this, ReadLinkFinalmask(query), true);
        }

        if (obfs_type == QLatin1String("gecko")) hysteriaDropBadGeckoSizes(min_packet_size, max_packet_size);
        if (server_port == 0 && server_ports.isEmpty()) server_port = 443;
        return true;
    }

    bool hysteria::ParseFromJson(const QJsonObject &object) {
        if (object.isEmpty()) return false;
        const bool isXray = object["protocol"].toString() == QLatin1String("hysteria");
        const bool isLegacy = object["type"].toString() == QLatin1String("hysteria2");
        if (!isXray && !isLegacy) return false;

        outbound::ParseFromJson(object);
        if (isXray) {
            const auto settings = object["settings"].toObject();
            if (settings.contains("address")) server = toAceHost(settings["address"].toString());
            if (settings.contains("port")) server_port = settings["port"].toInt();

            const auto stream = object["streamSettings"].toObject();
            if (stream["hysteriaSettings"].isObject()) {
                const auto hy = stream["hysteriaSettings"].toObject();
                if (hy.contains("auth")) password = hy["auth"].toString();
                if (hy.contains("udpIdleTimeout")) udp_idle_timeout = hy["udpIdleTimeout"].toInt();
            }
            if (stream["tlsSettings"].isObject()) {
                tls->ParseFromJson(stream["tlsSettings"].toObject());
                if (ParseDiag::Active()) tls->pinnedPeerCertSha256 = hysteriaNormalizePins(tls->pinnedPeerCertSha256);
            }
            if (stream["finalmask"].isObject()) {
                auto fm = stream["finalmask"].toObject();
                if (ParseDiag::Active()) UpgradeXrayFinalmask(fm);
                hysteriaExtractFinalmask(*this, fm, false);
            }
            if (stream["sockopt"].isObject()) {
                sockopt = stream["sockopt"].toObject();
                if (auto iface = sockopt.take(QStringLiteral("interface")).toString(); !iface.isEmpty()) {
                    bind_interface = iface;
                }
            }
            return true;
        }

        // Legacy Throne / sing-box JSON format.
        if (object.contains("server_ports")) {
            server_ports = hysteriaNormalizePorts(JsonStringList(object["server_ports"], QStringLiteral("server_ports")));
        }
        if (object.contains("hop_interval")) {
            const auto value = hysteriaHopDuration(object["hop_interval"].toVariant().toString().trimmed());
            if (KeepOnImport("hop_interval", value, Validation::Rules::Duration())) hop_interval = value;
        }
        if (object.contains("hop_interval_max")) {
            const auto value = hysteriaHopDuration(object["hop_interval_max"].toVariant().toString().trimmed());
            if (KeepOnImport("hop_interval_max", value, Validation::Rules::Duration())) hop_interval_max = value;
        }
        if (object.contains("up_mbps")) up_mbps = object["up_mbps"].toInt();
        if (object.contains("down_mbps")) down_mbps = object["down_mbps"].toInt();
        if (object.contains("password")) password = object["password"].toString();
        if (object["obfs"].isObject()) {
            const auto obfsObj = object["obfs"].toObject();
            if (obfsObj.contains("password")) obfs = obfsObj["password"].toString();
            obfs_type = obfsObj.contains("type") ? hysteriaObfsType(obfsObj["type"].toString()) : QStringLiteral("salamander");
            ReadChecked(obfsObj, QStringLiteral("min_packet_size"), min_packet_size, Validation::Rules::Int(0, 2048), QStringLiteral("obfs."));
            ReadChecked(obfsObj, QStringLiteral("max_packet_size"), max_packet_size, Validation::Rules::Int(0, 2048), QStringLiteral("obfs."));
            if (obfs_type == QLatin1String("gecko")) hysteriaDropBadGeckoSizes(min_packet_size, max_packet_size);
        }
        ReadChecked(object, QStringLiteral("bbr_profile"), bbr_profile, Validation::Rules::OneOf(hysteriaBBRProfiles));
        if (object.contains("disable_chrome_parrot")) disable_chrome_parrot = object["disable_chrome_parrot"].toBool();
        if (object["tls"].isObject()) {
            const auto tlsObj = object["tls"].toObject();
            tls->ParseFromJson(tlsObj);
            if (tls->serverName.isEmpty() && tlsObj.contains("server_name")) tls->serverName = tlsObj["server_name"].toString().trimmed();
            if (tls->pinnedPeerCertSha256.isEmpty() && tlsObj.contains("certificate_sha256")) {
                const auto pins = JsonStringList(tlsObj["certificate_sha256"], QStringLiteral("tls.certificate_sha256"));
                tls->pinnedPeerCertSha256 = hysteriaNormalizePins(pins.join(u','));
            }
            if (tlsObj.contains("insecure")) tls->allowInsecure = tlsObj["insecure"].toBool();
        }
        return true;
    }

    QString hysteria::ExportToLink() {
        QUrl url;
        QUrlQuery query;
        url.setScheme(QStringLiteral("hysteria2"));
        url.setHost(server);
        if (server_port > 0) url.setPort(server_port);
        if (!name.isEmpty()) url.setFragment(name, QUrl::DecodedMode);
        if (password.contains(u':')) {
            url.setUserName(SubStrBefore(password, QStringLiteral(":")));
            url.setPassword(SubStrAfter(password, QStringLiteral(":")));
        } else {
            url.setUserName(password);
        }

        query.addQueryItem(QStringLiteral("security"), QStringLiteral("tls"));
        QUrlQuery tlsQuery(tls->ExportToLink());
        QString pins;
        if (tlsQuery.hasQueryItem(QStringLiteral("pcs"))) {
            pins = tlsQuery.queryItemValue(QStringLiteral("pcs"), QUrl::FullyDecoded);
            tlsQuery.removeAllQueryItems(QStringLiteral("pcs"));
        }
        mergeUrlQuery(query, tlsQuery.toString(QUrl::FullyEncoded));
        if (!pins.isEmpty()) query.addQueryItem(QStringLiteral("pinSHA256"), queryText(pins));

        if (ObfsActive()) {
            const auto obfsType = obfs_type.trimmed().toLower();
            query.addQueryItem(QStringLiteral("obfs"), queryText(obfsType));
            query.addQueryItem(QStringLiteral("obfs-password"), queryText(obfs));
            if (obfsType == QLatin1String("gecko")) {
                if (min_packet_size > 0) query.addQueryItem(QStringLiteral("minPacketSize"), QString::number(min_packet_size));
                if (max_packet_size > 0) query.addQueryItem(QStringLiteral("maxPacketSize"), QString::number(max_packet_size));
            }
        }
        if (!server_ports.isEmpty()) query.addQueryItem(QStringLiteral("mport"), queryText(hysteriaNormalizePorts(server_ports).join(u',')));
        if (!hop_interval.isEmpty()) query.addQueryItem(QStringLiteral("hop_interval"), queryText(hysteriaHopDuration(hop_interval)));
        if (!hop_interval_max.isEmpty()) query.addQueryItem(QStringLiteral("hop_interval_max"), queryText(hysteriaHopDuration(hop_interval_max)));
        if (up_mbps > 0) query.addQueryItem(QStringLiteral("upmbps"), QString::number(up_mbps));
        if (down_mbps > 0) query.addQueryItem(QStringLiteral("downmbps"), QString::number(down_mbps));
        if (!bbr_profile.isEmpty()) query.addQueryItem(QStringLiteral("bbr_profile"), queryText(bbr_profile));
        if (disable_chrome_parrot) query.addQueryItem(QStringLiteral("disable_chrome_parrot"), QStringLiteral("1"));
        if (udp_idle_timeout >= 2 && udp_idle_timeout <= 600) query.addQueryItem(QStringLiteral("udp_idle_timeout"), QString::number(udp_idle_timeout));
        if (const auto dm = sockopt.value(QStringLiteral("dialMode")).toString().trimmed(); !dm.isEmpty()) {
            query.addQueryItem(QStringLiteral("dialMode"), queryText(dm));
        }
        if (!extra_finalmask.isEmpty()) query.addQueryItem(QStringLiteral("fm"), queryLiteral(QJsonObject2QString(extra_finalmask, true)));
        mergeUrlQuery(query, outbound::ExportToLink());
        if (!query.isEmpty()) url.setQuery(query);
        return url.toString(QUrl::FullyEncoded);
    }

    QJsonObject hysteria::ExportToJson() {
        QJsonObject object;
        if (!name.isEmpty()) object["tag"] = name;
        object["protocol"] = QStringLiteral("hysteria");
        object["settings"] = QJsonObject{
            {"version", 2},
            {"address", toAceHost(server)},
            {"port", server_port},
        };
        QJsonObject hySettings{
            {"version", 2},
            {"auth", password},
        };
        if (udp_idle_timeout >= 2 && udp_idle_timeout <= 600) hySettings["udpIdleTimeout"] = udp_idle_timeout;
        QJsonObject streamObj{
            {"network", QStringLiteral("hysteria")},
            {"security", QStringLiteral("tls")},
            {"hysteriaSettings", hySettings},
            {"tlsSettings", tls->ExportToJson()},
        };
        if (const auto finalmask = hysteriaBuildFinalmask(*this); !finalmask.isEmpty()) streamObj["finalmask"] = finalmask;
        if (!sockopt.isEmpty()) streamObj["sockopt"] = sockopt;
        streamObj = WithXrayBindInterface(streamObj, bind_interface);
        object["streamSettings"] = streamObj;
        return object;
    }

    QJsonObject hysteria::ExportIdentity() {
        QJsonObject object{
            {"protocol", QStringLiteral("hysteria")},
            {"server", server},
            {"server_port", server_port},
        };
        if (!server_ports.isEmpty()) object["server_ports"] = hysteriaNormalizePorts(server_ports).join(u',');
        if (ObfsActive()) object["obfs_type"] = obfs_type.trimmed().toLower();
        if (!tls->serverName.isEmpty()) object["sni"] = toAceHost(tls->serverName);
        if (!tls->pinnedPeerCertSha256.isEmpty()) object["pinnedPeerCertSha256"] = tls->pinnedPeerCertSha256;
        return object;
    }

    BuildResult hysteria::Build() {
        const int effectivePort = server_port > 0 ? server_port : hysteriaFirstPort(server_ports);
        if (effectivePort <= 0 || effectivePort > 65535) {
            return {{}, QCoreApplication::translate("Validation", "The server port is missing.")};
        }
        QJsonObject object;
        object["protocol"] = QStringLiteral("hysteria");
        object["settings"] = QJsonObject{
            {"version", 2},
            {"address", toAceHost(server)},
            {"port", effectivePort},
        };
        QJsonObject hySettings{
            {"version", 2},
            {"auth", password},
        };
        if (udp_idle_timeout >= 2 && udp_idle_timeout <= 600) hySettings["udpIdleTimeout"] = udp_idle_timeout;
        auto tlsObj = tls->Build().object;
        if (tls->fingerprint.isEmpty()) tlsObj.remove(QStringLiteral("fingerprint"));
        QJsonObject streamObj{
            {"network", QStringLiteral("hysteria")},
            {"security", QStringLiteral("tls")},
            {"hysteriaSettings", hySettings},
            {"tlsSettings", tlsObj},
        };
        if (const auto finalmask = hysteriaBuildFinalmask(*this); !finalmask.isEmpty()) streamObj["finalmask"] = finalmask;
        if (!sockopt.isEmpty()) streamObj["sockopt"] = sockopt;
        streamObj = WithXrayBindInterface(streamObj, bind_interface);
        object["streamSettings"] = streamObj;
        return {object, {}};
    }

    QString hysteria::DisplayType() {
        return QStringLiteral("Hysteria2");
    }

    SecurityInfo hysteria::GetSecurity() {
        SecurityInfo info;
        info.label = QObject::tr("TLS");
        info.transport = QStringLiteral("QUIC");
        info.level = SecurityLevel::Secure;
        info.caVerified = !XrayTlsPinsPeer(tls->pinnedPeerCertSha256, tls->verifyPeerCertByName);
        return info;
    }

    void hysteria::Validate(Validation::Issues &issues) {
        using Validation::Severity;
        outbound::Validate(issues);
        for (qsizetype i = 0; i < server_ports.size(); ++i) {
            const auto item = server_ports[i].trimmed();
            const auto numbered = [&](const QString &message) {
                return QCoreApplication::translate("Validation", "Item %1 (\"%2\"): %3").arg(QString::number(i + 1), item, message);
            };
            if (const auto message = Checks::HysteriaPortItem(item); !message.isEmpty()) {
                hysteriaReport(issues, QStringLiteral("server_ports"), numbered(message));
            } else if (const auto order = Checks::HysteriaPortItemOrder(item); !order.isEmpty()) {
                hysteriaReport(issues, QStringLiteral("server_ports"), numbered(order), Severity::Warning);
            }
        }
        const bool hopping = !server_ports.isEmpty();
        hysteriaReport(issues, QStringLiteral("hop_interval"), Checks::HysteriaHopInterval(hop_interval));
        hysteriaReport(issues, QStringLiteral("hop_interval"), Checks::HysteriaHopMinimum(hopping, hop_interval));
        hysteriaReport(issues, QStringLiteral("hop_interval_max"), Checks::HysteriaHopInterval(hop_interval_max));
        hysteriaReport(issues, QStringLiteral("hop_interval_max"), Checks::HysteriaHopMaximum(hopping, hop_interval, hop_interval_max));
        if (ObfsActive()) {
            const auto type = obfs_type.trimmed().toLower();
            if (const auto message = Validation::OneOf(type, hysteriaObfsTypes); !message.isEmpty()) {
                hysteriaReport(issues, QStringLiteral("obfs.type"), message, Severity::Error, obfs_type);
            } else if (type == QLatin1String("gecko")) {
                hysteriaReport(issues, QStringLiteral("obfs.min_packet_size"), Checks::HysteriaGeckoSizes(min_packet_size, max_packet_size));
            }
        }
        if (!bbr_profile.isEmpty()) {
            hysteriaReport(issues, QStringLiteral("bbr_profile"), Validation::OneOf(bbr_profile, hysteriaBBRProfiles), Severity::Error, bbr_profile);
        }
        if (udp_idle_timeout != 0 && (udp_idle_timeout < 2 || udp_idle_timeout > 600)) {
            hysteriaReport(issues, QStringLiteral("udp_idle_timeout"),
                           QCoreApplication::translate("Validation", "UDP idle timeout must be between 2 and 600 seconds."),
                           Severity::Error, QString::number(udp_idle_timeout));
        }

        const QString tlsKey = QStringLiteral("streamSettings.tlsSettings.");
        hysteriaReport(issues, tlsKey + "serverName", Checks::ServerName(tls->serverName), Severity::Warning, tls->serverName);
        hysteriaReport(issues, tlsKey + "pinnedPeerCertSha256", Checks::XrayPinnedSha256(tls->pinnedPeerCertSha256));
        hysteriaReport(issues, tlsKey + "echConfigList",
                       Checks::XrayEchConfigList(tls->echConfigList, tls->serverName.isEmpty() ? server : tls->serverName), Severity::Warning);
        if (tls->allowInsecure) {
            hysteriaReport(issues, tlsKey + "allowInsecure",
                           QCoreApplication::translate("Validation", "\"allowInsecure\" was removed in Xray-core and is ignored; use \"pinnedPeerCertSha256\" or \"verifyPeerCertByName\" instead."),
                           Severity::Warning);
        }
        if (tls->tlsHandshakeTimeout < 0) {
            hysteriaReport(issues, tlsKey + "tlsHandshakeTimeout",
                           QCoreApplication::translate("Validation", "Cannot be negative."),
                           Severity::Error, QString::number(tls->tlsHandshakeTimeout));
        }
        if (!extra_finalmask.isEmpty()) {
            Checks::XrayFinalmask(issues, QStringLiteral("streamSettings.finalmask."), extra_finalmask, false);
        }
    }
}
