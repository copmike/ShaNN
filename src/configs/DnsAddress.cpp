#include "include/configs/DnsAddress.h"

#include "include/global/Validation.hpp"

#include <QCoreApplication>
#include <QHostAddress>
#include <QRegularExpression>
#include <QUrl>

namespace Configs
{
    bool ParsePredefinedDNS(const QStringList &lines, QList<PredefinedDNSEntry> &out, QString *error)
    {
        out.clear();
        QHash<QString, qsizetype> byDomain;
        for (qsizetype i = 0; i < lines.size(); ++i) {
            QString line = lines[i];
            if (const auto hash = line.indexOf(u'#'); hash >= 0) line.truncate(hash);
            line = line.trimmed();
            if (line.isEmpty()) continue;

            const auto parts = line.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
            if (parts.size() < 2) {
                if (error != nullptr) {
                    *error = QCoreApplication::translate("Validation", "Line %1: expected an IP address followed by one or more domains.").arg(i + 1);
                }
                return false;
            }
            const QHostAddress addr(parts[0]);
            if (addr.isNull()) {
                if (error != nullptr) {
                    *error = QCoreApplication::translate("Validation", "Line %1: \"%2\" is not a valid IP address.").arg(i + 1).arg(parts[0]);
                }
                return false;
            }
            const bool isV6 = addr.protocol() == QAbstractSocket::IPv6Protocol;
            const QString ip = addr.toString();
            for (qsizetype j = 1; j < parts.size(); ++j) {
                const QString domain = parts[j].trimmed().toLower();
                if (domain.isEmpty()) continue;
                auto it = byDomain.constFind(domain);
                if (it == byDomain.constEnd()) {
                    byDomain.insert(domain, out.size());
                    out.append(PredefinedDNSEntry{domain, {}, {}});
                    it = byDomain.constFind(domain);
                }
                auto &list = isV6 ? out[*it].v6 : out[*it].v4;
                if (!list.contains(ip)) list.append(ip);
            }
        }
        return true;
    }

    bool IsValidDuration(const QString &text)
    {
        const QString t = text.trimmed();
        if (t.isEmpty()) return false;
        return Validation::Duration(t, {Validation::Empty::Required}).isEmpty();
    }

    bool ParseDnsAddress(const QString &text, DnsAddress *out, QString *why)
    {
        const auto fail = [why](const QString &msg) {
            if (why != nullptr) *why = msg;
            return false;
        };
        const QString raw = text.trimmed();
        if (raw.isEmpty()) return fail(QCoreApplication::translate("Validation", "Enter a DNS server address."));

        DnsAddress parsed;
        if (raw.compare(QLatin1String("local"), Qt::CaseInsensitive) == 0 ||
            raw.compare(QLatin1String("localhost"), Qt::CaseInsensitive) == 0) {
            parsed.type = QStringLiteral("local");
            if (out != nullptr) *out = parsed;
            return true;
        }
        if (raw.startsWith(QLatin1String("dhcp://"), Qt::CaseInsensitive)) {
            const QString iface = raw.mid(7).trimmed();
            if (iface.isEmpty()) return fail(QCoreApplication::translate("Validation", "Use dhcp://auto or dhcp://<interface>."));
            parsed.type = QStringLiteral("dhcp");
            parsed.iface = iface.compare(QLatin1String("auto"), Qt::CaseInsensitive) == 0 ? QString() : iface;
            if (out != nullptr) *out = parsed;
            return true;
        }

        const bool hasScheme = raw.contains(QLatin1String("://"));
        QString urlInput = raw;
        if (!hasScheme) {
            const QHostAddress bareIp(raw);
            if (!bareIp.isNull() && bareIp.protocol() == QAbstractSocket::IPv6Protocol) {
                urlInput = QStringLiteral("udp://[%1]").arg(raw);
            } else {
                urlInput = QStringLiteral("udp://") + raw;
            }
        }
        const QUrl url(urlInput);
        if (!url.isValid() || url.host().isEmpty()) {
            return fail(QCoreApplication::translate("Validation", "Invalid DNS server address."));
        }
        const QString scheme = url.scheme().toLower();
        if (scheme == QLatin1String("tls")) {
            return fail(QCoreApplication::translate("Validation", "DNS-over-TLS (tls://) is not supported by Xray; use https:// (DoH)."));
        }
        if (scheme == QLatin1String("quic")) {
            return fail(QCoreApplication::translate("Validation", "Use https:// (DoH) or quic+local:// for DNS-over-QUIC in Xray."));
        }
        if (scheme == QLatin1String("h3")) {
            return fail(QCoreApplication::translate("Validation", "Use https:// (DoH) instead of h3:// in Xray."));
        }
        static const QStringList kSchemes = {
            QStringLiteral("udp"),       QStringLiteral("udp+local"),
            QStringLiteral("tcp"),       QStringLiteral("tcp+local"),
            QStringLiteral("quic+local"),
            QStringLiteral("https"),     QStringLiteral("https+local"),
            QStringLiteral("https+one"), QStringLiteral("https+local+one"),
            QStringLiteral("h2c"),       QStringLiteral("h2c+local"),
            QStringLiteral("h2c+one"),   QStringLiteral("h2c+local+one"),
        };
        if (!kSchemes.contains(scheme)) {
            return fail(QCoreApplication::translate("Validation", "Unsupported DNS scheme \"%1\".").arg(scheme));
        }
        if (!url.userInfo().isEmpty() || url.hasFragment()) {
            return fail(QCoreApplication::translate("Validation", "Invalid DNS server address."));
        }
        const int port = url.port(0);
        if (port < 0 || port > 65535) {
            return fail(QCoreApplication::translate("Validation", "Invalid port in DNS server address."));
        }
        QString host = url.host();
        if (host.startsWith(u'[') && host.endsWith(u']')) host = host.mid(1, host.size() - 2);
        if (const auto hostErr = Validation::Host(host); !hostErr.isEmpty()) return fail(hostErr);

        const bool isDohScheme = scheme.startsWith(QLatin1String("https")) || scheme.startsWith(QLatin1String("h2c"));
        QString path = url.path();
        if (!path.isEmpty() && path != QLatin1String("/") && !isDohScheme) {
            return fail(QCoreApplication::translate("Validation", "Only https:// and h2c:// DNS addresses take a path."));
        }
        if (url.hasQuery() && !isDohScheme) {
            return fail(QCoreApplication::translate("Validation", "Only https:// and h2c:// DNS addresses take a query string."));
        }
        if (isDohScheme && url.hasQuery()) {
            if (path.isEmpty()) path = QStringLiteral("/dns-query");
            path += QLatin1Char('?') + url.query(QUrl::FullyEncoded);
        }

        parsed.type = scheme;
        parsed.server = host;
        parsed.port = port;
        parsed.path = isDohScheme ? path : QString();
        if (out != nullptr) *out = parsed;
        return true;
    }

    QStringList SplitDnsAddresses(const QString &text)
    {
        QStringList res;
        for (const auto &part : text.split(u',', Qt::SkipEmptyParts)) {
            if (const QString t = part.trimmed(); !t.isEmpty()) res << t;
        }
        return res;
    }

    QString DnsAddressListProblem(const QString &text)
    {
        const auto parts = SplitDnsAddresses(text);
        if (parts.isEmpty()) return QCoreApplication::translate("Validation", "Enter at least one DNS server address.");
        for (const auto &part : parts) {
            QString why;
            if (!ParseDnsAddress(part, nullptr, &why)) {
                return parts.size() > 1 ? QStringLiteral("\"%1\": %2").arg(part, why) : why;
            }
        }
        return {};
    }

    QString NormalizeDnsAddressList(const QString &text)
    {
        return SplitDnsAddresses(text).join(QStringLiteral(", "));
    }
}
