#include <QCoreApplication>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>

#include "include/database/entities/RouteRule.h"
#include "include/configs/HopPath.h"
#include "include/database/ProfilesRepo.h"
#include "include/global/Configs.hpp"

#include <algorithm>

namespace Configs {
    namespace {
        QJsonArray get_as_array(const QList<QString>& str)
        {
            QJsonArray result;
            for (const QString& raw : str) {
                const QString item = raw.trimmed();
                if (!item.isEmpty()) result.append(item);
            }
            return result;
        }

        bool isValidStrArray(const QStringList& arr) {
            return std::ranges::any_of(arr, [](const QString& item) { return !QStringView(item).trimmed().isEmpty(); });
        }

        const RouteRuleAttribute* routeRuleAttribute(const QString& name) {
            static const QHash<QString, const RouteRuleAttribute*> byName = [] {
                QHash<QString, const RouteRuleAttribute*> out;
                for (const auto& attr: RouteRule::attribute_table()) out.insert(attr.name, &attr);
                return out;
            }();
            return byName.value(name);
        }

        QStringList filterEmpty(const QStringList& base) {
            QStringList res;
            for (const auto& item: base) {
                if (const auto trimmed = item.trimmed(); !trimmed.isEmpty()) res << trimmed;
            }
            return res;
        }

        QString stripKnownPrefix(QString value, QLatin1String prefix) {
            if (value.startsWith(prefix, Qt::CaseInsensitive)) value = value.mid(prefix.size());
            return value.trimmed();
        }

        QString normalizePortExpr(const QString& value) {
            QString out = value.trimmed();
            out.replace(u':', u'-');
            return out;
        }

        void appendPrefixed(QJsonArray& target, const QStringList& items, const QString& prefix) {
            for (const QString& raw : items) {
                const QString v = raw.trimmed();
                if (v.isEmpty()) continue;
                target.append(prefix.isEmpty() || v.contains(u':') ? v : prefix + v);
            }
        }
    }

    SimpleLine parseSimpleLine(const QString& line) {
        const auto colon = line.indexOf(':');
        const QString name = colon < 0 ? QString() : line.left(colon).trimmed();
        for (const auto& prefix : simplePrefixes) {
            if (name != QLatin1String(prefix.prefix)) continue;
            const QString value = line.mid(colon + 1).trimmed();
            return {&prefix, prefix.lowercase ? value.toLower() : value};
        }
        return {};
    }

    QJsonObject RouteRule::get_rule_json(bool forView, const QString& outboundTag) const {
        QJsonObject obj;
        obj["type"] = "field";

        if (const QString net = network.trimmed().toLower(); !net.isEmpty()) {
            obj["network"] = net;
        }
        if (const QString proto = protocol.trimmed().toLower(); !proto.isEmpty()) {
            obj["protocol"] = QJsonArray{proto};
        }
        if (isValidStrArray(inbound)) {
            obj["inboundTag"] = get_as_array(inbound);
        }

        QJsonArray domains;
        appendPrefixed(domains, domain, QStringLiteral("full:"));
        appendPrefixed(domains, domain_suffix, QStringLiteral("domain:"));
        appendPrefixed(domains, domain_keyword, QStringLiteral("keyword:"));
        for (const QString& raw : domain_regex) {
            const QString v = raw.trimmed();
            if (!v.isEmpty()) domains.append(v.startsWith(QLatin1String("regexp:")) ? v : QStringLiteral("regexp:") + v);
        }
        for (const QString& raw : geosite) {
            const QString v = stripKnownPrefix(raw.trimmed(), QLatin1String("geosite:"));
            if (!v.isEmpty()) domains.append(QStringLiteral("geosite:") + v);
        }
        if (!domains.isEmpty()) obj["domain"] = domains;

        QJsonArray ips;
        for (const QString& raw : ip_cidr) {
            const QString v = raw.trimmed();
            if (!v.isEmpty()) ips.append(v);
        }
        for (const QString& raw : geoip) {
            const QString v = stripKnownPrefix(raw.trimmed(), QLatin1String("geoip:"));
            if (!v.isEmpty()) ips.append(QStringLiteral("geoip:") + v);
        }
        if (ip_is_private) ips.append(QStringLiteral("geoip:private"));
        if (!ips.isEmpty()) obj["ip"] = ips;

        QJsonArray sources;
        for (const QString& raw : source_ip_cidr) {
            const QString v = raw.trimmed();
            if (!v.isEmpty()) sources.append(v);
        }
        if (source_ip_is_private) sources.append(QStringLiteral("geoip:private"));
        if (!sources.isEmpty()) obj["source"] = sources;

        QStringList ports;
        for (const QString& raw : port) {
            if (const QString v = raw.trimmed(); !v.isEmpty()) ports << v;
        }
        for (const QString& raw : port_range) {
            if (const QString v = normalizePortExpr(raw); !v.isEmpty()) ports << v;
        }
        if (!ports.isEmpty()) obj["port"] = ports.join(u',');

        QStringList srcPorts;
        for (const QString& raw : source_port) {
            if (const QString v = raw.trimmed(); !v.isEmpty()) srcPorts << v;
        }
        for (const QString& raw : source_port_range) {
            if (const QString v = normalizePortExpr(raw); !v.isEmpty()) srcPorts << v;
        }
        if (!srcPorts.isEmpty()) obj["sourcePort"] = srcPorts.join(u',');

        const QString act = effective_action();
        if (act == "reject") {
            obj["outboundTag"] = QStringLiteral("block");
        } else if (forView) {
            switch (outboundID) {
                case proxyID:
                    obj["outboundTag"] = QStringLiteral("proxy");
                    break;
                case directID:
                    obj["outboundTag"] = QStringLiteral("direct");
                    break;
                case blockID:
                    obj["outboundTag"] = QStringLiteral("block");
                    break;
                default: {
                    auto prof = Configs::dataManager->profilesRepo->GetProfile(outboundID);
                    if (prof == nullptr || prof->outbound == nullptr) {
                        MW_show_log("The outbound described in the rule chain is missing, maybe your data is corrupted");
                        return {};
                    }
                    obj["outboundTag"] = prof->outbound->DisplayName();
                    break;
                }
            }
        } else {
            obj["outboundTag"] = !outboundTag.isEmpty() ? outboundTag : outboundIDToString(outboundID);
        }

        return obj;
    }

    QJsonObject RouteRule::to_share_json() const {
        QJsonObject obj;
        const QString act = effective_action();
        obj["name"] = name;
        obj["type"] = ruleTypeToToken(type);
        if (disabled) obj["disabled"] = true;
        obj["action"] = act;

        for (const auto& attr : attribute_table()) {
            if (attr.json == RouteRuleAttribute::Json::ByHand) continue;
            if (const bool* flag = attr.field<bool>(*this)) {
                if (*flag) obj[attr.name] = true;
            } else if (const QString* text = attr.field<QString>(*this)) {
                if (const QString v = text->trimmed(); !v.isEmpty()) obj[attr.name] = v;
            } else if (const QStringList* list = attr.field<QStringList>(*this); list != nullptr && isValidStrArray(*list)) {
                obj[attr.name] = get_as_array(*list);
            }
        }

        if (act == "route") {
            switch (outboundID) {
                case proxyID:
                    obj["outbound"] = QStringLiteral("proxy");
                    break;
                case directID:
                    obj["outbound"] = QStringLiteral("direct");
                    break;
                case blockID:
                    obj["outbound"] = QStringLiteral("block");
                    break;
                default: {
                    auto prof = Configs::dataManager->profilesRepo->GetProfile(outboundID);
                    if (prof == nullptr || prof->outbound == nullptr) return {};
                    obj["outbound"] = prof->outbound->DisplayName();
                    break;
                }
            }
        }
        return obj;
    }

    bool RouteRule::is_attribute_at_default(const RouteRule& rule, const QString& attr) {
        if (attr == QStringLiteral("action")) return rule.action == QLatin1String("route");
        if (attr == QStringLiteral("outbound")) return rule.outboundID == directID;
        const RouteRuleAttribute* entry = routeRuleAttribute(attr);
        if (entry == nullptr) return true;
        if (const bool* flag = entry->field<bool>(rule)) return !*flag;
        if (const QString* text = entry->field<QString>(rule)) return entry->unset != nullptr ? entry->unset(*text) : text->isEmpty();
        if (const QStringList* list = entry->field<QStringList>(rule)) return !isValidStrArray(*list);
        return true;
    }

    void RouteRule::clear_attribute_value(const QString& attr) {
        if (attr == QStringLiteral("outbound")) {
            outboundID = directID;
            return;
        }
        if (attr == QStringLiteral("action")) {
            action = QStringLiteral("route");
            return;
        }
        const RouteRuleAttribute* entry = routeRuleAttribute(attr);
        if (entry == nullptr) return;
        if (bool* flag = entry->field<bool>(*this)) *flag = false;
        else if (QString* text = entry->field<QString>(*this)) text->clear();
        else if (QStringList* list = entry->field<QStringList>(*this)) list->clear();
    }

    QStringList RouteRule::get_attributes()
    {
        static const QStringList attributes = [] {
            QStringList res;
            for (const auto& attr: attribute_table()) res << attr.name;
            return res;
        }();
        return attributes;
    }

    inputType RouteRule::get_input_type(const QString& fieldName) {
        const RouteRuleAttribute* entry = routeRuleAttribute(fieldName);
        return entry != nullptr ? entry->input : text;
    }

    QStringList RouteRule::get_values_for_field(const QString& fieldName) {
        const RouteRuleAttribute* entry = routeRuleAttribute(fieldName);
        return entry != nullptr && entry->values != nullptr ? entry->values() : QStringList();
    }

    QStringList RouteRule::get_current_value_string(const QString& fieldName) const {
        if (fieldName == "action") return {action};
        if (fieldName == "outbound") return {Int2String(outboundID)};
        const RouteRuleAttribute* entry = routeRuleAttribute(fieldName);
        if (entry == nullptr) return {};
        if (const QString* text = entry->field<QString>(*this)) return {*text};
        if (const QStringList* list = entry->field<QStringList>(*this)) return *list;
        return {};
    }

    QString RouteRule::get_current_value_bool(const QString& fieldName) const {
        const RouteRuleAttribute* entry = routeRuleAttribute(fieldName);
        const bool* flag = entry != nullptr ? entry->field<bool>(*this) : nullptr;
        if (flag == nullptr) return nullptr;
        return *flag ? "true" : "false";
    }

    void RouteRule::set_field_value(const QString& fieldName, const QStringList& value) {
        const QString scalar = value.isEmpty() ? QString() : value[0].trimmed();
        if (fieldName == "action") {
            action = scalar.isEmpty() ? QStringLiteral("route") : scalar;
            return;
        }
        if (fieldName == "outbound") {
            outboundID = scalar.toInt();
            return;
        }
        const RouteRuleAttribute* entry = routeRuleAttribute(fieldName);
        if (entry == nullptr) return;
        if (bool* flag = entry->field<bool>(*this)) *flag = scalar == "true";
        else if (QString* text = entry->field<QString>(*this)) *text = scalar;
        else if (QStringList* list = entry->field<QStringList>(*this)) *list = filterEmpty(value);
    }

    bool RouteRule::isEmpty() const {
        if (type != custom) {
            return std::ranges::none_of(simplePrefixes, [this](const SimplePrefix& prefix) {
                return canEditAttr(QLatin1String(prefix.attr)) && !(this->*prefix.values).isEmpty();
            });
        }
        return !has_match_conditions();
    }

    bool RouteRule::canEditAttr(const QString &attr) const {
        if (type == custom) return true;
        const auto* simple = simpleTypeOf(type);
        return simple != nullptr && std::ranges::any_of(simplePrefixes, [&](const SimplePrefix& prefix) {
            return attr == QLatin1String(prefix.attr);
        });
    }

    namespace {
        QString routeRuleDomainProblem(const QString& value, Validation::Severity* severity) {
            *severity = Validation::Severity::Warning;
            if (value.contains(QStringLiteral("://")))
                return QCoreApplication::translate("Validation", "Write only the domain, without a scheme such as https://; as written, this never matches.");
            if (std::any_of(value.begin(), value.end(), [](QChar c) { return c.isSpace(); }))
                return QCoreApplication::translate("Validation", "A domain has no spaces in it, so this never matches.");
            if (value.contains(u'/')) return QCoreApplication::translate("Validation", "Write only the domain, without a path; as written, this never matches.");
            if (value.contains(u':'))
                return QCoreApplication::translate("Validation", "A domain has no port or ':' in it, so this never matches; match ports and IP addresses with conditions of their own.");
            if (value != value.toLower())
                return QCoreApplication::translate("Validation", "Xray compares lowercase host names, so write it in lowercase.");
            return {};
        }

        QString routeRuleGeoProblem(const QString& value, Validation::Severity*) {
            if (std::any_of(value.begin(), value.end(), [](QChar c) { return c.isSpace(); }))
                return QCoreApplication::translate("Validation", "A geosite/geoip tag cannot contain spaces.");
            return {};
        }

        QString routeRuleRegexProblem(const QString& value, Validation::Severity* severity) {
            *severity = Validation::Severity::Warning;
            return Validation::GoRegex(value);
        }

        QString routeRuleCidrProblem(const QString& value, Validation::Severity*) {
            return Validation::Cidr(value, Validation::Family::Any, true);
        }

        QString routeRulePortProblem(const QString& value, bool source) {
            if (value.contains(u':') || value.contains(u'-')) {
                return source ? QCoreApplication::translate("Validation", "A range goes in source_port_range, written like 1000-2000.")
                              : QCoreApplication::translate("Validation", "A range goes in port_range, written like 1000-2000.");
            }
            return value != QStringLiteral("0") ? Validation::Port(value) : QString();
        }

        QString routeRulePortRangeProblem(const QString& value, Validation::Severity* severity) {
            const QString normalized = normalizePortExpr(value);
            const Validation::PortRangeStyle style{Validation::RangeSep::Dash, false, true, false};
            if (QString message = Validation::PortRange(normalized, style); !message.isEmpty()) return message;
            *severity = Validation::Severity::Warning;
            return Validation::PortRangeOrder(normalized, style);
        }

        RouteOutboundIssue routeRuleOutboundProblem(int id) {
            if (id == proxyID || id == directID || id == blockID) return {};
            if (id < 0) return {QCoreApplication::translate("Validation", "Not a valid outbound; pick another one.")};
            const auto load = [](int profileID) { return dataManager->profilesRepo->GetProfile(profileID); };
            return RouteOutboundProblem(load(id), load);
        }
    }

    const QList<RouteRuleAttribute>& RouteRule::attribute_table() {
        using A = RouteRuleAttribute;
        using Validation::Severity;
        static const QList<RouteRuleAttribute> table = {
            {.name = "network", .member = &RouteRule::network, .input = select, .flags = A::Match, .column = "network",
             .values = [] { return QStringList{"", "tcp", "udp", "tcp,udp"}; }},
            {.name = "protocol", .member = &RouteRule::protocol, .input = select, .flags = A::Match, .column = "protocol",
             .values = [] { return QStringList{"", "http", "tls", "bittorrent", "quic"}; }},
            {.name = "inbound", .member = &RouteRule::inbound, .flags = A::Match, .column = "inbound_json"},
            {.name = "domain", .member = &RouteRule::domain, .flags = A::Match, .column = "domain_json", .check = routeRuleDomainProblem},
            {.name = "domain_suffix", .member = &RouteRule::domain_suffix, .flags = A::Match, .column = "domain_suffix_json",
             .check = routeRuleDomainProblem},
            {.name = "domain_keyword", .member = &RouteRule::domain_keyword, .flags = A::Match, .column = "domain_keyword_json",
             .check = routeRuleDomainProblem},
            {.name = "domain_regex", .member = &RouteRule::domain_regex, .flags = A::Match, .column = "domain_regex_json",
             .check = routeRuleRegexProblem},
            {.name = "geosite", .member = &RouteRule::geosite, .flags = A::Match, .column = "geosite_json",
             .check = routeRuleGeoProblem},
            {.name = "source_ip_cidr", .member = &RouteRule::source_ip_cidr, .flags = A::Match, .column = "source_ip_cidr_json",
             .check = routeRuleCidrProblem},
            {.name = "source_ip_is_private", .member = &RouteRule::source_ip_is_private, .input = trufalse, .flags = A::Match,
             .column = "source_ip_is_private"},
            {.name = "ip_cidr", .member = &RouteRule::ip_cidr, .flags = A::Match, .column = "ip_cidr_json", .check = routeRuleCidrProblem},
            {.name = "ip_is_private", .member = &RouteRule::ip_is_private, .input = trufalse, .flags = A::Match, .column = "ip_is_private"},
            {.name = "geoip", .member = &RouteRule::geoip, .flags = A::Match, .column = "geoip_json",
             .check = routeRuleGeoProblem},
            {.name = "source_port", .member = &RouteRule::source_port, .flags = A::Match, .column = "source_port_json", .json = A::Json::Numbers,
             .check = [](const QString& v, Severity*) { return routeRulePortProblem(v, true); }},
            {.name = "source_port_range", .member = &RouteRule::source_port_range, .flags = A::Match, .column = "source_port_range_json",
             .check = routeRulePortRangeProblem},
            {.name = "port", .member = &RouteRule::port, .flags = A::Match, .column = "port_json", .json = A::Json::Numbers,
             .check = [](const QString& v, Severity*) { return routeRulePortProblem(v, false); }},
            {.name = "port_range", .member = &RouteRule::port_range, .flags = A::Match, .column = "port_range_json",
             .check = routeRulePortRangeProblem},
            {.name = "action", .input = select, .json = A::Json::ByHand,
             .values = [] { return QStringList{"route", "reject"}; },
             .check = [](const QString& v, Severity*) { return Validation::OneOf(v, {"route", "reject"}); }},
            {.name = "outbound", .input = select, .scope = {"route"}, .json = A::Json::ByHand},
        };
        return table;
    }

    QStringList RouteRule::action_scope(const QString& attr) {
        const RouteRuleAttribute* entry = routeRuleAttribute(attr);
        return entry != nullptr ? entry->scope : QStringList();
    }

    bool RouteRule::is_list_attribute(const QString& attr) {
        const RouteRuleAttribute* entry = routeRuleAttribute(attr);
        return entry != nullptr && std::holds_alternative<QStringList RouteRule::*>(entry->member);
    }

    bool RouteRule::is_match_attribute(const QString& attr) {
        const RouteRuleAttribute* entry = routeRuleAttribute(attr);
        return entry != nullptr && (entry->flags & RouteRuleAttribute::Match) != 0;
    }

    QString RouteRule::effective_action() const {
        if (action == "route" && outboundID == blockID) return QStringLiteral("reject");
        return action == "reject" ? QStringLiteral("reject") : QStringLiteral("route");
    }

    bool RouteRule::has_match_conditions() const {
        if (source_ip_is_private || ip_is_private) return true;
        for (const QString& attr: get_attributes()) {
            if (!is_match_attribute(attr) || get_input_type(attr) == trufalse) continue;
            if (isValidStrArray(get_current_value_string(attr))) return true;
        }
        return false;
    }

    const QStringList& RouteRule::destination_attributes() {
        static const QStringList names = {"domain", "domain_suffix", "domain_keyword", "domain_regex", "geosite", "ip_cidr", "ip_is_private", "geoip"};
        return names;
    }

    bool RouteRule::names_destination() const {
        return std::ranges::any_of(destination_attributes(), [this](const QString& attr) { return !is_attribute_at_default(*this, attr); });
    }

    bool RouteRule::matches_by_destination_only() const {
        return std::ranges::all_of(attribute_table(), [this](const RouteRuleAttribute& attr) {
            return !(attr.flags & RouteRuleAttribute::Match) || destination_attributes().contains(attr.name) || is_attribute_at_default(*this, attr.name);
        });
    }

    bool RouteRule::build_skips() const {
        return type == custom && !has_match_conditions();
    }

    RuleIssue RouteRule::check_value(const QString& attr, const QString& raw) {
        const QString value = raw.trimmed();
        if (value.isEmpty()) return {};
        const RouteRuleAttribute* entry = routeRuleAttribute(attr);
        if (entry == nullptr) return {};
        Validation::Severity severity = Validation::Severity::Error;
        QString message;
        if (entry->check != nullptr) message = entry->check(value, &severity);
        else if (entry->values != nullptr) message = Validation::OneOf(value, entry->values());
        if (message.isEmpty()) return {};
        return {severity, attr, message, is_list_attribute(attr) ? value : QString(), {}};
    }

    QList<RuleIssue> RouteRule::validate() const {
        using Validation::Severity;
        QList<RuleIssue> out;
        const QString act = effective_action();
        const auto applies = [&act](const QString& attr) {
            const QStringList scope = action_scope(attr);
            return scope.isEmpty() || scope.contains(act);
        };
        const auto add = [&out](Severity severity, const QString& attr, const QString& message, const QString& related = {}) {
            out << RuleIssue{severity, attr, message, {}, related};
        };

        const QStringList attributes = get_attributes();
        for (const QString& attr: attributes) {
            if (attr == "outbound" || get_input_type(attr) == trufalse || !applies(attr)) continue;
            for (const QString& item: get_current_value_string(attr)) {
                if (auto issue = check_value(attr, item); !issue.message.isEmpty()) out << issue;
            }
        }

        if (act == "route") {
            if (const auto issue = routeRuleOutboundProblem(outboundID); !issue.text.isEmpty())
                add(issue.ofGroup ? Severity::Warning : Severity::Error, "outbound", issue.text);
        }

        if (type == custom && !has_match_conditions())
            add(Severity::Warning, "action", QCoreApplication::translate("Validation", "This rule has no match conditions, so it matches all traffic."));
        return out;
    }

    QList<RuleIssue> RouteRule::cross_checks() {
        using Validation::Severity;
        QList<RuleIssue> out;
        for (const QString& attr: get_attributes()) {
            if (!action_scope(attr).isEmpty()) out << RuleIssue{Severity::Warning, attr, {}, {}, "action"};
        }
        return out;
    }
}
