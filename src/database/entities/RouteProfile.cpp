#include "include/database/entities/RouteProfile.h"

#include <QCoreApplication>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include "include/database/ProfilesRepo.h"
#include "include/database/RoutesRepo.h"
#include "include/configs/DnsAddress.h"
#include "include/configs/common/utils.h"
#include "include/global/Configs.hpp"
#include "include/global/RunningProfiles.hpp"

#include <algorithm>

namespace Configs {
    static bool isOutboundIDValid(int id) {
        switch (id) {
            case proxyID:
            case directID:
            case blockID:
                return true;
            default:
                return Configs::dataManager->profilesRepo->GetProfile(id) != nullptr;
        }
    }

    static int getOutboundID(const QString& name) {
        if (name == "proxy") return proxyID;
        if (name == "direct") return directID;
        if (name == "block") return blockID;
        if (const auto& profile = Configs::dataManager->profilesRepo->GetProfileByName(name)) return profile->id;
        return INVALID_ID;
    }

    std::shared_ptr<RouteRule> RouteProfile::NewSimpleRule(ruleType type) {
        const auto* simple = simpleTypeOf(type);
        if (simple == nullptr) return nullptr;
        auto rule = std::make_shared<RouteRule>();
        rule->type = type;
        rule->name = simple->name;
        if (simple->action == block) {
            rule->action = "reject";
            rule->outboundID = blockID;
        } else if (simple->action == proxy) {
            rule->outboundID = proxyID;
        } else {
            rule->outboundID = directID;
        }
        return rule;
    }

    RouteProfile::RouteProfile(const RouteProfile& other) {
        id = other.id;
        name = QString(other.name);
        for (const auto& item: other.Rules) {
            Rules.push_back(std::make_shared<RouteRule>(*item));
        }
        defaultOutboundID = other.defaultOutboundID;
        isRemote = other.isRemote;
        remoteURL = other.remoteURL;
        autoUpdate = other.autoUpdate;
        remoteLastUpdate = other.remoteLastUpdate;
        source_gid = other.source_gid;
        customDns = other.customDns;
        dns = other.dns;
    }

    bool RouteProfile::SameRouting(const RouteProfile& other) const {
        const auto sameRule = [](const std::shared_ptr<RouteRule>& mine, const std::shared_ptr<RouteRule>& theirs) {
            auto a = *mine;
            auto b = *theirs;
            a.action = a.effective_action();
            b.action = b.effective_action();
            return a == b;
        };
        return defaultOutboundID == other.defaultOutboundID && ActiveDns() == other.ActiveDns() &&
               Rules.size() == other.Rules.size() &&
               std::equal(Rules.cbegin(), Rules.cend(), other.Rules.cbegin(), other.Rules.cend(), sameRule);
    }

    RouteDns RouteDns::Global() {
        const auto& settings = *Configs::dataManager->settingsRepo;
        RouteDns res;
        res.remote_dns = settings.remote_dns;
        res.remote_dns_disable_ipv6 = settings.remote_dns_disable_ipv6;
        res.direct_dns = settings.direct_dns;
        res.direct_dns_disable_ipv6 = settings.direct_dns_disable_ipv6;
        res.enable_dns_routing = settings.enable_dns_routing;
        return res;
    }

    RouteDns RouteDns::Current(bool* own) {
        return OfRoute(ActiveRouteId(), own);
    }

    RouteDns RouteDns::OfRoute(int routeId, bool* own) {
        const auto custom = Configs::dataManager->routesRepo->GetCustomDns(routeId);
        if (own) *own = custom.has_value();
        return custom ? *custom : Global();
    }

    QJsonObject RouteDns::ToJson() const {
        return QJsonObject{
            {"remote_dns", remote_dns},
            {"remote_dns_disable_ipv6", remote_dns_disable_ipv6},
            {"direct_dns", direct_dns},
            {"direct_dns_disable_ipv6", direct_dns_disable_ipv6},
            {"enable_dns_routing", enable_dns_routing},
        };
    }

    RouteDns RouteDns::FromJson(const QJsonObject& obj) {
        RouteDns res;
        res.remote_dns = obj.value("remote_dns").toString(res.remote_dns).trimmed();
        res.remote_dns_disable_ipv6 = obj.value("remote_dns_disable_ipv6").toBool(res.remote_dns_disable_ipv6);
        res.direct_dns = obj.value("direct_dns").toString(res.direct_dns).trimmed();
        res.direct_dns_disable_ipv6 = obj.value("direct_dns_disable_ipv6").toBool(res.direct_dns_disable_ipv6);
        res.enable_dns_routing = obj.value("enable_dns_routing").toBool(res.enable_dns_routing);
        return res;
    }

    QString RouteDns::Problem() const {
        if (const auto why = DnsAddressListProblem(remote_dns); !why.isEmpty())
            return QCoreApplication::translate("Validation", "Remote DNS \"%1\": %2").arg(remote_dns, why);
        if (const auto why = DnsAddressListProblem(direct_dns); !why.isEmpty())
            return QCoreApplication::translate("Validation", "Direct DNS \"%1\": %2").arg(direct_dns, why);
        return {};
    }

    static void appendWarning(QString* warnings, const QString& msg) {
        if (warnings) warnings->append(msg + "\n");
    }

    static void routeProfileAdoptDns(RouteProfile& profile, const QJsonObject& root, QString* warnings) {
        if (!root.value("dns").isObject()) return;
        const auto dns = RouteDns::FromJson(root.value("dns").toObject());
        if (const auto problem = dns.Problem(); !problem.isEmpty()) {
            appendWarning(warnings, QCoreApplication::translate("Validation", "The profile's own DNS settings were dropped, so it uses the global ones: %1").arg(problem));
            return;
        }
        profile.customDns = true;
        profile.dns = dns;
    }

    static QString jsonScalarText(const QJsonValue& val) {
        if (!val.isDouble()) return val.toString();
        const qint64 whole = val.toInteger();
        return static_cast<double>(whole) == val.toDouble() ? QString::number(whole) : QString::number(val.toDouble());
    }

    static bool isStorableRuleKey(const QString& key) {
        static const QSet<QString> keys = [] {
            QSet<QString> all = {"name", "type", "disabled"};
            for (const auto& attr: RouteRule::attribute_table()) all << attr.name;
            return all;
        }();
        return keys.contains(key);
    }

    static std::optional<QString> routeProfileScalarText(const QJsonValue& val) {
        if (val.isBool()) return val.toBool() ? QStringLiteral("true") : QStringLiteral("false");
        if (val.isString() || val.isDouble()) return jsonScalarText(val);
        return std::nullopt;
    }

    static QString routeProfileIssueText(const RuleIssue& issue) {
        if (issue.value.isEmpty()) return QCoreApplication::translate("Validation", "%1: %2").arg(issue.attr, issue.message);
        const QString value = issue.value.size() > 60 ? issue.value.left(59) + QChar(0x2026) : issue.value;
        return QCoreApplication::translate("Validation", "%1 (\"%2\"): %3").arg(issue.attr, value, issue.message);
    }

    static bool routeProfileCheckImportedRule(RouteRule& rule, const QString& label, QString* warnings) {
        for (int pass = 0; pass < 64; ++pass) {
            const auto issues = rule.validate();
            const auto error = std::find_if(issues.cbegin(), issues.cend(),
                                            [](const RuleIssue& issue) { return issue.severity == Validation::Severity::Error; });
            if (error == issues.cend()) {
                for (const auto& issue: issues)
                    appendWarning(warnings, QCoreApplication::translate("Validation", "Rule \"%1\": %2").arg(label, routeProfileIssueText(issue)));
                return true;
            }
            if (RouteRule::is_list_attribute(error->attr) && !error->value.isEmpty()) {
                QStringList kept;
                QList<RuleIssue> removed;
                for (const auto& item: rule.get_current_value_string(error->attr)) {
                    const auto issue = RouteRule::check_value(error->attr, item);
                    if (issue.message.isEmpty() || issue.severity != Validation::Severity::Error) kept << item;
                    else removed << issue;
                }
                if (kept.isEmpty() && rule.type == custom && RouteRule::is_match_attribute(error->attr)) {
                    appendWarning(warnings, QCoreApplication::translate("Validation", "Rule \"%1\" was dropped: %2").arg(label, routeProfileIssueText(*error)));
                    return false;
                }
                for (const auto& issue: removed)
                    appendWarning(warnings, QCoreApplication::translate("Validation", "Rule \"%1\": removed the item %2").arg(label, routeProfileIssueText(issue)));
                rule.set_field_value(error->attr, kept);
                continue;
            }
            if (error->attr == "action" || RouteRule::is_match_attribute(error->attr)) {
                appendWarning(warnings, QCoreApplication::translate("Validation", "Rule \"%1\" was dropped: %2").arg(label, routeProfileIssueText(*error)));
                return false;
            }
            if (error->attr == "outbound") {
                rule.outboundID = proxyID;
                appendWarning(warnings, QCoreApplication::translate("Validation", "Rule \"%1\" now uses the proxy outbound: %2").arg(label, error->message));
            } else {
                rule.clear_attribute_value(error->attr);
                appendWarning(warnings, QCoreApplication::translate("Validation", "Rule \"%1\": %2 was cleared: %3").arg(label, error->attr, error->message));
            }
        }
        return false;
    }

    static std::shared_ptr<RouteRule> parse_rule_object(const QJsonObject& obj, int position, QString* warnings) {
        const QString nm = obj.value("name").toString();
        const QString label = nm.isEmpty() ? QString("#%1").arg(position) : nm;
        for (const auto& key: obj.keys()) {
            if (isStorableRuleKey(key)) continue;
            appendWarning(warnings, QString("rule \"%1\" dropped: unsupported field \"%2\"").arg(label, key));
            return nullptr;
        }
        const auto type = tokenToRuleType(obj.value("type").toString());
        auto rule = std::make_shared<RouteRule>();
        rule->type = type;
        const auto list = obj.contains("outbound") ? nullptr : RouteProfile::NewSimpleRule(type);
        if (list != nullptr) rule->action = list->action;
        for (const auto& key: obj.keys()) {
            if (key == "name" || key == "type") continue;
            auto val = obj.value(key);
            if (key == "disabled") {
                rule->disabled = val.toBool();
                continue;
            }
            if (key == "outbound") {
                if (val.isDouble()) {
                    const int id = val.toInt();
                    if (isOutboundIDValid(id)) {
                        rule->outboundID = id;
                    } else {
                        appendWarning(warnings, QString("outbound id %1 not found, using proxy").arg(id));
                        rule->outboundID = proxyID;
                    }
                } else if (val.isString()) {
                    const int id = getOutboundID(val.toString());
                    if (id != INVALID_ID) {
                        rule->outboundID = id;
                    } else {
                        appendWarning(warnings, QString("outbound \"%1\" not found, using proxy").arg(val.toString()));
                        rule->outboundID = proxyID;
                    }
                } else {
                    appendWarning(warnings, QCoreApplication::translate("Validation", "Rule \"%1\": the outbound is neither a profile name nor an id, so it uses proxy.").arg(label));
                    rule->outboundID = proxyID;
                }
                continue;
            }
            QStringList items;
            bool unusable = false;
            if (val.isArray()) {
                for (const auto& item: val.toArray()) {
                    const auto text = routeProfileScalarText(item);
                    if (!text) {
                        unusable = true;
                        break;
                    }
                    items << *text;
                }
            } else if (const auto text = routeProfileScalarText(val)) {
                items << *text;
            } else {
                unusable = true;
            }
            if (unusable) {
                if (RouteRule::is_match_attribute(key)) {
                    appendWarning(warnings, QCoreApplication::translate("Validation", "Rule \"%1\" was dropped: %2 holds something other than text, numbers or booleans.").arg(label, key));
                    return nullptr;
                }
                appendWarning(warnings, QCoreApplication::translate("Validation", "Rule \"%1\": %2 holds something other than text, numbers or booleans, so it was ignored.").arg(label, key));
                continue;
            }
            if (items.size() > 1 && !RouteRule::is_list_attribute(key)) {
                appendWarning(warnings, QCoreApplication::translate("Validation", "Rule \"%1\": %2 takes one value, so only \"%3\" was kept.").arg(label, key, items.first()));
            }
            rule->set_field_value(key, items);
        }
        if (list != nullptr && RouteRule::action_scope("outbound").contains(rule->action)) rule->outboundID = list->outboundID;
        if (!routeProfileCheckImportedRule(*rule, label, warnings)) return nullptr;
        return rule;
    }

    QList<std::shared_ptr<RouteRule>> RouteProfile::parseJsonArray(const QJsonArray& arr, QString* parseError, QString* warnings) {
        if (arr.empty()) {
            parseError->append("Input is not a valid json array");
            return {};
        }

        auto rules = QList<std::shared_ptr<RouteRule>>();
        QString ruleWarnings;
        auto ruleID = 1;
        int position = 0;
        for (const auto& item: arr) {
            if (!item.isObject()) {
                parseError->append(QString("expected array of json objects but have member of type '%1'").arg(item.type()));
                return {};
            }
            const QJsonObject ro = item.toObject();
            auto rule = parse_rule_object(ro, ++position, &ruleWarnings);
            if (!rule) continue;
            const QString nm = ro.value("name").toString();
            rule->name = nm.isEmpty() ? ("imported rule #" + Int2String(ruleID++)) : nm;
            rules << rule;
        }
        if (rules.isEmpty()) {
            parseError->append("No rule in the array can be imported:\n" + ruleWarnings.trimmed());
            return {};
        }
        if (warnings) warnings->append(ruleWarnings);
        return rules;
    }

    QJsonObject RouteProfile::ToShareObject(QString* warnings) const {
        Q_UNUSED(warnings);
        QJsonObject root;
        root["kind"] = "throne-route-profile";
        root["v"] = 2;
        root["name"] = name;
        if (const auto active = ActiveDns()) root["dns"] = active->ToJson();
        root["default_outbound"] = outboundIDToString(defaultOutboundID);
        QJsonArray rulesArr;
        for (const auto& rule: Rules) {
            if (rule->type != custom && rule->isEmpty()) continue;
            auto obj = rule->to_share_json();
            if (obj.isEmpty()) continue;
            rulesArr.append(obj);
        }
        root["rules"] = rulesArr;
        return root;
    }

    QString RouteProfile::ToShareLink(QString* warnings) const {
        const auto json = QJsonDocument(ToShareObject(warnings)).toJson(QJsonDocument::Compact);
        const auto b64 = json.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
        return QStringLiteral("throne://route/") + QString::fromLatin1(b64);
    }

    std::shared_ptr<RouteProfile> RouteProfile::FromShareInput(const QString& input, QString* fatalError, QString* warnings, bool* wasOldArray) {
        if (wasOldArray) *wasOldArray = false;
        QString text = input.trimmed();
        if (text.isEmpty()) {
            fatalError->append("Empty input");
            return nullptr;
        }

        if (text.startsWith("throne://route/", Qt::CaseInsensitive)) {
            const QUrl u(text);
            if (!u.isValid()) {
                fatalError->append("Deep link is invalid");
                return nullptr;
            }
            text = u.path().mid(1);
            if (text.isEmpty()) {
                fatalError->append("Deep link has no data");
                return nullptr;
            }
        }

        QJsonDocument doc = QJsonDocument::fromJson(text.toUtf8());
        if (doc.isNull()) {
            doc = QJsonDocument::fromJson(QByteArray::fromBase64(text.toUtf8(), QByteArray::Base64UrlEncoding));
            if (doc.isNull())
                doc = QJsonDocument::fromJson(QByteArray::fromBase64(text.toUtf8()));
        }
        if (doc.isNull()) {
            fatalError->append("Input is not valid JSON, base64, or a Throne route link");
            return nullptr;
        }

        if (doc.isObject()) {
            const QJsonObject root = doc.object();
            if (root.value("kind").toString() != QStringLiteral("throne-route-profile")) {
                fatalError->append("Unrecognized route object");
                return nullptr;
            }
            if (root.value("raw").toBool()) {
                fatalError->append("Raw route profiles are no longer supported.");
                return nullptr;
            }
            auto profile = std::make_shared<RouteProfile>();
            profile->id = -1;
            profile->name = root.value("name").toString();
            const QString defaultOutbound = root.value("default_outbound").toString();
            profile->defaultOutboundID = stringToOutboundID(defaultOutbound);
            if (!defaultOutbound.isEmpty() && outboundIDToString(profile->defaultOutboundID) != defaultOutbound) {
                appendWarning(warnings, QCoreApplication::translate("Validation", "The default outbound \"%1\" is unknown, so proxy is used.").arg(defaultOutbound));
            }
            int fallbackNum = 1;
            int position = 0;
            for (const auto& v: root.value("rules").toArray()) {
                ++position;
                if (!v.isObject()) {
                    appendWarning(warnings, QCoreApplication::translate("Validation", "Rule #%1 is not a JSON object and was skipped.").arg(position));
                    continue;
                }
                const QJsonObject ro = v.toObject();
                auto rule = parse_rule_object(ro, position, warnings);
                if (!rule) continue;
                rule->name = ro.value("name").toString();
                if (rule->name.isEmpty()) rule->name = "rule_" + Int2String(fallbackNum++);
                profile->Rules << rule;
            }
            routeProfileAdoptDns(*profile, root, warnings);
            return profile;
        }

        if (doc.isArray()) {
            QString fe;
            auto rules = parseJsonArray(doc.array(), &fe, warnings);
            if (!fe.isEmpty()) {
                fatalError->append(fe);
                return nullptr;
            }
            auto profile = std::make_shared<RouteProfile>();
            profile->id = -1;
            profile->Rules = rules;
            if (wasOldArray) *wasOldArray = true;
            return profile;
        }

        fatalError->append("Unsupported input");
        return nullptr;
    }

    QList<std::shared_ptr<RouteProfile>> RouteProfile::FromRemoteRoutesLink(const QString& input, bool* wasRemoteRouteLink, QString* error) {
        if (wasRemoteRouteLink) *wasRemoteRouteLink = false;
        const QString text = input.trimmed();
        if (!text.startsWith("throne://remoteroute/", Qt::CaseInsensitive)) return {};
        if (wasRemoteRouteLink) *wasRemoteRouteLink = true;

        const QUrl u(text);
        if (!u.isValid()) {
            if (error) *error = "Deep link is invalid";
            return {};
        }
        QString base64 = u.path().mid(1);
        if (base64.isEmpty()) {
            if (error) *error = "Deep link has no data";
            return {};
        }
        QString data = DecodeB64IfValid(base64);
        if (data.isEmpty()) data = DecodeB64IfValid(base64, QByteArray::Base64UrlEncoding);
        if (data.isEmpty()) {
            if (error) *error = "Base64 is invalid.";
            return {};
        }

        QList<std::shared_ptr<RouteProfile>> res;
        for (const auto& v : data.split('\n', Qt::SkipEmptyParts)) {
            const QString eurl = v.trimmed();
            if (!eurl.startsWith("http://", Qt::CaseInsensitive) && !eurl.startsWith("https://", Qt::CaseInsensitive)) continue;
            const QUrl link(eurl);
            if (!link.isValid()) continue;

            auto profile = std::make_shared<RouteProfile>();
            profile->id = -1;
            profile->isRemote = true;
            profile->remoteURL = link.toString(QUrl::RemoveFragment);
            profile->name = link.fragment();
            if (profile->name.isEmpty()) profile->name = QUrl(eurl).host();
            res << profile;
        }
        if (res.isEmpty() && error) *error = "The link did not contain any valid http(s) routing profile URLs.";
        return res;
    }

    QJsonArray RouteProfile::get_route_rules(bool forView, std::map<int, QString> outboundMap, QList<int>* sourceIndexes) const {
        QJsonArray res;
        if (sourceIndexes) sourceIndexes->clear();
        for (qsizetype index = 0; index < Rules.size(); index++) {
            const auto& item = Rules.at(index);
            if (item->disabled || (item->type != custom && item->isEmpty())) continue;
            if (item->build_skips()) {
                MW_show_log("Skipping rule \"" + RuleLabel(index) + "\" of routing profile \"" + name + "\": it has no match conditions");
                continue;
            }
            QString outboundTag;
            if (outboundMap.contains(item->outboundID)) outboundTag = outboundMap[item->outboundID];
            auto rule_json = item->get_rule_json(forView, outboundTag);
            if (rule_json.empty()) {
                MW_show_log("Aborted generating routing section, an error has occurred");
                if (sourceIndexes) sourceIndexes->clear();
                return {};
            }
            res += rule_json;
            if (sourceIndexes) sourceIndexes->append(static_cast<int>(index));
        }
        return res;
    }

    std::shared_ptr<RouteProfile> RouteProfile::GetDefaultChain() {
        auto defaultChain = std::make_shared<RouteProfile>();
        defaultChain->name = "Default";
        return defaultChain;
    }

    std::shared_ptr<QList<int>> RouteProfile::get_used_outbounds() const {
        auto res = std::make_shared<QList<int>>();
        for (const auto& item: Rules) {
            if (item->disabled || item->effective_action() != "route") continue;
            res->push_back(item->outboundID);
        }
        return res;
    }

    QString RouteProfile::RuleLabel(qsizetype index) const {
        const QString& ruleName = Rules.at(index)->name;
        return ruleName.trimmed().isEmpty() ? "#" + QString::number(index + 1) : ruleName;
    }

    static void addPrefixedSites(QStringList& out, const QString& prefix, const QStringList& values) {
        for (const auto& value: values) {
            const QString v = value.trimmed();
            if (!v.isEmpty()) out << (prefix.isEmpty() || v.contains(u':') ? v : prefix + v);
        }
    }

    static QStringList routeRuleSites(const RouteRule& rule) {
        QStringList res;
        addPrefixedSites(res, "geosite:", rule.geosite);
        addPrefixedSites(res, "full:", rule.domain);
        addPrefixedSites(res, "domain:", rule.domain_suffix);
        addPrefixedSites(res, "keyword:", rule.domain_keyword);
        addPrefixedSites(res, "regexp:", rule.domain_regex);
        return res;
    }

    QList<RouteProfile::RoutedSites> RouteProfile::get_routed_sites() const {
        QList<RoutedSites> res;
        for (const auto& item: Rules) {
            if (item->disabled || item->effective_action() != "route") continue;
            if (const auto sites = routeRuleSites(*item); !sites.isEmpty())
                res << RoutedSites{item->outboundID == directID, sites};
        }
        return res;
    }

    bool RouteProfile::ProxiesOnlyListedSites() const {
        if (defaultOutboundID != directID) return false;
        return std::all_of(Rules.cbegin(), Rules.cend(), [](const std::shared_ptr<RouteRule>& item) {
            if (item->disabled) return true;
            if (item->effective_action() != "route" || item->outboundID == directID) return true;
            return !routeRuleSites(*item).isEmpty() || !item->geoip.isEmpty() || !item->ip_cidr.isEmpty() || item->ip_is_private;
        });
    }

    QStringList RouteProfile::get_direct_ips() const {
        QStringList res;
        for (const auto& item: Rules) {
            if (item->disabled || item->build_skips() || (item->type != custom && item->isEmpty())) continue;
            const auto action = item->effective_action();
            const bool direct = item->outboundID == directID;
            if (direct && action == "route" && item->matches_by_destination_only()) {
                addPrefixedSites(res, "geoip:", item->geoip);
                addPrefixedSites(res, "", item->ip_cidr);
            } else if ((action == "reject" || !direct) && !item->names_destination()) {
                break;
            }
        }
        return res;
    }

    RouteProfile::TunRanges RouteProfile::get_tun_ranges() const {
        TunRanges res;
        for (const auto& item: Rules) {
            if (item->disabled) continue;
            const bool direct = item->outboundID == directID && item->effective_action() == "route";
            if (direct) continue;
            if (item->ip_is_private) addPrefixedSites(res.hijacked, {}, dataManager->settingsRepo->vpn_private_ranges);
            addPrefixedSites(res.hijacked, {}, item->ip_cidr);
        }
        return res;
    }

    QString RouteProfile::GetSimpleRules(simpleAction action) const {
        QString res;
        for (const auto& rule : Rules) {
            const auto* simple = simpleTypeOf(rule->type);
            if (simple == nullptr || simple->action != action) continue;
            for (const auto& prefix : simplePrefixes) {
                for (const auto& value : std::as_const((*rule).*prefix.values)) res += SimpleLine{&prefix, value}.text() + "\n";
            }
        }
        return res;
    }

    QString RouteProfile::UpdateSimpleRules(const QString& content, simpleAction action, const QString& label) {
        const auto stored = [](const SimplePrefix& prefix, const QString& value) { return parseSimpleLine(SimpleLine{&prefix, value}.text()); };

        QList<std::shared_ptr<RouteRule>> own;
        QSet<QString> held;
        for (const auto& rule : std::as_const(Rules)) {
            const auto* simple = simpleTypeOf(rule->type);
            if (simple == nullptr || simple->action != action) continue;
            own << rule;
            for (const auto& prefix : simplePrefixes) {
                for (const auto& value : std::as_const((*rule).*prefix.values)) held << stored(prefix, value).text();
            }
        }

        QString res;
        QSet<QString> wanted;
        QList<SimpleLine> added;
        const auto items = content.split("\n");
        for (qsizetype i = 0; i < items.size(); ++i) {
            const auto line = parseSimpleLine(items[i]);
            const QString text = line.text();
            if (!held.contains(text) && !wanted.contains(text)) {
                if (const auto issue = CheckSimpleRule(items[i]); issue.severity == Validation::Severity::Error && !issue.message.isEmpty()) {
                    res += QCoreApplication::translate("Validation", "Line %1 of the %2 rules (\"%3\"): %4")
                               .arg(QString::number(i + 1), label.isEmpty() ? simpleActionToString(action) : label, items[i].trimmed(), issue.message) + "\n";
                    continue;
                }
                if (line.prefix == nullptr) continue;
                added << line;
            }
            wanted << text;
        }

        for (const auto& rule : std::as_const(own)) {
            const auto* simple = simpleTypeOf(rule->type);
            const auto clean = NewSimpleRule(simple->type);
            rule->action = clean->action;
            rule->outboundID = clean->outboundID;
            for (const auto& prefix : simplePrefixes) {
                QStringList kept;
                for (const auto& value : std::as_const((*rule).*prefix.values)) {
                    const auto line = stored(prefix, value);
                    if (wanted.contains(line.text())) kept << line.value;
                }
                kept.removeDuplicates();
                (*rule).*prefix.values = kept;
            }
        }
        std::shared_ptr<RouteRule> rule;
        for (const auto& line : std::as_const(added)) {
            if (rule == nullptr) rule = rule_for_new_line(SimpleKind::Address, {action});
            ((*rule).*line.prefix->values).append(line.value);
        }
        Rules.removeIf([&own](const auto& r) { return r->isEmpty() && own.contains(r); });
        return res;
    }

    RuleIssue RouteProfile::CheckSimpleRule(const QString& rawLine) {
        if (rawLine.trimmed().isEmpty()) return {};
        const auto line = parseSimpleLine(rawLine);
        if (line.prefix == nullptr) {
            return {Validation::Severity::Error, {},
                    QCoreApplication::translate("Validation", "Start the line with domain:, suffix:, keyword:, regex:, geosite:, geoip: or ip:."),
                    {}, {}};
        }
        const QString attr = line.prefix->attr;
        if (line.value.isEmpty())
            return {Validation::Severity::Error, attr, QCoreApplication::translate("Validation", "Add a value after \"%1:\".").arg(line.prefix->prefix), {}, {}};
        return RouteRule::check_value(attr, line.value);
    }

    bool RouteProfile::AppendSimpleRule(const QString& rawRule, const SimpleTarget& target) {
        const auto line = parseSimpleLine(rawRule);
        if (line.prefix == nullptr || IsSimpleListOff(target)) return false;
        if (const auto issue = CheckSimpleRule(rawRule); issue.severity == Validation::Severity::Error && !issue.message.isEmpty()) return false;
        const auto rule = rule_for_new_line(line.prefix->kind, target);
        if (rule == nullptr) return false;
        if (auto& values = (*rule).*line.prefix->values; !values.contains(line.value)) values.append(line.value);
        return true;
    }

    bool RouteProfile::IsSimpleListOff(const SimpleTarget& target) const {
        if (target.isServer()) return false;
        bool found = false;
        for (const auto& rule : Rules) {
            const auto* simple = simpleTypeOf(rule->type);
            if (simple == nullptr || simple->action != target.action) continue;
            if (!rule->disabled) return false;
            found = true;
        }
        return found;
    }

    bool RouteProfile::IsReplacedByUpdates(const RouteRule& rule) const {
        return rule.remote && (isRemote || source_gid >= 0);
    }

    static bool routeRuleHoldsOnly(const RouteRule& rule, SimpleKind kind) {
        const auto own = [kind](const QString& attr) {
            return std::ranges::any_of(simplePrefixes, [&](const SimplePrefix& prefix) { return prefix.kind == kind && attr == QLatin1String(prefix.attr); });
        };
        return std::ranges::all_of(RouteRule::attribute_table(), [&](const RouteRuleAttribute& attr) {
            return attr.name == "outbound" || attr.name == "action" || own(attr.name) || RouteRule::is_attribute_at_default(rule, attr.name);
        });
    }

    bool RouteProfile::TakesNewLines(const RouteRule& rule) const {
        if (IsReplacedByUpdates(rule)) return false;
        const auto* simple = simpleTypeOf(rule.type);
        if (simple == nullptr) return true;
        const auto clean = NewSimpleRule(simple->type);
        const bool sameTarget = rule.effective_action() == clean->action && (clean->action != "route" || rule.outboundID == clean->outboundID);
        return sameTarget && routeRuleHoldsOnly(rule, simple->kind);
    }

    QString RouteProfile::UniqueRuleName(const QString& base) const {
        QString ruleName = base;
        for (int n = 2; std::any_of(Rules.cbegin(), Rules.cend(), [&ruleName](const auto& rule) { return rule->name == ruleName; }); ++n)
            ruleName = base + QLatin1Char(' ') + QString::number(n);
        return ruleName;
    }

    QString RouteProfile::NumberedRuleName(const QString& base, const QSet<QString>& taken) {
        QString ruleName = base;
        for (int n = 2; taken.contains(ruleName); ++n) ruleName = base + " (" + Int2String(n) + ")";
        return ruleName;
    }

    void RouteProfile::NumberDownloadedNames() {
        QSet<QString> taken;
        for (const auto& rule: Rules) {
            if (!rule->remote || rule->name.trimmed().isEmpty()) continue;
            rule->name = NumberedRuleName(rule->name, taken);
            taken.insert(rule->name);
        }
    }

    bool RouteProfile::HasSimpleRule(const QString& rawRule, const SimpleTarget& target) const {
        const auto line = parseSimpleLine(rawRule);
        if (line.prefix == nullptr || line.value.isEmpty()) return false;
        const auto rules = rules_for(line.prefix->kind, target);
        return std::any_of(rules.cbegin(), rules.cend(), [&line](const auto& rule) { return ((*rule).*line.prefix->values).contains(line.value); });
    }

    bool RouteProfile::RemoveSimpleRule(const QString& rawRule, const SimpleTarget& target) {
        const auto line = parseSimpleLine(rawRule);
        if (line.prefix == nullptr || line.value.isEmpty()) return false;
        bool removed = false;
        for (const auto& rule : rules_for(line.prefix->kind, target)) {
            if (((*rule).*line.prefix->values).removeAll(line.value) == 0) continue;
            removed = true;
            if (target.isServer() ? !rule->has_match_conditions() : rule->isEmpty()) Rules.removeOne(rule);
        }
        return removed;
    }

    QList<int> RouteProfile::ServersHoldingSimpleRule(const QString& rawRule) const {
        const auto line = parseSimpleLine(rawRule);
        QList<int> servers;
        if (line.prefix == nullptr || line.value.isEmpty()) return servers;
        for (const auto& rule : Rules) {
            if (servers.contains(rule->outboundID) || !is_server_rule_for(*rule, line.prefix->kind)) continue;
            if (((*rule).*line.prefix->values).contains(line.value)) servers << rule->outboundID;
        }
        return servers;
    }

    QString RouteProfile::CoveringSimpleRule(const QString& rawRule, const SimpleTarget& target, SimpleTarget* coveringTarget) const {
        const auto line = parseSimpleLine(rawRule);
        if (line.prefix == nullptr || line.value.isEmpty()) return {};
        const QString prefix = line.prefix->prefix;
        const QString& value = line.value;
        if (prefix != "suffix" && prefix != "keyword") return {};

        const auto addressTarget = [](const RouteRule& rule) -> std::optional<SimpleTarget> {
            if (const auto* simple = simpleTypeOf(rule.type); simple != nullptr && simple->kind == SimpleKind::Address) return SimpleTarget{simple->action};
            if (is_server_rule_for(rule, SimpleKind::Address)) return SimpleTarget{proxy, rule.outboundID};
            return std::nullopt;
        };

        const auto own = rules_for(line.prefix->kind, target);
        const auto holder = std::find_if(own.cbegin(), own.cend(), [&](const auto& rule) {
            return !rule->disabled && ((*rule).*line.prefix->values).contains(value);
        });
        auto place = holder != own.cend() ? *holder : rule_to_extend(own, IsSimpleListOff(target));
        if (place == nullptr && !own.isEmpty()) place = own.last();
        for (const auto& rule : Rules) {
            if (rule == place) break;
            const auto other = addressTarget(*rule);
            if (!other || *other == target || rule->disabled) continue;

            for (const auto& keyword : rule->domain_keyword) {
                const QString k = keyword.toLower();
                if (!k.isEmpty() && value.contains(k) && !(prefix == "keyword" && k == value)) {
                    *coveringTarget = *other;
                    return "keyword:" + keyword;
                }
            }
            if (prefix != "suffix") continue;
            for (const auto& suffix : rule->domain_suffix) {
                const QString s = suffix.toLower();
                if (!s.isEmpty() && value.endsWith("." + s)) {
                    *coveringTarget = *other;
                    return "suffix:" + suffix;
                }
            }
        }
        return {};
    }

    bool RouteProfile::is_server_rule_for(const RouteRule& rule, SimpleKind kind) {
        return rule.type == custom && !rule.disabled && rule.action == "route" && rule.outboundID >= 0 && rule.has_match_conditions() && routeRuleHoldsOnly(rule, kind);
    }

    QList<std::shared_ptr<RouteRule>> RouteProfile::rules_for(SimpleKind kind, const SimpleTarget& target) const {
        QList<std::shared_ptr<RouteRule>> rules;
        const auto type = simpleTypeFor(target.action, kind);
        for (const auto& rule : Rules) {
            if (target.isServer() ? rule->outboundID == target.serverID && is_server_rule_for(*rule, kind) : rule->type == type)
                rules << rule;
        }
        return rules;
    }

    std::shared_ptr<RouteRule> RouteProfile::rule_to_extend(const QList<std::shared_ptr<RouteRule>>& own, bool listOff) const {
        for (const auto& rule : own) {
            if (rule->disabled == listOff && TakesNewLines(*rule)) return rule;
        }
        return nullptr;
    }

    std::shared_ptr<RouteRule> RouteProfile::rule_for_new_line(SimpleKind kind, const SimpleTarget& target) {
        const auto own = rules_for(kind, target);
        const bool listOff = IsSimpleListOff(target);
        auto rule = rule_to_extend(own, listOff);
        if (rule != nullptr) return rule;
        if (target.isServer()) {
            const auto server = Configs::dataManager->profilesRepo->GetProfile(target.serverID);
            if (!server) return nullptr;
            rule = std::make_shared<RouteRule>();
            rule->outboundID = target.serverID;
            const QString serverName = server->name.trimmed().isEmpty() && server->outbound ? server->outbound->DisplayTypeAndName() : server->name;
            rule->name = QStringLiteral("%1 (address)").arg(serverName);
        } else {
            rule = NewSimpleRule(simpleTypeFor(target.action, kind));
            rule->disabled = listOff;
        }
        rule->name = UniqueRuleName(rule->name);
        Rules.insert(own.isEmpty() ? Rules.size() : Rules.indexOf(own.last()) + 1, rule);
        return rule;
    }
}
