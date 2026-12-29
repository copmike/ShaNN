#pragma once
#include <QJsonObject>
#include <QUrl>

#include <variant>

#include "include/global/Validation.hpp"

namespace Configs {
    struct RuleIssue {
        Validation::Severity severity = Validation::Severity::Error;
        QString attr;
        QString message;
        // The offending list item; empty when the message is about the attribute as a whole.
        QString value;
        // The other attribute of a cross-field problem.
        QString related;
    };

    enum inputType {trufalse, select, text};

    enum outboundID {proxyID=-1, directID=-2, blockID=-3};
    inline QString outboundIDToString(int id)
    {
        if (id == proxyID) return {"proxy"};
        if (id == directID) return {"direct"};
        if (id == blockID) return {"block"};
        return {"unknown"};
    }
    inline outboundID stringToOutboundID(const QString& out)
    {
        if (out == "proxy") return proxyID;
        if (out == "direct") return directID;
        if (out == "block") return blockID;
        return proxyID;
    }

    // New rule types MUST be appended: RouteRule::type is persisted as the raw int.
    enum ruleType {custom, simpleAddressProxy, simpleAddressBypass, simpleAddressBlock};

    // Fixed underlying type so headers that only pass it around (mainwindow.h) can forward-declare it.
    enum simpleAction : int {bypass, block, proxy};

    enum class SimpleKind { Address };

    // A quick list keeps one rule type per kind. The token is the share schema's and the name is stored with the rule: change neither.
    struct SimpleType {
        ruleType type;
        simpleAction action;
        SimpleKind kind;
        const char* token;
        const char* name;
    };

    inline constexpr SimpleType simpleTypes[] = {
        {simpleAddressProxy, proxy, SimpleKind::Address, "simple_address_proxy", "Simple Address Proxy"},
        {simpleAddressBypass, bypass, SimpleKind::Address, "simple_address_bypass", "Simple Address Bypass"},
        {simpleAddressBlock, block, SimpleKind::Address, "simple_address_block", "Simple Address Block"},
    };

    // Null for a custom rule.
    constexpr const SimpleType* simpleTypeOf(int type)
    {
        for (const auto& row : simpleTypes) {
            if (row.type == type) return &row;
        }
        return nullptr;
    }

    constexpr ruleType simpleTypeFor(simpleAction action, SimpleKind kind)
    {
        for (const auto& row : simpleTypes) {
            if (row.action == action && row.kind == kind) return row.type;
        }
        return custom;
    }

    inline QString ruleTypeToToken(int type)
    {
        const auto* simple = simpleTypeOf(type);
        return simple != nullptr ? simple->token : "custom";
    }

    inline ruleType tokenToRuleType(const QString& token)
    {
        for (const auto& row : simpleTypes) {
            if (token == QLatin1String(row.token)) return row.type;
        }
        return custom;
    }

    struct RouteRuleAttribute;

    class RouteRule {
    public:
        bool operator==(const RouteRule& other) const = default;

        QString name = "";
        int type = custom;
        // Kept in the profile but left out of the generated config.
        bool disabled = false;
        // Came from the profile's remote source, so the next update replaces it. Local state, never shared.
        bool remote = false;

        QString network;
        QString protocol;
        QList<QString> inbound;
        QList<QString> domain;
        QList<QString> domain_suffix;
        QList<QString> domain_keyword;
        QList<QString> domain_regex;
        QList<QString> geosite;
        QList<QString> source_ip_cidr;
        bool source_ip_is_private = false;
        QList<QString> ip_cidr;
        bool ip_is_private = false;
        QList<QString> geoip;
        QList<QString> source_port;
        QList<QString> source_port_range;
        QList<QString> port;
        QList<QString> port_range;

        int outboundID = directID; // -1 is proxy, -2 is direct, -3 is block
        QString action = "route";  // "route" or "reject"

        // Converts the rule into a native Xray routing.rules[] object (or a readable view when forView is true).
        [[nodiscard]] QJsonObject get_rule_json(bool forView = false, const QString& outboundTag = "") const;
        [[nodiscard]] QJsonObject to_share_json() const;

        static const QList<RouteRuleAttribute>& attribute_table();
        static QStringList get_attributes();
        [[nodiscard]] static bool is_attribute_at_default(const RouteRule& rule, const QString& attr);
        void clear_attribute_value(const QString& attr);
        static inputType get_input_type(const QString& fieldName);
        static QStringList get_values_for_field(const QString& fieldName);
        [[nodiscard]] QStringList get_current_value_string(const QString& fieldName) const;
        [[nodiscard]] QString get_current_value_bool(const QString& fieldName) const;
        void set_field_value(const QString& fieldName, const QStringList& value);
        [[nodiscard]] bool isEmpty() const;
        // A custom rule without match conditions would catch all traffic.
        [[nodiscard]] bool build_skips() const;
        [[nodiscard]] bool canEditAttr(const QString &attr) const;

        [[nodiscard]] static bool is_list_attribute(const QString& attr);
        [[nodiscard]] static bool is_match_attribute(const QString& attr);
        [[nodiscard]] static QStringList action_scope(const QString& attr);
        // "reject" for a route rule to blockID, else action.
        [[nodiscard]] QString effective_action() const;
        [[nodiscard]] bool has_match_conditions() const;
        static const QStringList& destination_attributes();
        [[nodiscard]] bool names_destination() const;
        [[nodiscard]] bool matches_by_destination_only() const;
        [[nodiscard]] static RuleIssue check_value(const QString& attr, const QString& value);
        [[nodiscard]] QList<RuleIssue> validate() const;
        [[nodiscard]] static QList<RuleIssue> cross_checks();
    };

    // action and outbound have no member: their values are read and written by hand.
    struct RouteRuleAttribute {
        enum Flag { Match = 1 };
        enum class Json { Plain, Numbers, ByHand };

        QString name;
        std::variant<std::monostate, QString RouteRule::*, QStringList RouteRule::*, bool RouteRule::*> member;
        inputType input = text;
        int flags = 0;
        QStringList scope;
        const char* column = nullptr;
        Json json = Json::Plain;
        bool (*unset)(const QString& value) = nullptr;
        QStringList (*values)() = nullptr;
        QString (*check)(const QString& value, Validation::Severity* severity) = nullptr;

        template<typename T>
        [[nodiscard]] T* field(RouteRule& rule) const {
            const auto ptr = std::get_if<T RouteRule::*>(&member);
            return ptr != nullptr ? &(rule.*(*ptr)) : nullptr;
        }
        template<typename T>
        [[nodiscard]] const T* field(const RouteRule& rule) const {
            const auto ptr = std::get_if<T RouteRule::*>(&member);
            return ptr != nullptr ? &(rule.*(*ptr)) : nullptr;
        }
    };

    // One "prefix:value" line type of the quick lists.
    struct SimplePrefix {
        const char* prefix;
        const char* attr;
        QList<QString> RouteRule::* values;
        SimpleKind kind = SimpleKind::Address;
        bool lowercase = false;
    };

    inline constexpr SimplePrefix simplePrefixes[] = {
        {"domain", "domain", &RouteRule::domain, SimpleKind::Address, true},
        {"suffix", "domain_suffix", &RouteRule::domain_suffix, SimpleKind::Address, true},
        {"keyword", "domain_keyword", &RouteRule::domain_keyword, SimpleKind::Address, true},
        {"regex", "domain_regex", &RouteRule::domain_regex, SimpleKind::Address, false},
        {"geosite", "geosite", &RouteRule::geosite, SimpleKind::Address, true},
        {"geoip", "geoip", &RouteRule::geoip, SimpleKind::Address, true},
        {"ip", "ip_cidr", &RouteRule::ip_cidr, SimpleKind::Address, false},
    };

    struct SimpleLine {
        const SimplePrefix* prefix = nullptr;
        QString value;
        [[nodiscard]] QString text() const { return prefix != nullptr ? QString::fromLatin1(prefix->prefix) + QLatin1Char(':') + value : QString(); }
    };
    SimpleLine parseSimpleLine(const QString& line);
} // namespace Configs
