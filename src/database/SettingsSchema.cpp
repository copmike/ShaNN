#include "include/database/SettingsSchema.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <type_traits>
#include <utility>

namespace Configs::SettingsSchema {
    namespace {
        std::string compactJson(const QJsonDocument &document) {
            return document.toJson(QJsonDocument::Compact).toStdString();
        }

        std::string serializeShortcuts(const SettingsValues &values) {
            QJsonObject object;
            for (auto it = values.shortcuts.cbegin(); it != values.shortcuts.cend(); ++it) object[it.key()] = it.value().toString();
            return compactJson(QJsonDocument(object));
        }

        void parseShortcuts(SettingsValues &values, const QString &raw) {
            const auto document = QJsonDocument::fromJson(raw.toUtf8());
            if (!document.isObject()) return;
            const auto object = document.object();
            QMap<QString, QKeySequence> shortcuts;
            for (auto it = object.constBegin(); it != object.constEnd(); ++it) shortcuts[it.key()] = QKeySequence(it.value().toString());
            values.shortcuts = std::move(shortcuts);
        }

        void copyShortcuts(const SettingsValues &from, SettingsValues &to) {
            to.shortcuts = from.shortcuts;
        }

        std::vector<Key> buildKeys() {
            using enum Scope;
            const Custom shortcuts{serializeShortcuts, parseShortcuts, copyShortcuts};
            return {
                {"main_window_geometry", &SettingsValues::mainWindowGeometry, Host},
                {"log_level", &SettingsValues::log_level, Host, RestartProfile},
                {"test_url", &SettingsValues::test_latency_url},
                {"direct_test_url", &SettingsValues::direct_test_url, Portable, RestartProfile},
                {"exit_country_lookup", &SettingsValues::exit_country_lookup},
                {"exit_lookup_provider", &SettingsValues::exit_lookup_provider},
                {"service_check_disabled", &SettingsValues::service_check_disabled, Portable, UiProfileList},
                {"service_check_update_enabled", &SettingsValues::service_check_update_enabled},
                {"service_check_definitions_url", &SettingsValues::service_check_definitions_url},
                {"url_test_timeout_ms", &SettingsValues::url_test_timeout_ms, Portable, NoEffect, IntRange{0, 60000}},
                {"url_test_check_stall", &SettingsValues::url_test_check_stall, Portable, RestartProfile},
                {"disable_tray", &SettingsValues::disable_tray, Host, UiTray},
                {"test_concurrent", &SettingsValues::test_concurrent, Portable, NoEffect, IntRange{0, 499}},
                {"current_group", &SettingsValues::current_group},
                {"theme", &SettingsValues::theme, Host},
                {"language", &SettingsValues::language, Host, RestartProgram},
                {"font", &SettingsValues::font, Host},
                {"font_size", &SettingsValues::font_size, Host},
                {"mw_size", &SettingsValues::mw_size, Host},
                {"routing_settings_size", &SettingsValues::routing_settings_size, Host},
                {"process_bypass_size", &SettingsValues::process_bypass_size, Host},
                {"log_exclude_regex", &SettingsValues::log_exclude_regex, Portable, UiLogFilter},
                {"start_minimal", &SettingsValues::start_minimal, Host},
                {"max_log_line", &SettingsValues::max_log_line, Host, UiLogLines},
                {"log_font_family", &SettingsValues::log_font_family, Host, UiLogFont},
                {"log_font_size", &SettingsValues::log_font_size, Host, UiLogFont},
                {"log_file_level", &SettingsValues::log_file_level, Host},
                {"log_file_total_mb", &SettingsValues::log_file_total_mb, Host, LogFiles, IntRange{1, 102400}},
                {"log_file_max_mb", &SettingsValues::log_file_max_mb, Host, LogFiles, IntRange{1, 1024}},
                {"log_file_count", &SettingsValues::log_file_count, Host, LogFiles, IntRange{1, 1000}},
                {"log_file_hours", &SettingsValues::log_file_hours, Host, LogFiles, IntRange{0, 8760}},
                {"log_file_keep_days", &SettingsValues::log_file_keep_days, Host, LogFiles, IntRange{0, 3650}},
                {"splitter_state", &SettingsValues::splitter_state, Host},
                {"enable_stats", &SettingsValues::enable_stats, Portable, RestartProfile},
                {"stats_tab", &SettingsValues::stats_tab},
                {"stats_tab_order", &SettingsValues::stats_tab_order},
                {"traffic_graph_hidden", &SettingsValues::traffic_graph_hidden},
                {"traffic_graph_shown", &SettingsValues::traffic_graph_shown},
                {"traffic_graph_hidden_dirs", &SettingsValues::traffic_graph_hidden_dirs},
                {"traffic_graph_seconds", &SettingsValues::traffic_graph_seconds},
                {"traffic_graph_smooth", &SettingsValues::traffic_graph_smooth},
                {"traffic_graph_extras", &SettingsValues::traffic_graph_extras},
                {"connection_sort", &SettingsValues::connection_sort},
                {"connection_sort_asc", &SettingsValues::connection_sort_asc},
                {"connection_groups_expanded", &SettingsValues::connection_groups_expanded},
                {"connection_show_closed", &SettingsValues::connection_show_closed},
                {"connection_column_widths", &SettingsValues::connection_column_widths, Host},
                {"traffic_stats_retention_days", &SettingsValues::traffic_stats_retention_days},
                {"disable_traffic_aggregation", &SettingsValues::disable_traffic_aggregation, Portable, UiTrafficStats},
                {"speed_test_mode", &SettingsValues::speed_test_mode},
                {"speed_test_timeout_ms", &SettingsValues::speed_test_timeout_ms},
                {"simple_dl_url", &SettingsValues::simple_dl_url},
                {"compound_test_url", &SettingsValues::compound_test_url},
                {"compound_test_remove_unavailable", &SettingsValues::compound_test_remove_unavailable},
                {"compound_test_services", &SettingsValues::compound_test_services},
                {"compound_test_speed", &SettingsValues::compound_test_speed},
                {"compound_test_service_ids", &SettingsValues::compound_test_service_ids},
                {"allow_beta_update", &SettingsValues::allow_beta_update},
                {"use_custom_icons", &SettingsValues::use_custom_icons, Portable, UiTrayIcon},
                {"follow_status_in_taskbar", &SettingsValues::follow_status_in_taskbar, Portable, UiTrayIcon},
                {"monochrome_tray_icon", &SettingsValues::monochrome_tray_icon, Host, UiTrayIcon},
                {"skip_delete_confirmation", &SettingsValues::skip_delete_confirmation},
                {"show_config_security", &SettingsValues::show_config_security, Portable, UiProfileList},
                {"ui_animations", &SettingsValues::ui_animations, Host, UiProfileLook},
                {"last_filter_column", &SettingsValues::last_filter_column},
                {"profile_column_order", &SettingsValues::profile_column_order},
                {"url_scheme_mirror", &SettingsValues::url_scheme_mirror, Host},
                {"url_scheme_auto_register", &SettingsValues::url_scheme_auto_register, Host},
                {"file_assoc_mirror", &SettingsValues::file_assoc_mirror, Host},
                {"file_assoc_auto_register", &SettingsValues::file_assoc_auto_register, Host},
                {"net_use_proxy", &SettingsValues::net_use_proxy},
                {"net_insecure", &SettingsValues::net_insecure},
                {"reset_proxy_on_disable_sp", &SettingsValues::reset_proxy_on_disable_sp, Host},
                {"user_agent2", &SettingsValues::user_agent},
                {"sub_tls_version", &SettingsValues::sub_tls_version},
                {"sub_http_version", &SettingsValues::sub_http_version},
                {"sub_auto_update", &SettingsValues::sub_auto_update, Portable, Periodic},
                {"sub_respect_server_interval", &SettingsValues::sub_respect_server_interval, Portable, Periodic},
                {"sub_clear", &SettingsValues::sub_clear},
                {"sub_show_change_popup", &SettingsValues::sub_show_change_popup},
                {"sub_send_hwid", &SettingsValues::sub_send_hwid},
                {"sub_custom_hwid_params", &SettingsValues::sub_custom_hwid_params},
                {"allow_stopping_active_profile", &SettingsValues::allow_stopping_active_profile},
                {"skip_cert", &SettingsValues::skip_cert, Portable, RestartProfile | UiProfileList},
                {"utlsFingerprint", &SettingsValues::utlsFingerprint, Portable, RestartProfile},
                {"kill_switch", &SettingsValues::kill_switch, Host, RestartProfile | RestartTun | KillSwitch},
                {"remote_api_enable", &SettingsValues::remote_api_enable, Host, RemoteApi},
                {"remote_api_lan", &SettingsValues::remote_api_lan, Host, RemoteApi},
                {"remote_api_admin_lan", &SettingsValues::remote_api_admin_lan, Host, RemoteApi},
                {"remote_api_port", &SettingsValues::remote_api_port, Host, RemoteApi},
                {"remote_api_key", &SettingsValues::remote_api_key, Host, RemoteApi},
                {"remote_api_allow", &SettingsValues::remote_api_allow, Host, RemoteApi},
                {"webdav_server", &SettingsValues::webdav_server, Device},
                {"webdav_user", &SettingsValues::webdav_user, Device},
                {"webdav_pass", &SettingsValues::webdav_pass, Device},
                {"webdav_path", &SettingsValues::webdav_path, Device},
                {"webdav_use_proxy", &SettingsValues::webdav_use_proxy, Device},
                {"device_id", &SettingsValues::device_id, Device},
                {"device_name", &SettingsValues::device_name, Device},
                {"backup_dir", &SettingsValues::backup_dir, Device},
                {"sub_announce_seen", &SettingsValues::sub_announce_seen, Device},
                {"system_proxy_enabled", &SettingsValues::remember_system_proxy, Host},
                {"tun_mode_enabled", &SettingsValues::remember_tun, Host},
                {"remember_id", &SettingsValues::remember_id},
                {"last_connected_id", &SettingsValues::last_connected_id},
                {"remember_enable", &SettingsValues::remember_enable, Host, UiMirrors},
                {"shortcuts", shortcuts, Host, UiShortcuts},
                {"current_route_id", &SettingsValues::current_route_id, Portable, RestartRouting},
                {"process_bypass_enable", &SettingsValues::process_bypass_enable, Host, RestartRouting},
                {"process_bypass_list", &SettingsValues::process_bypass_list, Host, RestartRouting},
                {"route_auto_update", &SettingsValues::route_auto_update, Portable, Periodic},
                {"route_auto_update_last", &SettingsValues::route_auto_update_last},
                {"remote_dns", &SettingsValues::remote_dns, Portable, RestartRouting},
                {"remote_dns_disable_ipv6", &SettingsValues::remote_dns_disable_ipv6, Portable, RestartRouting},
                {"direct_dns", &SettingsValues::direct_dns, Portable, RestartRouting},
                {"direct_dns_disable_ipv6", &SettingsValues::direct_dns_disable_ipv6, Portable, RestartRouting},
                {"remote_dns_history", &SettingsValues::remote_dns_history},
                {"direct_dns_history", &SettingsValues::direct_dns_history},
                {"enable_dns_routing", &SettingsValues::enable_dns_routing, Portable, RestartRouting},
                {"dns_fake_enable", &SettingsValues::dns_fake_enable, Portable, RestartRouting},
                {"dns_use_system_hosts", &SettingsValues::dns_use_system_hosts, Portable, RestartRouting},
                {"dns_skip_hosts_when_fake_enable", &SettingsValues::dns_skip_hosts_when_fake_enable, Portable, RestartRouting},
                {"domain_strategy", &SettingsValues::resolve_domain_strategy, Portable, RestartRouting},
                {"outbound_domain_strategy", &SettingsValues::default_domain_strategy, Portable, RestartRouting},
                {"xray_happy_eyeballs_enable", &SettingsValues::xray_happy_eyeballs_enable, Portable, RestartProfile},
                {"xray_happy_eyeballs_prioritize_ipv6", &SettingsValues::xray_happy_eyeballs_prioritize_ipv6, Portable, RestartProfile},
                {"xray_happy_eyeballs_try_delay_ms", &SettingsValues::xray_happy_eyeballs_try_delay_ms, Portable, RestartProfile, IntRange{0, 60000}},
                {"xray_happy_eyeballs_interleave", &SettingsValues::xray_happy_eyeballs_interleave, Portable, RestartProfile, IntRange{1, 64}},
                {"xray_happy_eyeballs_max_concurrent_try", &SettingsValues::xray_happy_eyeballs_max_concurrent_try, Portable, RestartProfile, IntRange{1, 64}},
                {"xray_happy_eyeballs_success_definition", &SettingsValues::xray_happy_eyeballs_success_definition, Portable, RestartProfile},
                {"xray_happy_eyeballs_assurance_first_interleave", &SettingsValues::xray_happy_eyeballs_assurance_first_interleave, Portable, RestartProfile},
                {"disable_mixed_inbound", &SettingsValues::disable_mixed_inbound, Host, RestartProfile},
                {"inbound_address", &SettingsValues::inbound_address, Host, RestartProfile | UiMirrors},
                {"inbound_socks_port", &SettingsValues::inbound_socks_port, Host, RestartProfile, IntRange{1, 65535}},
                {"random_inbound_port", &SettingsValues::random_inbound_port, Host, RestartProfile},
                {"inbound_auth", &SettingsValues::inbound_auth, Host, RestartProfile},
                {"inbound_user", &SettingsValues::inbound_user, Host, RestartProfile},
                {"inbound_pass", &SettingsValues::inbound_pass, Host, RestartProfile},
                {"active_routing", &SettingsValues::active_routing},
                {"vpn_mtu", &SettingsValues::vpn_mtu, Host, RestartTun | KillSwitch, IntRange{1000, 10000}},
                {"disable_private_range_bypass", &SettingsValues::disable_private_range_bypass, Host, RestartTun | KillSwitch},
                {"vpn_private_ranges", &SettingsValues::vpn_private_ranges, Host, RestartTun | KillSwitch},
                {"vpn_ipv6", &SettingsValues::vpn_ipv6, Host, RestartTun | KillSwitch},
                {"vpn_tun_ipv4_cidr", &SettingsValues::vpn_tun_ipv4_cidr, Host, RestartTun | KillSwitch},
                {"vpn_tun_ipv6_cidr", &SettingsValues::vpn_tun_ipv6_cidr, Host, RestartTun | KillSwitch},
                {"disable_privilege_req", &SettingsValues::disable_privilege_req, Host},
                {"hk_mw", &SettingsValues::hotkey_mainwindow, Host},
                {"hk_group", &SettingsValues::hotkey_group, Host},
                {"hk_route", &SettingsValues::hotkey_route, Host},
                {"hk_spmenu", &SettingsValues::hotkey_system_proxy_menu, Host},
                {"hk_toggle", &SettingsValues::hotkey_toggle_system_proxy, Host},
                {"hk_startstop", &SettingsValues::hotkey_toggle_connection, Host},
                {"hk_tun", &SettingsValues::hotkey_toggle_tun, Host},
                {"xray_log_level", &SettingsValues::xray_log_level, Host, RestartProfile},
                {"xray_mux_concurrency", &SettingsValues::xray_mux_concurrency, Portable, RestartProfile},
                {"xray_mux_max_connections", &SettingsValues::xray_mux_max_connections, Portable, RestartProfile},
                {"xray_mux_xudp_concurrency", &SettingsValues::xray_mux_xudp_concurrency, Portable, RestartProfile},
                {"xray_mux_xudp_proxy_udp443", &SettingsValues::xray_mux_xudp_proxy_udp443, Portable, RestartProfile},
                {"xray_mux_default_on", &SettingsValues::xray_mux_default_on, Portable, RestartProfile},
                {"xray_use_system_ca", &SettingsValues::xray_use_system_ca, Portable, RestartProfile},
                {"xray_geoip_url", &SettingsValues::xray_geoip_url},
                {"xray_geosite_url", &SettingsValues::xray_geosite_url},
                {"xray_geoip_url_history", &SettingsValues::xray_geoip_url_history},
                {"xray_geosite_url_history", &SettingsValues::xray_geosite_url_history},
                {"backup_parts", &SettingsValues::backup_parts, Host},
                {"extra_core_paths", &SettingsValues::extraCorePaths, Host},
                {"dial_bind_ifc_history", &SettingsValues::dial_bind_interface_history, Host},
            };
        }
    } // namespace

    const std::vector<Key> &Keys() {
        static const std::vector<Key> keys = buildKeys();
        return keys;
    }

    const Key *Find(const QString &name) {
        static const QHash<QString, const Key *> index = [] {
            QHash<QString, const Key *> byName;
            for (const auto &key : Keys()) byName.insert(key.name, &key);
            return byName;
        }();
        return index.value(name, nullptr);
    }

    std::string Serialize(const SettingsValues &values, const Key &key) {
        return std::visit(
            [&values](const auto &member) -> std::string {
                if constexpr (std::is_same_v<std::decay_t<decltype(member)>, Custom>) {
                    return member.serialize(values);
                } else {
                    const auto &value = values.*member;
                    using T = std::decay_t<decltype(value)>;
                    if constexpr (std::is_same_v<T, bool>) return value ? "true" : "false";
                    else if constexpr (std::is_same_v<T, QString>) return value.toStdString();
                    else if constexpr (std::is_same_v<T, QStringList>) return compactJson(QJsonDocument(QJsonArray::fromStringList(value)));
                    else return std::to_string(value);
                }
            },
            key.member);
    }

    void Parse(SettingsValues &values, const Key &key, const QString &raw) {
        std::visit(
            [&values, &raw](const auto &member) {
                if constexpr (std::is_same_v<std::decay_t<decltype(member)>, Custom>) {
                    member.parse(values, raw);
                } else {
                    auto &value = values.*member;
                    using T = std::decay_t<decltype(value)>;
                    if constexpr (std::is_same_v<T, bool>) {
                        value = raw == QLatin1String("true") || raw == QLatin1String("1");
                    } else if constexpr (std::is_same_v<T, int>) {
                        value = raw.toInt();
                    } else if constexpr (std::is_same_v<T, qint64>) {
                        value = raw.toLongLong();
                    } else if constexpr (std::is_same_v<T, QString>) {
                        value = raw;
                    } else {
                        const auto document = QJsonDocument::fromJson(raw.toUtf8());
                        if (!document.isArray()) return;
                        const auto array = document.array();
                        QStringList list;
                        list.reserve(array.size());
                        for (const auto &item : array) list << item.toString();
                        value = std::move(list);
                    }
                }
            },
            key.member);
    }

    QStringList Diff(const SettingsValues &a, const SettingsValues &b) {
        QStringList names;
        for (const auto &key : Keys()) {
            if (Serialize(a, key) != Serialize(b, key)) names << key.name;
        }
        return names;
    }

    void Copy(const SettingsValues &from, SettingsValues &to, const QStringList &keys) {
        for (const auto &name : keys) {
            const auto *key = Find(name);
            if (key == nullptr) continue;
            std::visit(
                [&from, &to](const auto &member) {
                    if constexpr (std::is_same_v<std::decay_t<decltype(member)>, Custom>) member.copy(from, to);
                    else to.*member = from.*member;
                },
                key->member);
        }
    }

    quint32 EffectsOf(const QStringList &keys) {
        quint32 effects = NoEffect;
        for (const auto &name : keys) {
            if (const auto *key = Find(name)) effects |= key->effects;
        }
        return effects;
    }

    QStringList KeysIn(Scope scope) {
        QStringList names;
        for (const auto &key : Keys()) {
            if (key.scope == scope) names << key.name;
        }
        return names;
    }
} // namespace Configs::SettingsSchema
