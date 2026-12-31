#pragma once

#include <QKeySequence>
#include <QMap>
#include <QString>
#include <QStringList>

#include "include/global/Const.hpp"
#include "include/sys/UrlScheme.hpp"

namespace Configs {
    inline constexpr auto kDefaultServiceChecksUrl =
        "https://raw.githubusercontent.com/throneproj/routeprofiles/servicecheck/checks-v1.json";

    inline QStringList defaultTunPrivateRanges() {
        return {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4",
                "fc00::/7", "fe80::/10", "ff00::/8"};
    }

    struct SettingsValues {
        QString mainWindowGeometry;
        QString log_level = "warning";
        QString test_latency_url = "http://cp.cloudflare.com/";
        QString direct_test_url = "";
        bool exit_country_lookup = true;
        QString exit_lookup_provider = "auto";
        QStringList service_check_disabled = {};
        bool service_check_update_enabled = true;
        QString service_check_definitions_url = QString::fromLatin1(kDefaultServiceChecksUrl);
        int url_test_timeout_ms = 5000;
        bool url_test_check_stall = true;
        bool disable_tray = false;
        int test_concurrent = 10;
        int current_group = 0;

        QString theme = "0";
        int language = 0;
        QString font = "";
        int font_size = 0;
        QString mw_size = "";
        QString routing_settings_size = "";
        QString process_bypass_size = "";
        QStringList log_exclude_regex = {};
        bool start_minimal = false;
        int max_log_line = 500;
        QString log_font_family = "";
        int log_font_size = 0;
        QString log_file_level = "debug";
        int log_file_total_mb = 16;
        int log_file_max_mb = 4;
        int log_file_count = 100;
        int log_file_hours = 0;
        int log_file_keep_days = 0;
        QString splitter_state = "";
        bool enable_stats = true;
        int stats_tab = 0;
        QStringList stats_tab_order = {};
        QStringList traffic_graph_hidden = {};
        QStringList traffic_graph_shown = {};
        int traffic_graph_hidden_dirs = 0;
        int traffic_graph_seconds = 120;
        bool traffic_graph_smooth = true;
        bool traffic_graph_extras = false;
        int connection_sort = 0;
        bool connection_sort_asc = false;
        bool connection_groups_expanded = false;
        bool connection_show_closed = true;
        QStringList connection_column_widths = {};
        int traffic_stats_retention_days = 90;
        bool disable_traffic_aggregation = false;
        int speed_test_mode = TestConfig::FULL;
        int speed_test_timeout_ms = 5000;
        QString simple_dl_url = "http://cachefly.cachefly.net/5mb.test";
        bool compound_test_url = true;
        bool compound_test_remove_unavailable = false;
        bool compound_test_services = false;
        bool compound_test_speed = true;
        QStringList compound_test_service_ids = {};
        bool allow_beta_update = false;
        bool use_custom_icons = false;
        bool follow_status_in_taskbar = true;
        bool monochrome_tray_icon = false;
        bool skip_delete_confirmation = false;
        bool show_config_security = false;
        bool ui_animations = true;
        int last_filter_column = -1;
        QStringList profile_column_order = {};

        QString url_scheme_mirror = "";
        bool url_scheme_auto_register = false;
        QString file_assoc_mirror = "";
        bool file_assoc_auto_register = false;

        // Network
        bool net_use_proxy = false;
        bool net_insecure = false;
        bool reset_proxy_on_disable_sp = false;

        // Subscription
        QString user_agent = "";
        int sub_tls_version = 0;
        int sub_http_version = 0;
        int sub_auto_update = -30;
        bool sub_respect_server_interval = false;
        bool sub_clear = false;
        bool sub_show_change_popup = true;
        bool sub_send_hwid = false;
        QString sub_custom_hwid_params = "";
        bool allow_stopping_active_profile = false;

        // Security
        bool skip_cert = false;
        QString utlsFingerprint = "";
        bool kill_switch = false;

        // Remote API
        bool remote_api_enable = false;
        bool remote_api_lan = false;
        bool remote_api_admin_lan = false;
        int remote_api_port = 9095;
        QString remote_api_key = "";
        QString remote_api_allow = "";

        // WebDAV backup and device identity
        QString webdav_server = "";
        QString webdav_user = "";
        QString webdav_pass = "";
        QString webdav_path = "ShaNN";
        bool webdav_use_proxy = false;
        QString device_id = "";
        QString device_name = "";
        QString backup_dir = "";
        QStringList sub_announce_seen = {};

        // Remember
        bool remember_system_proxy = false;
        bool remember_tun = false;
        int remember_id = NoProfileId;
        int last_connected_id = NoProfileId;
        bool remember_enable = false;
        QMap<QString, QKeySequence> shortcuts;

        // Routing & DNS
        int current_route_id = 1;
        bool process_bypass_enable = true;
        QStringList process_bypass_list = {};
        int route_auto_update = -1440;
        qint64 route_auto_update_last = 0;
        QString remote_dns = "https://1.1.1.1/dns-query, https://8.8.8.8/dns-query";
        bool remote_dns_disable_ipv6 = false;
        QString direct_dns = "https+local://1.1.1.1/dns-query";
        bool direct_dns_disable_ipv6 = false;
        QStringList remote_dns_history = {};
        QStringList direct_dns_history = {};
        bool enable_dns_routing = true;
        bool dns_fake_enable = false;
        bool dns_use_system_hosts = false;
        bool dns_skip_hosts_when_fake_enable = false;
        QString active_routing = "Default";
        QString resolve_domain_strategy = "";
        QString default_domain_strategy = "";
        bool xray_happy_eyeballs_enable = false;
        bool xray_happy_eyeballs_prioritize_ipv6 = false;
        int xray_happy_eyeballs_try_delay_ms = 250;
        int xray_happy_eyeballs_interleave = 1;
        int xray_happy_eyeballs_max_concurrent_try = 4;
        QString xray_happy_eyeballs_success_definition = "tcpConnected";
        bool xray_happy_eyeballs_assurance_first_interleave = false;

        // Mixed Inbound (SOCKS + HTTP)
        bool disable_mixed_inbound = false;
        QString inbound_address = "127.0.0.1";
        int inbound_socks_port = 2080;
        bool random_inbound_port = false;
        bool inbound_auth = false;
        QString inbound_user = "";
        QString inbound_pass = "";

        // Native Xray TUN
        int vpn_mtu = 1500;
        bool disable_private_range_bypass = false;
        QStringList vpn_private_ranges = defaultTunPrivateRanges();
        bool vpn_ipv6 = false;
        QString vpn_tun_ipv4_cidr = "172.19.0.1/30";
        QString vpn_tun_ipv6_cidr = "fdfe:dcba:9876::1/126";
        bool disable_privilege_req = false;

        // Hotkeys
        QString hotkey_mainwindow = "";
        QString hotkey_group = "";
        QString hotkey_route = "";
        QString hotkey_system_proxy_menu = "";
        QString hotkey_toggle_system_proxy = "";
        QString hotkey_toggle_connection = "";
        QString hotkey_toggle_tun = "";

        // Xray
        QString xray_log_level = "warning";
        int xray_mux_concurrency = 8;
        int xray_mux_max_connections = 0;
        int xray_mux_xudp_concurrency = 16;
        QString xray_mux_xudp_proxy_udp443 = "reject";
        bool xray_mux_default_on = false;
        bool xray_use_system_ca = false;
        QString xray_geoip_url = "https://github.com/Loyalsoldier/v2ray-rules-dat/raw/release/geoip.dat";
        QString xray_geosite_url = "https://github.com/Loyalsoldier/v2ray-rules-dat/raw/release/geosite.dat";
        QStringList xray_geoip_url_history = {};
        QStringList xray_geosite_url_history = {};

        // Backup & misc
        QStringList backup_parts = {};
        QStringList extraCorePaths = {};
        QStringList dial_bind_interface_history = {};
    };
}
