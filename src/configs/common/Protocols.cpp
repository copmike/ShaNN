#include "include/configs/common/Protocols.h"

#include <algorithm>

#include <QCoreApplication>

#include "include/configs/common/OutboundFactory.h"
#include "include/configs/outbounds/chain.h"
#include "include/configs/outbounds/custom.h"
#include "include/configs/outbounds/direct.h"
#include "include/configs/outbounds/extracore.h"
#include "include/configs/outbounds/http.h"
#include "include/configs/outbounds/hysteria.h"
#include "include/configs/outbounds/shadowsocks.h"
#include "include/configs/outbounds/socks.h"
#include "include/configs/outbounds/trojan.h"
#include "include/configs/outbounds/vmess.h"
#include "include/configs/outbounds/wireguard.h"
#include "include/configs/outbounds/xrayVless.h"

namespace Configs::Protocols {
    namespace {
        template <class T>
        outbound *protocolsCreate() {
            return new T();
        }

        constexpr ProtocolInfo kProtocolsTable[] = {
            {.id = "socks", .create = protocolsCreate<socks>,
             .importSchemes = {"socks5://", "socks4://", "socks4a://", "socks://"},
             .filterRank = 7, .filterLabel = QT_TRANSLATE_NOOP("DialogEditGroupAdvanced", "SOCKS")},
            {.id = "http", .create = protocolsCreate<http>,
             .importSchemes = {"http://", "https://"},
             .filterRank = 8, .filterLabel = QT_TRANSLATE_NOOP("DialogEditGroupAdvanced", "HTTP")},
            {.id = "shadowsocks", .create = protocolsCreate<shadowsocks>,
             .importSchemes = {"ss://"},
             .filterRank = 1, .filterLabel = QT_TRANSLATE_NOOP("DialogEditGroupAdvanced", "Shadowsocks")},
            {.id = "trojan", .create = protocolsCreate<Trojan>,
             .importSchemes = {"trojan://"},
             .filterRank = 4, .filterLabel = QT_TRANSLATE_NOOP("DialogEditGroupAdvanced", "Trojan")},
            {.id = "vmess", .create = protocolsCreate<vmess>,
             .importSchemes = {"vmess://"},
             .filterRank = 2, .filterLabel = QT_TRANSLATE_NOOP("DialogEditGroupAdvanced", "VMess")},
            {.id = "vless", .alias = "xrayvless", .create = protocolsCreate<xrayVless>,
             .importSchemes = {"vless://"},
             .filterRank = 3, .filterLabel = QT_TRANSLATE_NOOP("DialogEditGroupAdvanced", "VLESS")},
            {.id = "wireguard", .create = protocolsCreate<wireguard>,
             .importSchemes = {"wg://", "wireguard://"},
             .filterRank = 5, .filterLabel = QT_TRANSLATE_NOOP("DialogEditGroupAdvanced", "WireGuard")},
            {.id = "hysteria", .alias = "hysteria2", .create = protocolsCreate<hysteria>,
             .importSchemes = {"hysteria2://", "hy2://"},
             .filterRank = 6, .filterLabel = QT_TRANSLATE_NOOP("DialogEditGroupAdvanced", "Hysteria2")},
            {.id = "direct", .create = protocolsCreate<direct>, .flags = Serverless | NoScan},
            {.id = "custom", .create = protocolsCreate<Custom>, .flags = Serverless | NoScan,
             .filterRank = 9, .filterLabel = QT_TRANSLATE_NOOP("DialogEditGroupAdvanced", "Custom (JSON)")},
            {.id = "extracore", .create = protocolsCreate<extracore>, .flags = Serverless | NoScan | RunsProgram,
             .foreignRefusal = QT_TRANSLATE_NOOP("Validation", "Refused to import an Extra Core profile: it would run a program on this computer.")},
            {.id = "chain", .create = protocolsCreate<chain>, .flags = Serverless | Composite,
             .foreignRefusal = QT_TRANSLATE_NOOP("Validation", "Refused to import a Proxy Chain profile: its hops are profiles of another installation.")},
        };

        constexpr QLatin1String protocolsLatin1(std::string_view text) {
            return QLatin1String(text.data(), qsizetype(text.size()));
        }

        constexpr std::string_view protocolsSlot(const char *slot) {
            return slot != nullptr ? std::string_view(slot) : std::string_view();
        }

        constexpr bool protocolsIdsUnique() {
            for (const auto &a : kProtocolsTable) {
                if (a.id.empty()) return false;
                for (const auto &b : kProtocolsTable) {
                    if (&a != &b && (a.id == b.id || (!a.alias.empty() && a.alias == b.alias))) return false;
                    if (!a.alias.empty() && a.alias == b.id) return false;
                }
            }
            return true;
        }

        template <std::size_t N>
        constexpr bool protocolsNamesUnique(std::array<const char *, N> ProtocolInfo::*column) {
            for (const auto &a : kProtocolsTable) {
                for (const auto *slot : a.*column) {
                    const auto name = protocolsSlot(slot);
                    if (name.empty()) continue;
                    int count = 0;
                    for (const auto &b : kProtocolsTable) {
                        for (const auto *other : b.*column) count += static_cast<int>(protocolsSlot(other) == name);
                    }
                    if (count != 1) return false;
                }
            }
            return true;
        }

        constexpr bool protocolsSchemesWellFormed() {
            for (const auto &p : kProtocolsTable) {
                for (const auto *slot : p.importSchemes) {
                    const auto scheme = protocolsSlot(slot);
                    if (!scheme.empty() && (!scheme.ends_with("://") || scheme.find(':') != scheme.size() - 3)) return false;
                }
            }
            return true;
        }

        constexpr bool protocolsFilterRanksValid() {
            int listed = 0;
            for (const auto &p : kProtocolsTable) {
                if ((p.filterRank > 0) != (p.filterLabel != nullptr) || p.filterRank < 0) return false;
                if (p.filterRank > 0) ++listed;
            }
            for (int rank = 1; rank <= listed; ++rank) {
                if (std::ranges::count(kProtocolsTable, rank, &ProtocolInfo::filterRank) != 1) return false;
            }
            return true;
        }

        constexpr bool protocolsFlagsConsistent() {
            for (const auto &p : kProtocolsTable) {
                if (p.has(NoScan) && !p.has(Serverless)) return false;
            }
            return true;
        }

        constexpr bool protocolsRefusalsConsistent() {
            const auto unused = [](const auto &names) {
                return std::ranges::all_of(names, [](const char *name) { return protocolsSlot(name).empty(); });
            };
            for (const auto &p : kProtocolsTable) {
                const bool localOnly = p.has(Composite) || p.has(RunsProgram);
                if ((p.foreignRefusal != nullptr) != localOnly) return false;
                if (localOnly && !unused(p.importSchemes)) return false;
            }
            return true;
        }

        static_assert(protocolsIdsUnique(), "ids and aliases must be non-empty and unique");
        static_assert(protocolsSchemesWellFormed(), "a scheme ends in \"://\" and has no other ':'");
        static_assert(protocolsNamesUnique(&ProtocolInfo::importSchemes), "a link scheme maps to one row");
        static_assert(protocolsFilterRanksValid(), "filterRank runs 1..N, labelled");
        static_assert(protocolsFlagsConsistent(), "NoScan needs Serverless");
        static_assert(protocolsRefusalsConsistent(), "exactly Composite and RunsProgram rows are refused and never imported");
    } // namespace

    std::span<const ProtocolInfo> All() {
        return kProtocolsTable;
    }

    const ProtocolInfo *Find(QStringView type) {
        for (const auto &p : kProtocolsTable) {
            if (type == protocolsLatin1(p.id) || (!p.alias.empty() && type == protocolsLatin1(p.alias))) return &p;
        }
        return nullptr;
    }

    bool Is(QStringView type, Flag flag) {
        const auto *protocol = Find(type);
        return protocol != nullptr && protocol->has(flag);
    }

    QStringList IdsWith(Flag flag) {
        QStringList ids;
        for (const auto &p : kProtocolsTable) {
            if (p.has(flag)) ids << QString(p.Id());
        }
        return ids;
    }

    QString Canonical(const QString &type) {
        const auto *protocol = Find(type);
        return protocol != nullptr && type != protocol->Id() ? QString(protocol->Id()) : type;
    }

    const ProtocolInfo *ForLink(std::string_view line) {
        for (const auto &p : kProtocolsTable) {
            for (const auto *slot : p.importSchemes) {
                const auto scheme = protocolsSlot(slot);
                if (!scheme.empty() && line.starts_with(scheme)) return &p;
            }
        }
        return nullptr;
    }
} // namespace Configs::Protocols

namespace Configs
{
    namespace {
        class unsupportedOutbound final : public outbound
        {
        public:
            explicit unsupportedOutbound(const QString& type) : type(type) { invalid = true; }

            QString DisplayType() override { return type; }

            SecurityInfo GetSecurity() override { return {}; }

            QString ExportToLink() override { return {}; }

            BuildResult Build() override
            {
                return {{}, QCoreApplication::translate("Validation", "Unsupported profile type \"%1\".").arg(type)};
            }

        private:
            QString type;
        };
    }

    outbound* NewOutboundByType(const QString& type)
    {
        if (const auto* protocol = Protocols::Find(type)) return protocol->create();
        return new unsupportedOutbound(type);
    }

    QString RefusedForeignType(const QString& type)
    {
        const auto* protocol = Protocols::Find(type);
        if (protocol == nullptr || protocol->foreignRefusal == nullptr) return {};
        return QCoreApplication::translate("Validation", protocol->foreignRefusal);
    }
}
