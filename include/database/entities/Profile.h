#pragma once

#include "include/configs/common/Outbound.h"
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

#include "include/database/entities/EndpointSource.h"
#include "include/global/CountryHelper.hpp"

namespace Configs {
    // `latency` sentinel: the test failed while the local network was down, so it says nothing about the profile.
    constexpr int kLatencyInconclusive = -3;
    // `latency` sentinel: passed the test, but freezes under load.
    constexpr int kLatencyStalled = -4;

    enum class ServiceReach { Reached, Missed, Unchecked };

    class Profile {
    public:
        QString type;
        QString name;

        int id = -1;
        int gid = 0;
        int latency = 0;
        qint64 latency_at = 0;
        QString dl_speed;
        QString ul_speed;
        QString test_country;
        std::shared_ptr<Configs::outbound> outbound;
        EndpointSource endpoint;

        qint64 traffic_downlink = 0;
        qint64 traffic_uplink = 0;

        QString ip_out;
        QString service_checks;
        QString runningCountryInfo; // volatile, not saved to db

        Profile() = default;
        Profile(Configs::outbound *outbound, const QString &type_);

        [[nodiscard]] QByteArray IdentityKey() const;
        void ClearTestResults();
        void SetLatency(int ms, qint64 measuredAt = 0);

        [[nodiscard]] bool IsWorking() const { return latency > 0; }

        [[nodiscard]] static bool IsUnavailable(int ms) {
            return ms < 0 && ms != kLatencyInconclusive && ms != kLatencyStalled;
        }

        [[nodiscard]] bool IsUnavailable() const { return IsUnavailable(latency); }
        [[nodiscard]] bool HasLatencyResult() const { return latency != 0 && latency != kLatencyInconclusive; }

        [[nodiscard]] QString DisplayLatency() const;
        [[nodiscard]] QString DisplayExitIP() const;
        [[nodiscard]] QString DisplaySpeed() const;
        [[nodiscard]] QString DisplayTestResult() const;
        [[nodiscard]] qint64 ServiceCheckedAt() const;
        [[nodiscard]] ServiceReach ReachOf(const QStringList &serviceIds) const;
        [[nodiscard]] QString DisplayTraffic() const;
        void ResetTraffic();

        [[nodiscard]] Configs::socks *Socks() const {
            return dynamic_cast<Configs::socks *>(outbound.get());
        }

        [[nodiscard]] Configs::http *Http() const {
            return dynamic_cast<Configs::http *>(outbound.get());
        }

        [[nodiscard]] Configs::shadowsocks *ShadowSocks() const {
            return dynamic_cast<Configs::shadowsocks *>(outbound.get());
        }

        [[nodiscard]] Configs::vmess *VMess() const {
            return dynamic_cast<Configs::vmess *>(outbound.get());
        }

        [[nodiscard]] Configs::Trojan *Trojan() const {
            return dynamic_cast<Configs::Trojan *>(outbound.get());
        }

        [[nodiscard]] Configs::xrayVless *VLESS() const {
            return dynamic_cast<Configs::xrayVless *>(outbound.get());
        }

        [[nodiscard]] Configs::xrayVless *XrayVLESS() const {
            return dynamic_cast<Configs::xrayVless *>(outbound.get());
        }

        [[nodiscard]] Configs::wireguard *Wireguard() const {
            return dynamic_cast<Configs::wireguard *>(outbound.get());
        }

        [[nodiscard]] Configs::hysteria *Hysteria() const {
            return dynamic_cast<Configs::hysteria *>(outbound.get());
        }

        [[nodiscard]] Configs::Custom *Custom() const {
            return dynamic_cast<Configs::Custom *>(outbound.get());
        }

        [[nodiscard]] Configs::chain *Chain() const {
            return dynamic_cast<Configs::chain *>(outbound.get());
        }

        [[nodiscard]] Configs::direct *Direct() const {
            return dynamic_cast<Configs::direct *>(outbound.get());
        }

        [[nodiscard]] Configs::extracore *ExtraCore() const {
            return dynamic_cast<Configs::extracore *>(outbound.get());
        }
    };

    class ProfileFilter {
    public:
        static void Uniq(
            const QList<std::shared_ptr<Profile>> &in,
            QList<std::shared_ptr<Profile>> &out,
            bool keep_last = false,
            bool ignoreMetadata = true
        );

        static void Common(
            const QList<std::shared_ptr<Profile>> &src,
            const QList<std::shared_ptr<Profile>> &dst,
            QList<std::shared_ptr<Profile>> &outSrc,
            QList<std::shared_ptr<Profile>> &outDst,
            bool ignoreMetadata = true
        );

        static void OnlyInSrc(
            const QList<std::shared_ptr<Profile>> &src,
            const QList<std::shared_ptr<Profile>> &dst,
            QList<std::shared_ptr<Profile>> &out,
            bool ignoreMetadata = true
        );

        static void OnlyInSrc_ByPointer(
            const QList<std::shared_ptr<Profile>> &src,
            const QList<std::shared_ptr<Profile>> &dst,
            QList<std::shared_ptr<Profile>> &out);
    };
} // namespace Configs
