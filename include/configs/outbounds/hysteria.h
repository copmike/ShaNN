#pragma once

#include "include/configs/common/Outbound.h"
#include "include/configs/common/xrayStreamSetting.h"

namespace Configs
{
    inline QStringList hysteriaBBRProfiles = {"standard", "conservative", "aggressive"};
    inline QStringList hysteriaObfsTypes = {"salamander", "gecko"};
    constexpr int kHysteriaGeckoDefaultMinPacket = 512;
    constexpr int kHysteriaGeckoDefaultMaxPacket = 1200;

    namespace Checks {
        // One server_ports item: n, a-b or a:b, open ends allowed.
        QString HysteriaPortItem(const QString &item);
        QString HysteriaPortItemOrder(const QString &item);
        // Bare number is seconds.
        QString HysteriaHopInterval(const QString &text);
        QString HysteriaHopMinimum(bool hopping, const QString &interval);
        QString HysteriaHopMaximum(bool hopping, const QString &interval, const QString &intervalMax);
        // 0 means core default (512 / 1200).
        QString HysteriaGeckoSizes(qint64 minSize, qint64 maxSize);
    }

    class hysteria : public outbound
    {
    public:
        QString password;
        QStringList server_ports;
        QString hop_interval;
        QString hop_interval_max;
        int up_mbps = 0;
        int down_mbps = 0;
        // "" = none, "salamander", or "gecko".
        QString obfs_type;
        QString obfs;
        int min_packet_size = 0;
        int max_packet_size = 0;
        QString bbr_profile;
        bool disable_chrome_parrot = false;
        int udp_idle_timeout = 0;

        std::shared_ptr<xrayTLS> tls = std::make_shared<xrayTLS>();
        // Extra finalmask UDP masks / quicParams not represented by the typed fields above.
        QJsonObject extra_finalmask;
        QJsonObject sockopt;

        bool ObfsActive() const {
            return !obfs.isEmpty() && !obfs_type.trimmed().isEmpty();
        }

        bool ServerPortOptional() override {
            return !server_ports.isEmpty();
        }

        void Validate(Validation::Issues &issues) override;

        bool ParseFromLink(const QString &link) override;
        bool ParseFromJson(const QJsonObject &object) override;
        QString ExportToLink() override;
        QJsonObject ExportToJson() override;
        QJsonObject ExportIdentity() override;
        BuildResult Build() override;

        QString DisplayType() override;
        SecurityInfo GetSecurity() override;
    };
}
