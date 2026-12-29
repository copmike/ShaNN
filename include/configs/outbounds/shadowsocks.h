#pragma once

#include "include/configs/common/Outbound.h"
#include "include/configs/common/xrayMultiplex.h"
#include "include/configs/common/xrayStreamSetting.h"

namespace Configs
{
    inline QStringList shadowsocksMethods = {
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
        "none",
        "aes-128-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "aes-128-cfb",
        "aes-256-cfb",
        "chacha20",
        "chacha20-ietf",
    };

    namespace Checks {
        QString ShadowsocksPassword(const QString &method, const QString &password);
    }

    class shadowsocks : public outbound
    {
    public:
        QString method = "aes-256-gcm";
        QString password;
        bool uot = false;
        std::shared_ptr<xrayStreamSetting> streamSetting = std::make_shared<xrayStreamSetting>();
        std::shared_ptr<xrayMultiplex> multiplex = std::make_shared<xrayMultiplex>();

        bool HasXrayStream() override { return true; }
        bool HasXrayMultiplex() override { return true; }

        std::shared_ptr<xrayStreamSetting> GetXrayStream() override { return streamSetting; }
        std::shared_ptr<xrayMultiplex> GetXrayMultiplex() override { return multiplex; }

        bool ParseFromLink(const QString& link) override;
        bool ParseFromJson(const QJsonObject& object) override;
        bool ParseFromSIP008(const QJsonObject& object);
        QString ExportToLink() override;
        QJsonObject ExportToJson() override;
        BuildResult Build() override;

        QString DisplayType() override;
        SecurityInfo GetSecurity() override;

        void Validate(Validation::Issues &issues) override;
    };
}
