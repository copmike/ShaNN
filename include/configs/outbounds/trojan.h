#pragma once
#include "include/configs/common/Outbound.h"
#include "include/configs/common/xrayMultiplex.h"
#include "include/configs/common/xrayStreamSetting.h"

namespace Configs
{
    class Trojan : public outbound
    {
    public:
        QString password;
        std::shared_ptr<xrayStreamSetting> streamSetting = std::make_shared<xrayStreamSetting>();
        std::shared_ptr<xrayMultiplex> multiplex = std::make_shared<xrayMultiplex>();

        bool HasXrayStream() override { return true; }
        bool HasXrayMultiplex() override { return true; }

        std::shared_ptr<xrayStreamSetting> GetXrayStream() override { return streamSetting; }
        std::shared_ptr<xrayMultiplex> GetXrayMultiplex() override { return multiplex; }

        bool ParseFromLink(const QString& link) override;
        bool ParseFromJson(const QJsonObject& object) override;
        QString ExportToLink() override;
        QJsonObject ExportToJson() override;
        BuildResult Build() override;

        QString DisplayType() override;

        void Validate(Validation::Issues &issues) override;
    };
}
