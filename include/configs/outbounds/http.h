#pragma once

#include "include/configs/common/Outbound.h"
#include "include/configs/common/xrayStreamSetting.h"

namespace Configs
{
    namespace Checks {
        QString HttpAuth(const QString &username, const QString &password);
    }

    class http : public outbound
    {
    public:
        QString username;
        QString password;
        std::shared_ptr<xrayStreamSetting> streamSetting = std::make_shared<xrayStreamSetting>();

        bool HasXrayStream() override { return true; }
        std::shared_ptr<xrayStreamSetting> GetXrayStream() override { return streamSetting; }

        bool ParseFromLink(const QString& link) override;
        bool ParseFromJson(const QJsonObject& object) override;
        QString ExportToLink() override;
        QJsonObject ExportToJson() override;
        BuildResult Build() override;

        QString DisplayType() override;

        void Validate(Validation::Issues &issues) override;
    };
}
