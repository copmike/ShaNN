#pragma once

#include "include/configs/common/Outbound.h"

namespace Configs
{
    namespace Checks {
        QString SocksAuth(int version, const QString &username, const QString &password);
    }

    class socks : public outbound
    {
    public:
        QString username;
        QString password;
        int version = 5;

        bool ParseFromLink(const QString& link) override;
        bool ParseFromJson(const QJsonObject& object) override;
        QString ExportToLink() override;
        QJsonObject ExportToJson() override;
        BuildResult Build() override;

        QString DisplayType() override;

        void Validate(Validation::Issues &issues) override;
    };
}
