#pragma once

#include <memory>
#include <utility>

#include "xrayMultiplex.h"
#include "xrayStreamSetting.h"
#include "include/configs/baseConfig.h"
#include "include/global/Validation.hpp"

namespace Configs
{
    inline QStringList vPacketEncoding = {"", "packetaddr", "xudp"};

    // Ordered worst-to-best; the ordering is relied on when sorting by security.
    enum class SecurityLevel {
        Unknown = 0,
        None,
        Weak,
        Secure,
    };

    struct SecurityInfo {
        QString label;
        QString transport;
        SecurityLevel level = SecurityLevel::Unknown;
        // Secure only through the CA check, which the global skip_cert setting turns off.
        bool caVerified = false;
        // Weakened by that global setting rather than by the profile itself.
        bool compromised = false;
        // Set by a weaker leg to a public server, which a private profile address does not make moot.
        bool publicLeg = false;

        bool isDangerous() const {
            return level == SecurityLevel::None || level == SecurityLevel::Weak;
        }

        // What "Remove insecure" acts on: a global setting is no reason to delete a profile.
        bool isInsecure() const { return isDangerous() && !compromised; }
    };

    // Empty for the transports not worth showing (plain tcp / xray raw).
    QString DisplayTransportName(const QString& type);

    // Traffic to a private address never crosses the internet, so its protection is moot.
    SecurityInfo WithPrivateServer(SecurityInfo info, const QString& host);

    // The XHTTP download leg (XrayDownloadLeg) carries what the server sends back, so a weaker one to a public server sets the label.
    SecurityInfo WithXrayDownloadLeg(SecurityInfo info, const QString& host, const QList<QJsonObject>& leg);

    // Applies bind_interface as streamSettings.sockopt.interface when non-empty.
    QJsonObject WithXrayBindInterface(QJsonObject stream, const QString& iface);

    class outbound : public baseConfig
    {
    public:
        QString name;
        QString server;
        int server_port = 0;
        bool invalid = false;
        // Owning profile, stamped by ProfilesRepo; not part of the serialised outbound.
        int profile_id = -1;
        // Egress interface override mapped to streamSettings.sockopt.interface.
        QString bind_interface;

        virtual void SetAddress(QString newAddr) {
            server = std::move(newAddr);
        }

        virtual QString GetAddress() {
            return server;
        }

        virtual void SetPort(int newPort) {
            server_port = newPort;
        }

        virtual QString GetPort() {
            return QString::number(server_port);
        }

        virtual QString DisplayAddress() {
            return ::DisplayAddress(server, server_port);
        }

        virtual QString DisplayName() {
            if (name.isEmpty()) {
                return DisplayAddress();
            }
            return name;
        }

        virtual QString DisplayType() { return {}; }

        QString DisplayTypeAndName() {
            return QString("[%1] %2").arg(DisplayType(), DisplayName());
        }

        virtual SecurityInfo GetSecurity();

        SecurityInfo EffectiveSecurity();

        QString DisplaySecurity();

        virtual bool HasXrayStream() { return false; }

        virtual bool HasXrayMultiplex() { return false; }

        virtual bool IsExtraCore() { return false; }

        virtual bool IsXrayFullConfig() { return false; }

        virtual std::shared_ptr<xrayStreamSetting> GetXrayStream() { return std::make_shared<xrayStreamSetting>(); }

        virtual std::shared_ptr<xrayMultiplex> GetXrayMultiplex() { return std::make_shared<xrayMultiplex>(); }

        virtual bool SupportsCredentialStrip() const { return false; }

        virtual void StripCredentials() {}

        virtual void Validate(Validation::Issues &issues);

        virtual void StripForeignState(Validation::Issues &issues) {}

        virtual bool HasServerEndpoint() { return true; }

        virtual bool ServerPortOptional() { return false; }

        virtual bool ServerAddressOptional() { return false; }

        QString ExportJsonLink(bool stripMetadata = false) {
            auto json = ExportToJson();
            if (stripMetadata) {
                json.remove("tag");
            }
            const auto b64 = QJsonObject2QString(json, true)
                                .toUtf8()
                                .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
            return QStringLiteral("throne://add/") + QString::fromLatin1(b64);
        }

        bool ParseFromLink(const QString& link) override;
        bool ParseFromJson(const QJsonObject& object) override;
        QString ExportToLink() override;
        QJsonObject ExportToJson() override;
        QJsonObject ExportIdentity() override;
        BuildResult Build() override;
    };
}
