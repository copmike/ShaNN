#pragma once

#ifndef Q_MOC_RUN
#include <core/gen/libcore.pb.h>
#endif
#include <optional>

#include <QByteArray>
#include <QMap>
#include <QString>
#include <QStringList>

class QLocalSocket;

namespace API {
    // The core's privilege report. The optionals are unset where the core cannot tell (another OS, an older core).
    struct PrivilegeInfo {
        // euid 0 or the Tun capabilities (Linux), an elevated token (Windows), as IsPrivileged always meant.
        bool privileged = false;
        // Linux: /dev/net/tun opened read-write.
        std::optional<bool> tunDevice;
        // Linux: CAP_NET_ADMIN in the effective set.
        std::optional<bool> netAdmin;
        // Linux: euid 0 and CAP_NET_ADMIN; macOS: euid 0; Windows: an elevated token.
        std::optional<bool> killSwitch;
        // The first failing reason, plain English; empty when nothing failed.
        QString detail;
        // The answering core's own pid; on Windows the elevated core, not the stub Throne started. 0 = an older core.
        qint64 corePid = 0;
    };

    class Client {
    public:
        Client();

        ~Client();

        void Reconnect(QLocalSocket *socket);

        // False until the GUI accepts the core's socket, which is after the core reports itself connected.
        [[nodiscard]] bool IsConnected() const;

        // QString returns is error string

        QString Start(bool *rpcOK, const libcore::LoadConfigReq &request);

        // timeoutMs 0 = the channel default.
        void Stop(bool *rpcOK, int timeoutMs = 0);

        libcore::QueryStatsResp QueryStats();

        // coreError (optional): on RPC failure, receives the core's error message. timeoutMs 0 = the channel default.
        libcore::TestResp Test(bool *rpcOK, const libcore::TestReq &request, QString *coreError = nullptr, int timeoutMs = 0);

        void StopTests(bool *rpcOK);

        libcore::QueryURLTestResponse QueryURLTest(bool *rpcOK);

        libcore::IPTestResp IPTest(bool *rpcOK, const libcore::IPTestRequest &request, QString *coreError = nullptr, int timeoutMs = 0);

        libcore::QueryIPTestResponse QueryIPTest(bool *rpcOK);

        libcore::ServiceTestResponse ServiceTest(bool *rpcOK, const libcore::ServiceTestRequest &request, QString *coreError = nullptr, int timeoutMs = 0);

        libcore::QueryServiceTestResponse QueryServiceTest(bool *rpcOK);

        // Empty checks describes the core's embedded definitions; a non-empty reply.error rejects the document.
        libcore::ParseServiceChecksResponse ParseServiceChecks(bool *rpcOK, const QByteArray &checks, QString *coreError = nullptr);

        // closedAfter: the previous reply's closed_seq; 0 gets every connection the core still keeps as closed.
        [[nodiscard]] libcore::QueryConnectionsResp QueryConnections(quint64 closedAfter = 0) const;

        [[nodiscard]] libcore::QueryConnectionCountResp QueryConnectionCount(bool *rpcOK) const;

        // Ids already gone are a no-op; closedCount (optional) receives how many were actually live.
        QString CloseConnections(bool *rpcOK, const QStringList &ids, int *closedCount = nullptr) const;

        [[nodiscard]] libcore::ListProcessesResponse ListProcesses(bool *rpcOK) const;

        QString CheckConfig(bool *rpcOK, const QString& config) const;

        // timeoutMs 0 = the channel default.
        bool IsPrivileged(bool *rpcOK, int timeoutMs = 0) const;

        // IsPrivileged with the core's capability fields (IsPrivilegedResponse 2-5).
        PrivilegeInfo Privileges(bool *rpcOK, int timeoutMs = 0) const;

        libcore::SpeedTestResponse SpeedTest(bool *rpcOK, const libcore::SpeedTestRequest &request, QString *coreError = nullptr, int timeoutMs = 0);

        libcore::QuerySpeedTestResponse QueryCurrentSpeedTests(bool *rpcOK);

        libcore::GenWgKeyPairResponse GenWgKeyPair(bool *rpcOK);

        // Answers once the headers are in; the body follows on the DataStream the request names.
        libcore::HttpFetchResponse HttpFetch(bool *rpcOK, const libcore::HttpFetchRequest &request, int timeoutMs) const;

        // Empty name = the OS has no default route.
        [[nodiscard]] libcore::GetDefaultInterfaceResponse GetDefaultInterface(bool *rpcOK) const;

        // Blocks for the whole capture window; a timeout does not stop the core, only StopDiagnostics does.
        libcore::DiagnosticsResponse CaptureDiagnostics(bool *rpcOK, const libcore::DiagnosticsRequest &request, int timeoutMs);

        void StopDiagnostics(bool *rpcOK);

        // Through the core's DNS client; config is the probe instance it starts when the running profile has none.
        libcore::ResolveDomainsResponse ResolveDomains(bool *rpcOK, const QStringList &domains, const QString &config,
                                                       QString *coreError = nullptr) const;

    private:
        class LocalSocketChannel;
        std::unique_ptr<LocalSocketChannel> channel;
    };

    inline Client *defaultClient;
} // namespace API
