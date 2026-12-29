#pragma once

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QSet>
#include <QString>

#include <functional>
#include <memory>

namespace Configs
{
    class Group;
    class Profile;
    enum class HopRole;

    enum class HopKind { Missing, Direct, Xray, ExtraCore, XrayFullConfig, Chain };

    HopKind HopKindOf(const std::shared_ptr<Profile> &profile);

    enum class HopProblem
    {
        None,
        Missing,
        Chain,
        TwoExtraCores,
        TwoXrayFullConfigs,
        ExtraCoreWithXrayFullConfig,
        ExtraCoreNotFinal,
        XrayFullConfigNotFinal,
        DirectNotFinal,
    };

    struct HopScan
    {
        HopProblem problem = HopProblem::None;
    };

    // Hops in build order, exit first.
    HopScan ScanHops(const QList<HopKind> &exitFirst, bool tailIntoProxy = false);

    QString HopProblemText(HopProblem problem);
    bool CanBeGroupProxy(HopKind kind, HopRole role);
    QSet<int> UnusableGroupProxies(HopRole role);
    QList<int> OwnHops(const std::shared_ptr<Profile> &ent);
    QList<int> WithGroupHops(QList<int> exitFirst, const std::shared_ptr<Group> &group);
    QByteArray PathKey(const std::shared_ptr<Profile> &ent, QHash<int, QByteArray> *otherHops = nullptr);
    using PathKeys = QHash<int, QByteArray>;
    using ProfileGetter = std::function<std::shared_ptr<Profile>(int)>;

    QString GroupProxyProblem(const Group &group, const ProfileGetter &getProfile);
    QString GroupPathProblem(const std::shared_ptr<Profile> &ent, const ProfileGetter &getProfile);
    QString GroupHopsProblem(const QString &name, const QList<int> &own, const QList<int> &inGroup, const Group &group, const ProfileGetter &getProfile);

    struct RouteOutboundIssue
    {
        QString text;
        bool ofGroup = false;
    };

    RouteOutboundIssue RouteOutboundProblem(const std::shared_ptr<Profile> &ent, const ProfileGetter &getProfile);
    QSet<int> UnroutableProfiles();
}
