#pragma once

#include <QList>
#include <QString>

namespace Configs
{
    enum class RouteRuleOriginKind {
        ProfileRule,
        PrivateBypass,
        DnsInbound,
        DefaultRule,
    };

    struct RouteRuleOrigin {
        RouteRuleOriginKind kind = RouteRuleOriginKind::ProfileRule;
        int profileRule = -1;
        QString name;
    };
}
