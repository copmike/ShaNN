#include "include/ui/widget/ResolverSourceWidget.h"

#include "include/global/Utils.hpp"
#include "include/ui/utils/MyPlainTextEdit.h"
#include "include/ui/utils/NoWheelComboBox.h"
#include "include/ui/utils/ValidationForm.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QSet>
#include <QVBoxLayout>

#include <algorithm>

namespace {
    QString resolverSourceLineCheck(Configs::ResolverFlavor flavor, const QString &line) {
        Q_UNUSED(flavor)
        return Configs::Checks::XdnsResolverLine(line);
    }

    // As the core counts them: lower case, without the trailing dot, each once.
    int resolverSourceDomainCount(const QString &text) {
        QSet<QString> domains;
        for (auto name : text.split(u'\n')) {
            name = name.trimmed().toLower();
            if (name.endsWith(u'.')) name.chop(1);
            if (!name.isEmpty()) domains.insert(name);
        }
        return std::max(int(domains.size()), 1);
    }
}

ResolverSourceWidget::ResolverSourceWidget(QWidget *parent) : QWidget(parent) {
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);

    auto *lines = new MyPlainTextEdit(this);
    lines->setVisibleLines(4);
    lines->setTabChangesFocus(true);
    lines->setLineWrapMode(QPlainTextEdit::NoWrap);
    m_lines = lines;
    layout->addWidget(m_lines);

    m_row = new QHBoxLayout;
    m_ipListLabel = nullptr;
    m_ipList = nullptr;
    m_find = nullptr;

    setFlavor(m_flavor);
    setProfileId(-1);
    connect(m_lines, &QPlainTextEdit::textChanged, this, &ResolverSourceWidget::changed);
}

void ResolverSourceWidget::setFlavor(Configs::ResolverFlavor flavor) {
    m_flavor = flavor;
    m_lines->setPlaceholderText(tr("One per line. Replaces the resolvers in Finalmask; empty keeps them."));
}

void ResolverSourceWidget::load(const Configs::ResolverSource &source) {
    m_lines->setPlainText(source.lines.join(u'\n'));
}

Configs::ResolverSource ResolverSourceWidget::save() const {
    Configs::ResolverSource source;
    source.lines = SplitAndTrim(m_lines->toPlainText(), "\n", false);
    source.ipListId = -1;
    return source;
}

void ResolverSourceWidget::setIpList(int) {}

void ResolverSourceWidget::setProfileId(int id) {
    m_profileId = id;
}

void ResolverSourceWidget::bindValidation(Validation::Form &form, QObject *owner, QPlainTextEdit *domains) {
    if (owner == nullptr) owner = this;
    form.bindLines(m_lines, [this](const QString &line) { return resolverSourceLineCheck(m_flavor, line); }, owner).label(tr("Resolvers"));
    QList<QWidget *> participants{m_lines};
    if (domains != nullptr) participants << domains;
    form.addRule(participants, [this, domains] {
        const int domainCount = domains != nullptr ? resolverSourceDomainCount(domains->toPlainText()) : 1;
        const int limit = Configs::ResolverLimit(m_flavor, domainCount);
        const auto built = Configs::BuildResolvers(save(), m_flavor, {}, domainCount);
        if (!built.error.isEmpty() || built.skipped <= 0) return QString();
        return tr("Only the first %1 resolvers are used.").arg(limit);
    }, owner, Validation::Severity::Warning, tr("Resolvers"));
}
