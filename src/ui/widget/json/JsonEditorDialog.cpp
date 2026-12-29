#include "include/ui/widget/json/JsonEditorDialog.h"

#include <QCoreApplication>
#include <QDialogButtonBox>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QLabel>
#include <QMenu>
#include <QPushButton>
#include <QScreen>
#include <QVBoxLayout>

#include "include/global/Utils.hpp"
#include "include/ui/widget/json/JsonCodeEdit.h"
#include "include/ui/widget/json/JsonIssueList.h"

namespace JsonEdit {
    JsonEditorDialog::JsonEditorDialog(const QJsonObject& root, QWidget* parent) : QDialog(parent), m_original(root) {
        setWindowTitle(QObject::tr("JSON Editor"));
        setWindowModality(Qt::ApplicationModal);
        setModal(true);

        auto* layout = new QVBoxLayout(this);

        m_editor = new JsonCodeEdit(this);
        m_editor->setPlainText(root.isEmpty()
                                   ? QString()
                                   : QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Indented)));
        layout->addWidget(m_editor, 1);

        m_issues = new JsonIssueList(this);
        m_issues->attach(m_editor);
        layout->addWidget(m_issues);

        auto* bottom = new QHBoxLayout();
        m_status = new QLabel(this);
        bottom->addWidget(m_status);
        bottom->addStretch();

        m_presetsButton = new QPushButton(QObject::tr("Presets"), this);
        m_presetsButton->setAutoDefault(false);
        m_presetsButton->hide();
        connect(m_presetsButton, &QPushButton::clicked, this, [this] {
            QMenu menu(this);
            for (const auto& [label, content] : std::as_const(m_presets)) {
                auto* act = menu.addAction(label);
                connect(act, &QAction::triggered, this, [this, content] {
                    m_editor->setPlainText(content);
                });
            }
            menu.exec(m_presetsButton->mapToGlobal(QPoint(0, m_presetsButton->height())));
        });
        bottom->addWidget(m_presetsButton);

        auto* format = new QPushButton(QObject::tr("Format"), this);
        format->setAutoDefault(false);
        connect(format, &QPushButton::clicked, this, [this] {
            if (!m_editor->formatDocument()) {
                MessageBoxWarning(QObject::tr("Invalid JSON"), QObject::tr("Fix the errors before formatting the document."));
            }
        });
        bottom->addWidget(format);

        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, Qt::Horizontal, this);
        connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        bottom->addWidget(buttons);
        layout->addLayout(bottom);

        connect(m_editor, &JsonCodeEdit::issuesChanged, this, [this] { m_status->setText(m_editor->statusText()); });
        m_status->setText(m_editor->statusText());

        if (const auto* scr = screen() != nullptr ? screen() : QGuiApplication::primaryScreen())
            resize(QSize(900, 600).boundedTo(scr->availableGeometry().size()));
        else
            resize(900, 600);
    }

    void JsonEditorDialog::SetValidator(std::shared_ptr<Validator> validator) {
        m_editor->setValidator(std::move(validator));
    }

    void JsonEditorDialog::SetPlaceholderText(const QString& text) {
        m_editor->setPlaceholderText(text);
    }

    void JsonEditorDialog::SetAcceptCheck(std::function<QStringList(const QString& text)> check) {
        m_acceptCheck = std::move(check);
    }

    void JsonEditorDialog::SetPresets(const QList<QPair<QString, QString>>& presets) {
        m_presets = presets;
        if (m_presetsButton != nullptr) m_presetsButton->setVisible(!m_presets.isEmpty());
    }

    QJsonObject JsonEditorDialog::OpenEditor() {
        while (exec() == QDialog::Accepted) {
            const QString text = m_editor->toPlainText().trimmed();
            if (text.isEmpty()) return {};

            QJsonParseError error{};
            const auto document = QJsonDocument::fromJson(text.toUtf8(), &error);
            if (error.error == QJsonParseError::NoError && document.isObject()) {
                const auto problems = m_acceptCheck ? m_acceptCheck(m_editor->toPlainText()) : QStringList();
                if (problems.isEmpty()) return document.object();
                MessageBoxWarning(windowTitle(), QCoreApplication::translate("Validation", "Fix these before saving:") + "\n\n" + problems.join('\n'));
                continue;
            }

            MessageBoxWarning(QObject::tr("Invalid JSON"), error.error == QJsonParseError::NoError
                                                      ? QObject::tr("The document must be a JSON object.")
                                                      : error.errorString());
        }
        return m_original;
    }
}
