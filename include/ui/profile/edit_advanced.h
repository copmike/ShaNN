#pragma once

#include <QDialog>
#include <QStringList>
#include "ui_edit_advanced.h"
#include "include/database/entities/Profile.h"

namespace Ui {
class EditAdvanced;
}

class EditAdvanced : public QDialog
{
    Q_OBJECT

public:
    EditAdvanced(QWidget *parent, const std::shared_ptr<Configs::Profile> &_ent);

    ~EditAdvanced() override;

public slots:
    void accept() override;

private:
    void loadEndpoint();

    [[nodiscard]] Configs::EndpointSource endpointFromUi() const;

    void syncEndpoint();

    void loadSockopt();

    void saveSockopt();

    QJsonObject *targetSockopt();

    Ui::EditAdvanced *ui;
    std::shared_ptr<Configs::Profile> ent;
    // What the endpoint source box showed at first.
    Configs::EndpointSource loadedEndpoint;

    QStringList m_systemInterfaces;
};
