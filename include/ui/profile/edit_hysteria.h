#pragma once

#include <QPointer>
#include <QWidget>
#include "profile_editor.h"
#include "ui_edit_hysteria.h"

QT_BEGIN_NAMESPACE
namespace Ui {
    class EditHysteria;
}
QT_END_NAMESPACE

class EditHysteria : public QWidget, public ProfileEditor {
    Q_OBJECT

public:
    explicit EditHysteria(QWidget *parent = nullptr);
    ~EditHysteria() override;

    void onStart(std::shared_ptr<Configs::Profile> _ent) override;
    bool onEnd() override;
    void bindValidation(Validation::Form &form) override;
    bool usesQuic() override { return true; }
    bool serverPortOptional() override;

private:
    void updateGeckoVisibility();

    Ui::EditHysteria *ui;
    std::shared_ptr<Configs::Profile> ent;
    QPointer<Validation::Form> form;
};
