#pragma once

#include <functional>

#include "include/ui/widget/TrayPopupFrame.hpp"

class QLabel;
class QListWidgetItem;

// Compact floating popup for toggling connection modes (like in the tray menu: System proxy and Tun mode independently, plus Proxy only).
class TrayModeSelector : public TrayPopupFrame {
    Q_OBJECT
public:
    struct Callbacks {
        std::function<bool()>     isSystemProxy;
        std::function<bool()>     isTun;
        std::function<void(bool)> setSystemProxy;
        std::function<void(bool)> setTun;
    };

    explicit TrayModeSelector(Callbacks cb, QWidget *parent = nullptr);

protected:
    bool eventFilter(QObject *obj, QEvent *e) override;
    void preparePopup() override;

private:
    void rebuild();
    void activateItem(QListWidgetItem *it);

    Callbacks m_cb;
    QLabel *m_title = nullptr;
};
