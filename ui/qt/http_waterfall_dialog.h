/* SPDX-License-Identifier: GPL-2.0-or-later */
#pragma once

#include "capture_file.h"
#include "geometry_state_dialog.h"
#include "utils/http_waterfall.h"
#include <QElapsedTimer>
#include <QTimer>

class HttpRequestModel;
class HttpRequestProxy;
class QLabel;
class QPushButton;
class QTableView;

class HttpWaterfallDialog : public GeometryStateDialog
{
    Q_OBJECT
public:
    HttpWaterfallDialog(QWidget &parent, CaptureFile &capture);
signals:
    void goToPacket(unsigned frame);
    void followRequest(unsigned tcp, unsigned stream);

private:
    void scan();
    void refresh();
    void updateActions();
    const HttpWaterfall::Request *selected() const;

    CaptureFile &capture_;
    HttpRequestModel *model_;
    HttpRequestProxy *proxy_;
    QTableView *table_;
    QLabel *summary_;
    QPushButton *jump_, *reply_, *end_, *follow_, *refresh_;
    QTimer timer_;
    QElapsedTimer lastUpdate_;
    quint32 nextFrame_ = 1;
    bool valid_ = true;
    QString error_;
};
