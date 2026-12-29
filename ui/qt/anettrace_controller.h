/* SPDX-License-Identifier: GPL-2.0-or-later */
#pragma once

#include "utils/anettrace.h"
#include "capture_file.h"
#include <QObject>
#include <QTimer>

class QAction;
class PacketList;
class WiresharkMainWindow;

class AnetTraceController : public QObject
{
    Q_OBJECT
public:
    AnetTraceController(WiresharkMainWindow *window, PacketList *packets);
    ~AnetTraceController() override;
    static void registerFields();
    bool handleDrop(const QString &path);
    void attach(const QString &path);
    const AnetTrace::Attribution *lookup(const epan_t *session, quint32 frame) const;

signals:
    void importFinished(bool success, const QString &summary);

private:
    void scan();
    void complete(AnetTrace::Matches matches);
    void failed(const QString &error);
    void cancel();
    void detach(bool closing);
    void updateActions();
    void refreshColumn(bool remove, bool closing);

    CaptureFile &capture_;
    PacketList *packets_;
    QAction *open_, *remove_;
    QTimer timer_;
    AnetTrace::Cancellation cancel_;
    std::shared_ptr<AnetTrace::Matcher> matcher_;
    AnetTrace::Matches matches_;
    quint32 next_ = 1;
    int skipped_ = 0;
    const void *addedColumn_ = nullptr;
    bool wasHidden_ = false;
    QString filename_;
};
