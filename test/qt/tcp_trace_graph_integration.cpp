/* SPDX-License-Identifier: GPL-2.0-or-later */
#define main wireshark_application_main
#include "ui/qt/main.cpp"
#undef main

#include "ui/qt/tcp_stream_dialog.h"

#include <QCheckBox>
#include <QComboBox>
#include <QLabel>

namespace {
void require(bool ok, const char *message)
{
    if (!ok)
        qFatal("%s", message);
}

QPoint point(QCustomPlot *plot, double time, double seq)
{
    return {qRound(plot->xAxis->coordToPixel(time)), qRound(plot->yAxis->coordToPixel(seq))};
}

void mouse(QCustomPlot *plot, QPoint pos, QEvent::Type type)
{
    const auto button = type == QEvent::MouseMove ? Qt::NoButton : Qt::LeftButton;
    QMouseEvent event(type, pos, plot->mapToGlobal(pos), button,
                      type == QEvent::MouseButtonPress ? button : Qt::NoButton, Qt::NoModifier);
    QApplication::sendEvent(plot, &event);
}

void click(QCustomPlot *plot, QPoint pos)
{
    mouse(plot, pos, QEvent::MouseButtonPress);
    mouse(plot, pos, QEvent::MouseButtonRelease);
    QCoreApplication::processEvents();
}

void menuAction(QCustomPlot *plot, QPoint pos, const QString &text)
{
    plot->customContextMenuRequested(pos);
    auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget());
    require(menu, "Expected graph context menu");
    for (auto *action : menu->actions()) {
        if (action->text() == text && action->isVisible() && action->isEnabled()) {
            menu->hide();
            action->trigger();
            QCoreApplication::processEvents();
            return;
        }
    }
    qFatal("Expected available graph action: %s", qPrintable(text));
}

void run()
{
    auto *cf = CaptureFile::globalCapFile();
    if (!mainApp || !mainApp->isInitialized() || !cf->current_frame) {
        QTimer::singleShot(20, run);
        return;
    }
    mainApp->loadLanguage(QStringLiteral("en"));
    auto *window = mainApp->mainWindow();
    window->findChild<QAction *>("actionStatisticsTcpStreamTcptrace")->trigger();
    QCoreApplication::processEvents();
    auto *dialog = window->findChild<TCPStreamDialog *>();
    require(dialog && dialog->isVisible(), "Expected the TCP stream graph");
    auto *plot = dialog->findChild<QCustomPlot *>("streamPlot");
    auto *hint = dialog->findChild<QLabel *>("hintLabel");
    auto *summary = dialog->findChild<QLabel *>("measurementLabel");
    auto *types = dialog->findChild<QComboBox *>("graphTypeComboBox");
    auto *legend = dialog->findChild<QAction *>("actionLegend");
    legend->trigger();
    dialog->resize(1000, 700);
    plot->xAxis->setRange(-0.5, 12.5);
    plot->yAxis->setRange(-20, 600);
    plot->replot();

    click(plot, point(plot, 3, 460));
    require(cf->current_frame->num == 7 && hint->text().contains("SACK 2"), "Select the second SACK block");
    click(plot, point(plot, 3, 255));
    require(cf->current_frame->num == 5, "Select a data segment at the same timestamp");
    click(plot, point(plot, 3, 255));
    require(cf->current_frame->num == 6 && hint->text().contains("frame 5"), "Cycle to the duplicate");
    menuAction(plot, point(plot, 3, 255), "Go to first captured copy");
    require(cf->current_frame->num == 5, "Jump to the first captured copy");
    click(plot, point(plot, 4, 51));
    require(cf->current_frame->num == 8 && hint->text().contains("Spurious retransmission"), "Select spurious retransmission");
    click(plot, point(plot, 5, 190));
    require(cf->current_frame->num == 9, "Select the vertical ACK step");

    mouse(plot, point(plot, 6.5, 400), QEvent::MouseMove);
    require(hint->text().contains("3 s from frame 9, 1 probes") && hint->text().contains("frame 12"),
            "Show duration, probes and reopening frame");
    menuAction(plot, point(plot, 6.5, 400), "Go to zero-window interval end");
    require(cf->current_frame->num == 12, "Jump to the reopening ACK");
    mouse(plot, point(plot, 11, 400), QEvent::MouseMove);
    require(hint->text().contains("3 s from frame 13") && hint->text().contains("Through end of capture"),
            "Extend open interval to the final UDP frame");

    auto *bands = dialog->findChild<QCheckBox *>("windowBandsCheckBox");
    bands->click();
    mouse(plot, point(plot, 6.5, 400), QEvent::MouseMove);
    require(!hint->text().contains("Receiver zero window"), "Hide window bands");

    auto *events = dialog->findChild<QCheckBox *>("eventsCheckBox");
    QCPGraph *spurious = nullptr;
    for (int i = 0; i < plot->graphCount(); ++i) {
        if (plot->graph(i)->name() == "Spurious retransmission")
            spurious = plot->graph(i);
    }
    require(spurious && spurious->visible() && spurious->dataCount() == 1, "One spurious retransmission marker");
    events->click();
    require(!spurious->visible(), "Hide analysis markers");

    menuAction(plot, point(plot, 8.5, 400), "Set cursor B here");
    menuAction(plot, point(plot, 2.5, 400), "Set cursor A here");
    require(summary->text().contains("ACK advance 300 B") && summary->text().contains("Retransmissions 1"),
            "Measure ACK progress without counting capture duplicates");
    plot->xAxis->setRange(2.25, 8.75);
    const auto range = plot->xAxis->range();
    const auto measurement = summary->text();
    for (auto type : {GRAPH_RTT, GRAPH_THROUGHPUT, GRAPH_WSCALE, GRAPH_TSEQ_STEVENS, GRAPH_TSEQ_TCPTRACE}) {
        types->setCurrentIndex(types->findData(type));
        require(plot->xAxis->range() == range && summary->text() == measurement, "Preserve time range and cursors");
    }
    types->setCurrentIndex(types->findData(GRAPH_RTT));
    auto *sequence = dialog->findChild<QCheckBox *>("bySeqNumberCheckBox");
    sequence->click();
    require(!summary->isVisible(), "Hide time cursors on a sequence-number axis");
    sequence->click();
    require(plot->xAxis->range() == range && summary->isVisible(), "Restore time axis after sequence view");
    menuAction(plot, plot->axisRect()->rect().center(), "Clear measurement");
    require(!summary->isVisible(), "Clear both cursors");
    dialog->close();
    QCoreApplication::exit(0);
}

void schedule() { QTimer::singleShot(0, run); }
}

Q_COREAPP_STARTUP_FUNCTION(schedule)
int main(int argc, char **argv) { return wireshark_application_main(argc, argv); }
