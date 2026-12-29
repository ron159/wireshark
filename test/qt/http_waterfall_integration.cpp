/* SPDX-License-Identifier: GPL-2.0-or-later */
#define main wireshark_application_main
#include "ui/qt/main.cpp"
#undef main

#include "ui/qt/utils/http_waterfall.h"
#include "ui/qt/utils/packet_batch_reader.h"
#include "ui/qt/http_waterfall_dialog.h"
#include "ui/qt/follow_stream_dialog.h"
#include "ui/qt/packet_dialog.h"
#include <QComboBox>
#include <QElapsedTimer>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTableView>
#include <QTimer>

namespace {
void require(bool result, const char *message)
{
    if (!result) qFatal("%s", message);
}

void run()
{
    auto *cf = CaptureFile::globalCapFile();
    if (!mainApp || !mainApp->isInitialized() || !cf->current_frame) {
        QTimer::singleShot(20, run);
        return;
    }
    const auto scenario = qgetenv("WATERFALL_CASE");
    HttpWaterfall::Analyzer analyzer;
    {
        PacketBatchReader reader(cf, analyzer.fields());
        for (unsigned n = 1; n <= cf->count; ++n) {
            auto *frame = frame_data_sequence_find(cf->provider.frames, n);
            require(reader.read(frame), "Read the entire capture, independent of the main filter");
            analyzer.addPacket(reader, *frame);
        }
    }
    const auto &rows = analyzer.requests();
    fprintf(stderr, "%s: %lld requests\n", scenario.constData(), static_cast<long long>(rows.size()));
    if (scenario == "mixed") {
        require(rows.size() >= 4 && rows.at(0).frame == 4 && rows.at(0).response == 5 &&
                rows.at(1).frame == 6 && rows.at(1).response == 7 && rows.at(1).tcp == rows.at(0).tcp,
                "Two HTTP/1.1 transactions on a persistent connection");
        require(rows.at(0).contentLength == 9 && rows.at(0).elapsed() == 1000000000 &&
                rows.at(0).host == "example.test" && rows.at(0).path == "/stream-0/0", "HTTP/1.1 metadata");
#ifdef HAVE_NGHTTP2
        require(rows.size() == 6 && rows.at(4).stream == 1 && rows.at(4).response == 23 &&
                rows.at(4).end == 23 && rows.at(4).elapsed() == 3000000000LL &&
                rows.at(5).stream == 3 && rows.at(5).response == 22, "Interleaved HTTP/2 responses");
#endif
    } else if (scenario == "errors") {
        require(rows.size() == 3 && rows.at(0).status == 503 && rows.at(0).contentLength == 0 &&
                rows.at(1).reset == 8 && !rows.at(1).elapsed() && !rows.at(2).reset &&
                !rows.at(2).response, "Distinguish HTTP errors, resets and unobserved responses");
    } else {
#ifdef HAVE_NGHTTP2
        require(rows.size() == 19 && rows.at(3).response == 59 && rows.at(5).response == 59 &&
                rows.at(3).elapsed() == 396652069 && rows.at(5).elapsed() == 396516778 &&
                rows.at(3).end == 59 && rows.at(5).end != 59, "Keep independent HTTP/2 frames in one packet");
        require(rows.at(11).frame == 75 && !rows.at(11).response && !rows.at(11).elapsed(),
                "Missing response must not be shown as a zero or a timeout");
#endif
    }
    auto *window = mainApp->mainWindow();
    auto *action = window->findChild<QAction *>("actionStatisticsHTTPWaterfall");
    require(action && action->isEnabled(), "Waterfall must be available under Statistics > HTTP");
    action->trigger();
    auto *dialog = window->findChild<HttpWaterfallDialog *>();
    require(dialog && dialog->isVisible(), "Waterfall should open");
    auto *table = dialog->findChild<QTableView *>("waterfallTable");
    auto *mode = dialog->findChild<QComboBox *>("waterfallMode");
    auto *search = dialog->findChild<QLineEdit *>("waterfallSearch");
    auto *reply = dialog->findChild<QPushButton *>("waterfallResponse");
    auto *follow = dialog->findChild<QPushButton *>("waterfallFollow");
    require(table && mode && search && reply && follow, "Waterfall controls");
    QElapsedTimer elapsed;
    elapsed.start();
    while (table->model()->rowCount() != rows.size() && elapsed.elapsed() < 5000)
        QCoreApplication::processEvents();
    require(table->model()->rowCount() == rows.size() && cf->displayed_count == 4,
            "Scan beyond displayed packets without changing the main filter");
    auto count = [&] { return table->model()->rowCount(); };
    if (scenario == "errors") {
        mode->setCurrentIndex(2);
        require(count() == 2, "A 503 and an RST are errors");
        mode->setCurrentIndex(3);
        table->selectRow(0);
        require(count() == 1 && !reply->isEnabled(), "No response frame to jump to");
    }
    if (scenario == "mixed") {
        search->setText("/stream-0/");
        require(count() == 2, "Path search must isolate one connection");
        table->selectRow(0);
        reply->click();
        QCoreApplication::processEvents();
        auto *packet = window->findChild<PacketDialog *>("waterfallRelatedPacket");
        require(packet && packet->isVisible() && cf->displayed_count == 4,
                "A hidden response opens separately, retaining the main filter");
        packet->close();
        search->clear();
    }
#ifdef HAVE_NGHTTP2
    if (scenario == "h2") {
        mode->setCurrentIndex(1);
        require(count() > 0 && count() < 19, "Show only requests at or above 500 ms");
        table->sortByColumn(8, Qt::DescendingOrder);
        require(table->model()->index(0, 0).data().toUInt() == 82, "Sort intervals numerically");
        mode->setCurrentIndex(0);
        table->sortByColumn(0, Qt::AscendingOrder);
        table->selectRow(3);
        QCoreApplication::processEvents();
        if (qEnvironmentVariableIsSet("WS_WATERFALL_IMAGE"))
            dialog->grab().save(qEnvironmentVariable("WS_WATERFALL_IMAGE"));
        follow->click();
        QCoreApplication::processEvents();
        auto *stream = window->findChild<FollowStreamDialog *>();
        auto *substream = stream ? stream->findChild<QSpinBox *>("subStreamNumberSpinBox") : nullptr;
        require(substream && stream->isVisible() && cf->displayed_count == 4 && substream->value() == 19,
                "Follow the selected HTTP/2 stream while retaining the display filter");
        stream->QDialog::close();
    }
#endif
    dialog->close();
    QCoreApplication::exit(0);
}
void schedule() { QTimer::singleShot(0, run); }
}

Q_COREAPP_STARTUP_FUNCTION(schedule)
int main(int argc, char **argv) { return wireshark_application_main(argc, argv); }
