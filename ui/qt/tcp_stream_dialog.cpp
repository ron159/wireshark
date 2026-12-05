/* tcp_stream_dialog.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "tcp_stream_dialog.h"
#include <ui_tcp_stream_dialog.h>

#include <algorithm>
#include <map>
#include <functional>
#include <cmath>
#include <utility> // for std::pair
#include <vector>

#include "epan/to_str.h"

#include "wsutil/str_util.h"

#include <epan/prefs-int.h>
#include <wsutil/utf8_entities.h>

#include <ui/qt/utils/qt_ui_utils.h>
#include "progress_frame.h"
#include "main_application.h"
#include "ui/qt/widgets/wireshark_file_dialog.h"
#include "ui/qt/widgets/qcp_axis_ticker_si.h"
#include "ui/qt/utils/plot_theme.h"
#include "ui/qt/utils/theme_manager.h"
#include "ui/recent.h"

#include <QCursor>
#include <QDir>
#include <QIcon>
#include <QPushButton>

#include <QDebug>

// A single plot item keeps pan and zoom proportional to visible intervals.
class StreamPeriods final : public QCPAbstractItem {
public:
    enum Kind { Burst, Idle, WindowPressure };
    struct Range { double start, end; Kind kind; unsigned packets; };
    QVector<Range> ranges;
    explicit StreamPeriods(QCustomPlot *plot) : QCPAbstractItem(plot) { setLayer("grid"); }
    double selectTest(const QPointF &, bool, QVariant *) const override { return -1; }
    QString description(double x) const {
        const auto it = std::lower_bound(ranges.cbegin(), ranges.cend(), x,
                [](const Range &r, double t) { return r.end < t; });
        if (it == ranges.cend() || it->start > x) return {};
        const auto ms = QString::number((it->end - it->start) * 1000, 'g', 5);
        if (it->kind == Idle) return TCPStreamDialog::tr("Idle gap: %1 ms").arg(ms);
        if (it->kind == Burst) return TCPStreamDialog::tr("Burst: %1 data segments in %2 ms").arg(it->packets).arg(ms);
        return TCPStreamDialog::tr("At least 90% of receive window in flight for %1 ms").arg(ms);
    }
protected:
    void draw(QCPPainter *painter) override {
        auto *axis = parentPlot()->xAxis;
        const QRect rect = axis->axisRect()->rect();
        auto it = std::lower_bound(ranges.cbegin(), ranges.cend(), axis->range().lower,
                [](const Range &r, double t) { return r.end < t; });
        for (; it != ranges.cend() && it->start <= axis->range().upper; ++it) {
            const double x = std::max(double(rect.left()), axis->coordToPixel(it->start));
            const double right = std::min(double(rect.right()), axis->coordToPixel(it->end));
            QColor color = ThemeManager::instance()->graphColor(it->kind == Burst ? 1 : 3);
            color.setAlpha(it->kind == Burst ? 180 : 35);
            painter->fillRect(QRectF(x, rect.top(), std::max(1., right - x),
                                     it->kind == Burst ? 5 : rect.height()), color);
        }
    }
};

// To do:
// - Make the Help button work.
// - Show a message or disable the graph if we don't have any data.
// - Add a bytes in flight graph
// - Make the crosshairs tracer a vertical band?
// - Implement File->Copy
// - Add UDP graphs
// - Make the first throughput MA period a dotted/dashed line?
// - Add range scroll bars?
// - ACK & RWIN segment ticks in tcptrace graph
// - Allow switching the tracer between graphs when there are two / selecting
//   the other graph, at the very least if base_graph_ is disabled.

// The GTK+ version computes a 20 (or 21!) segment moving average. Comment
// out the line below to use that. By default we use a 1 second MA.
#define MA_1_SECOND

#ifndef MA_1_SECOND
const int moving_avg_period_ = 20;
#endif

// Size of selectable packet points in the base graph
const double pkt_point_size_ = 3.0;

// Pen width of the stream series
const qreal series_pen_width_ = 0.5;

// Don't accidentally zoom into a 1x1 rect if you happen to click on the graph
// in zoom mode.
const int min_zoom_pixels_ = 20;


QCPErrorBarsNotSelectable::QCPErrorBarsNotSelectable(QCPAxis *keyAxis, QCPAxis *valueAxis) :
    QCPErrorBars(keyAxis, valueAxis)
{
}

QCPErrorBarsNotSelectable::~QCPErrorBarsNotSelectable()
{
}

double QCPErrorBarsNotSelectable::selectTest(const QPointF &pos, bool onlySelectable, QVariant *details) const
{
    Q_UNUSED(pos);
    Q_UNUSED(onlySelectable);
    Q_UNUSED(details);
    return -1.0;
}

void QCPErrorBarsNotSelectable::drawLegendIcon(QCPPainter *painter, const QRectF &rect) const
{
    applyDefaultAntialiasingHint(painter);
    painter->setPen(mPen);
    if (mErrorType == etValueError && mValueAxis && mValueAxis->orientation() == Qt::Vertical)
    {
        painter->drawLine(QLineF(rect.center().x(), rect.top()+2, rect.center().x(), rect.bottom()-2));
        if (mWhiskerWidth) {
            painter->drawLine(QLineF(rect.center().x()-4, rect.top()+2, rect.center().x()+4, rect.top()+2));
            painter->drawLine(QLineF(rect.center().x()-4, rect.bottom()-2, rect.center().x()+4, rect.bottom()-2));
        }
    } else
    {
        painter->drawLine(QLineF(rect.left()+2, rect.center().y(), rect.right()-2, rect.center().y()));
        if (mWhiskerWidth) {
            painter->drawLine(QLineF(rect.left()+2, rect.center().y()-4, rect.left()+2, rect.center().y()+4));
            painter->drawLine(QLineF(rect.right()-2, rect.center().y()-4, rect.right()-2, rect.center().y()+4));
        }
    }
}

DupAckGraph::DupAckGraph(QCPAxis *keyAxis, QCPAxis *valueAxis) :
    QCPGraph(keyAxis, valueAxis)
{
}

DupAckGraph::~DupAckGraph()
{
}

void DupAckGraph::drawLegendIcon(QCPPainter *painter, const QRectF &rect) const
{
    QCPGraph::drawLegendIcon(painter, rect);
    // Add a small line segment representing the bordering cumulative ACK line
    painter->drawLine(QLineF(rect.center().x()-4, rect.center().y(), rect.center().x()+4, rect.center().y()));

}

TCPStreamDialog::TCPStreamDialog(QWidget *parent, const CaptureFile& cf, tcp_graph_type graph_type, uint32_t stream) :
    GeometryStateDialog(parent),
    ui(new Ui::TCPStreamDialog),
    cap_file_(cf),
    file_closed_(false),
    tapping_(false),
    ts_offset_(0),
    ts_origin_conn_(true),
    seq_offset_(0),
    seq_origin_zero_(true),
    si_units_(true),
    legend_visible_(true),
    get_stream_count_(nullptr),
    title_(nullptr),
    base_graph_(nullptr),
    tput_graph_(nullptr),
    goodput_graph_(nullptr),
    seg_graph_(nullptr),
    seg_eb_(nullptr),
    ack_graph_(nullptr),
    sack_graph_(nullptr),
    sack_eb_(nullptr),
    sack2_graph_(nullptr),
    sack2_eb_(nullptr),
    rwin_graph_(nullptr),
    dup_ack_graph_(nullptr),
    zero_win_graph_(nullptr),
    tracer_(nullptr),
    packet_num_(0),
    mouse_drags_(true),
    rubber_band_(nullptr),
    graph_updater_(this),
    num_dsegs_(-1),
    num_acks_(-1),
    num_sack_ranges_(-1),
    ma_window_size_(1.0)
{
    int graph_idx = -1;

    memset(&graph_, 0, sizeof(graph_));

    setAttribute(Qt::WA_MacSmallSize);
    ui->setupUi(this);
    connect(ui->hintLabel, &QLabel::linkActivated, this, [this](const QString &link) {
        if (!pinned_rtt_sample_ || file_closed_ || !cap_file_.isValid()) return;
        if (link == QStringLiteral("data")) emit goToPacket(pinned_rtt_sample_->data_frame);
        if (link == QStringLiteral("ack")) emit goToPacket(pinned_rtt_sample_->ack_frame);
    });
    if (parent) loadGeometry(parent->width() * 2 / 3, parent->height() * 4 / 5);
    setAttribute(Qt::WA_DeleteOnClose, true);

    ui->streamNumberSpinBox->setStyleSheet("QSpinBox { min-width: 2em; }");

    uint32_t th_stream = stream == UINT32_MAX ? select_tcpip_session(cap_file_.capFile()) : stream;
    if (th_stream == UINT32_MAX) {
        done(QDialog::Rejected);
        return;
    }

    QComboBox *gtcb = ui->graphTypeComboBox;
    gtcb->setUpdatesEnabled(false);
    gtcb->addItem(ui->actionRoundTripTime->text(), GRAPH_RTT);
    if (graph_type == GRAPH_RTT) graph_idx = gtcb->count() - 1;
    gtcb->addItem(ui->actionThroughput->text(), GRAPH_THROUGHPUT);
    if (graph_type == GRAPH_THROUGHPUT) graph_idx = gtcb->count() - 1;
    gtcb->addItem(ui->actionStevens->text(), GRAPH_TSEQ_STEVENS);
    if (graph_type == GRAPH_TSEQ_STEVENS) graph_idx = gtcb->count() - 1;
    gtcb->addItem(ui->actionTcptrace->text(), GRAPH_TSEQ_TCPTRACE);
    if (graph_type == GRAPH_TSEQ_TCPTRACE) graph_idx = gtcb->count() - 1;
    gtcb->addItem(ui->actionWindowScaling->text(), GRAPH_WSCALE);
    if (graph_type == GRAPH_WSCALE) graph_idx = gtcb->count() - 1;
    gtcb->setUpdatesEnabled(true);

    QComboBox *smcb = ui->samplingMethodComboBox;
    smcb->setUpdatesEnabled(false);
    smcb->addItem(ui->actionSamplingAllPackets->text(), SAMPLING_ALL);
    smcb->addItem(ui->actionSamplingAllPacketsSACK->text(), SAMPLING_ALL_SACK);
    smcb->addItem(ui->actionSamplingRTT->text(), SAMPLING_RTT);
    smcb->addItem(ui->actionSamplingKarn->text(), SAMPLING_KARN);
    smcb->setUpdatesEnabled(true);

    ui->dragRadioButton->setChecked(mouse_drags_);

    data_action_ = ctx_menu_.addAction(tr("Go to data frame"));
    ack_action_ = ctx_menu_.addAction(tr("Go to acknowledging frame"));
    for (auto *action : {data_action_, ack_action_}) {
        connect(action, &QAction::triggered, this, [this, action]() {
            const auto frame = action->data().toUInt();
            if (frame && !file_closed_ && cap_file_.isValid()) emit goToPacket(frame);
        });
    }
    ctx_menu_.addSeparator();
    ctx_menu_.addAction(ui->actionZoomIn);
    ctx_menu_.addAction(ui->actionZoomInX);
    ctx_menu_.addAction(ui->actionZoomInY);
    ctx_menu_.addAction(ui->actionZoomOut);
    ctx_menu_.addAction(ui->actionZoomOutX);
    ctx_menu_.addAction(ui->actionZoomOutY);
    ctx_menu_.addAction(ui->actionReset);
    ctx_menu_.addSeparator();
    ctx_menu_.addAction(ui->actionMoveRight10);
    ctx_menu_.addAction(ui->actionMoveLeft10);
    ctx_menu_.addAction(ui->actionMoveUp10);
    ctx_menu_.addAction(ui->actionMoveDown10);
    ctx_menu_.addAction(ui->actionMoveRight1);
    ctx_menu_.addAction(ui->actionMoveLeft1);
    ctx_menu_.addAction(ui->actionMoveUp1);
    ctx_menu_.addAction(ui->actionMoveDown1);
    ctx_menu_.addSeparator();
    ctx_menu_.addAction(ui->actionNextStream);
    ctx_menu_.addAction(ui->actionPreviousStream);
    ctx_menu_.addAction(ui->actionSwitchDirection);
    ctx_menu_.addAction(ui->actionGoToPacket);
    ctx_menu_.addSeparator();
    ctx_menu_.addAction(ui->actionDragZoom);
    ctx_menu_.addAction(ui->actionLegend);
    ui->actionLegend->setChecked(legend_visible_);
    connect(ui->actionLegend, &QAction::triggered, this, &TCPStreamDialog::toggleLegend);
    ctx_menu_.addAction(ui->actionToggleSequenceNumbers);
    ctx_menu_.addAction(ui->actionToggleTimeOrigin);
    ctx_menu_.addAction(ui->actionToggleUnits);
    connect(ui->actionToggleUnits, &QAction::triggered, this, &TCPStreamDialog::toggleUnits);
    ctx_menu_.addAction(ui->actionCrosshairs);
    connect(ui->actionCrosshairs, &QAction::triggered, this, &TCPStreamDialog::toggleTracerStyle);
    ctx_menu_.addSeparator();
    ctx_menu_.addAction(ui->actionRoundTripTime);
    ctx_menu_.addAction(ui->actionThroughput);
    ctx_menu_.addAction(ui->actionStevens);
    ctx_menu_.addAction(ui->actionTcptrace);
    ctx_menu_.addAction(ui->actionWindowScaling);

    QCustomPlot *sp = ui->streamPlot;

    sp->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(sp, &QCustomPlot::customContextMenuRequested, this, &TCPStreamDialog::showContextMenu);

    // Watch for captureEvents before the first time we tap
    connect(&cap_file_, &CaptureFile::captureEvent, this, &TCPStreamDialog::captureEvent);

    register_follow_t* tcp_follow = get_follow_by_name("TCP");
    get_stream_count_ = get_follow_stream_count_func(tcp_follow);

    graph_.type = graph_type;
    graph_.stream = th_stream;
    findStream();

    showWidgetsForGraphType();

    ui->streamNumberSpinBox->blockSignals(true);
    ui->streamNumberSpinBox->setMaximum(get_stream_count_() - 1);
    ui->streamNumberSpinBox->setValue(graph_.stream);
    ui->streamNumberSpinBox->blockSignals(false);

#ifdef MA_1_SECOND
    ui->maWindowSizeSpinBox->blockSignals(true);
    ui->maWindowSizeSpinBox->setDecimals(6);
    ui->maWindowSizeSpinBox->setMinimum(0.000001);
    ui->maWindowSizeSpinBox->setValue(ma_window_size_);
    ui->maWindowSizeSpinBox->blockSignals(false);
#endif

    // set which Throughput graphs are displayed by default
    ui->showSegLengthCheckBox->blockSignals(true);
    ui->showSegLengthCheckBox->setChecked(true);
    ui->showSegLengthCheckBox->blockSignals(false);

    ui->showThroughputCheckBox->blockSignals(true);
    ui->showThroughputCheckBox->setChecked(true);
    ui->showThroughputCheckBox->blockSignals(false);

    // set which WScale graphs are displayed by default
    ui->showRcvWinCheckBox->blockSignals(true);
    ui->showRcvWinCheckBox->setChecked(true);
    ui->showRcvWinCheckBox->blockSignals(false);

    ui->showBytesOutCheckBox->blockSignals(true);
    ui->showBytesOutCheckBox->setChecked(true);
    ui->showBytesOutCheckBox->blockSignals(false);

    QCPTextElement *file_title = new QCPTextElement(sp, gchar_free_to_qstring(cf_get_display_name(cap_file_.capFile())));
    file_title->setFont(sp->xAxis->labelFont());
    title_ = new QCPTextElement(sp);
    sp->plotLayout()->insertRow(0);
    sp->plotLayout()->addElement(0, 0, file_title);
    sp->plotLayout()->insertRow(0);
    sp->plotLayout()->addElement(0, 0, title_);

    // Base Graph - enables selecting segments (both data and SACKs)
    base_graph_ = sp->addGraph();

    // Throughput Graph - rate of sent bytes
    tput_graph_ = sp->addGraph(sp->xAxis, sp->yAxis2);
    tput_graph_->setLineStyle(QCPGraph::lsStepLeft);
    tput_graph_->setName(tr("Throughput"));

    // Goodput Graph - rate of ACKed bytes
    goodput_graph_ = sp->addGraph(sp->xAxis, sp->yAxis2);
    goodput_graph_->setLineStyle(QCPGraph::lsStepLeft);
    goodput_graph_->setName(tr("Goodput"));

    // Seg Graph - displays forward data segments on tcptrace graph
    seg_graph_ = sp->addGraph();
    seg_graph_->setLineStyle(QCPGraph::lsNone);
    seg_graph_->setScatterStyle(QCPScatterStyle(QCPScatterStyle::ssNone));
    seg_graph_->setName(tr("Segments"));
    seg_eb_ = new QCPErrorBarsNotSelectable(sp->xAxis, sp->yAxis);
    seg_eb_->setErrorType(QCPErrorBars::etValueError);
    seg_eb_->setSymbolGap(0.0); // draw error spine as single line
    seg_eb_->setWhiskerWidth(pkt_point_size_);
    seg_eb_->setName(tr("Segments"));
    seg_eb_->setDataPlottable(seg_graph_);

    // Ack Graph - displays ack numbers from reverse packets
    ack_graph_ = sp->addGraph();
    ack_graph_->setLineStyle(QCPGraph::lsStepLeft);
    ack_graph_->setName(tr("ACK"));

    // Duplicate ACK Graph - displays duplicate ack ticks
    dup_ack_graph_ = new DupAckGraph(sp->xAxis, sp->yAxis);
    dup_ack_graph_->setLineStyle(QCPGraph::lsNone);
    dup_ack_graph_->setName(tr("Dup ACKs"));

    // Sack Graph - displays highest number (most recent) SACK block
    sack_graph_ = sp->addGraph();
    sack_graph_->setLineStyle(QCPGraph::lsNone);
    sack_graph_->setScatterStyle(QCPScatterStyle(QCPScatterStyle::ssNone));
    sack_graph_->setName(tr("SACK"));
    sack_eb_ = new QCPErrorBarsNotSelectable(sp->xAxis, sp->yAxis);
    sack_eb_->setErrorType(QCPErrorBars::etValueError);
    sack_eb_->setSymbolGap(0.0); // draw error spine as single line
    sack_eb_->setWhiskerWidth(0.0);
    sack_eb_->setName(tr("Most recent SACK"));
    sack_eb_->setDataPlottable(sack_graph_);

    // Sack Graph 2 - displays subsequent SACK blocks
    sack2_graph_ = sp->addGraph();
    sack2_graph_->setLineStyle(QCPGraph::lsNone);
    sack2_graph_->setScatterStyle(QCPScatterStyle(QCPScatterStyle::ssNone));
    sack2_graph_->setName(tr("SACK 2"));
    sack2_eb_ = new QCPErrorBarsNotSelectable(sp->xAxis, sp->yAxis);
    sack2_eb_->setErrorType(QCPErrorBars::etValueError);
    sack2_eb_->setSymbolGap(0.0); // draw error spine as single line
    sack2_eb_->setWhiskerWidth(0.0);
    sack2_eb_->setName(tr("Subsequent SACKs"));
    sack2_eb_->setDataPlottable(sack2_graph_);

    // RWin graph - displays upper extent of RWIN advertised on reverse packets
    rwin_graph_ = sp->addGraph();
    rwin_graph_->setLineStyle(QCPGraph::lsStepLeft);
    rwin_graph_->setName(tr("Receive Window"));

    // Zero Window Graph - displays zero window crosses (x)
    zero_win_graph_ = sp->addGraph();
    zero_win_graph_->setLineStyle(QCPGraph::lsNone);
    zero_win_graph_->setName(tr("Zero Window"));

    // Most graphs have Seconds as the x-Axis
    sp->xAxis->setTicker(QSharedPointer<QCPAxisTickerSi>(new QCPAxisTickerSi(FORMAT_SIZE_UNIT_SECONDS)));
    // Most graphs have Bytes as the y-Axis
    sp->yAxis->setTicker(QSharedPointer<QCPAxisTickerSi>(new QCPAxisTickerSi(FORMAT_SIZE_UNIT_BYTES)));
    // Most graphs don't use the second y-Axis (but it's handy to set the type.)
    sp->yAxis2->setTicker(QSharedPointer<QCPAxisTickerSi>(new QCPAxisTickerSi()));
    // This precision is passed to format_units, and is the maximum number of
    // digits after the decimal point (trailing zeros are erased). QCustomPlot
    // chooses reasonable tick marks that minimize the number of decimal points.
    // 9 allows full precision for sequence numbers near 2^32 and nanosecond
    // time resolution.
    sp->xAxis->setNumberPrecision(9);
    sp->yAxis->setNumberPrecision(9);
    sp->yAxis2->setNumberPrecision(9);

    const std::array<QString, EventCount> event_names = {
        tr("Retransmission"), tr("Fast retransmission"), tr("Spurious retransmission"),
        tr("Out of order"), tr("Capture duplicate"), tr("Zero-window probe"), tr("Window reopened")
    };
    for (size_t i = 0; i < event_graphs_.size(); ++i) {
        event_graphs_[i] = sp->addGraph();
        event_graphs_[i]->setName(event_names[i]);
        event_graphs_[i]->setLineStyle(QCPGraph::lsNone);
        event_graphs_[i]->setAdaptiveSampling(false);
    }
    for (auto &line : cursor_lines_) {
        line = new QCPItemLine(sp);
        for (auto *position : {line->start, line->end}) {
            position->setTypeX(QCPItemPosition::ptPlotCoords);
            position->setTypeY(QCPItemPosition::ptAxisRectRatio);
        }
        line->setVisible(false);
    }
    auto redraw_trace = [this]() { fillGraph(false, false); };
    connect(ui->eventsCheckBox, &QCheckBox::toggled, this, redraw_trace);
    connect(ui->windowBandsCheckBox, &QCheckBox::toggled, this, redraw_trace);
    ctx_menu_.addSeparator();
    cursor_a_action_ = ctx_menu_.addAction(tr("Set cursor A here"), this, [this]() {
        cursor_times_[0] = context_time_;
        updateCursors();
        ui->streamPlot->replot();
    });
    cursor_b_action_ = ctx_menu_.addAction(tr("Set cursor B here"), this, [this]() {
        cursor_times_[1] = context_time_;
        updateCursors();
        ui->streamPlot->replot();
    });
    clear_cursors_action_ = ctx_menu_.addAction(tr("Clear measurement"), this, [this]() {
        cursor_times_ = {};
        updateCursors();
        ui->streamPlot->replot();
    });
    original_action_ = ctx_menu_.addAction(tr("Go to first captured copy"), this, [this]() {
        if (original_frame_ && !file_closed_ && cap_file_.isValid())
            emit goToPacket(original_frame_);
    });

    window_first_action_ = ctx_menu_.addAction(tr("Go to zero-window announcement"), this, [this]() {
        if (window_first_frame_ && !file_closed_) emit goToPacket(window_first_frame_);
    });
    window_last_action_ = ctx_menu_.addAction(tr("Go to zero-window interval end"), this, [this]() {
        if (window_last_frame_ && !file_closed_) emit goToPacket(window_last_frame_);
    });

    periods_ = new StreamPeriods(sp);
    headroom_ = sp->addGraph();
    headroom_->setLineStyle(QCPGraph::lsStepLeft);
    headroom_->setName(tr("Available receive window"));
    connect(ui->periodCheck, &QCheckBox::toggled, this, redraw_trace);
    connect(ui->idleMs, &QSpinBox::valueChanged, this, redraw_trace);
    connect(ui->clearMeasure, &QPushButton::clicked, clear_cursors_action_, &QAction::trigger);
    connect(ui->measureRadio, &QRadioButton::toggled, this, [this](bool checked) {
        ui->buttonBox->button(QDialogButtonBox::Close)->setDefault(!checked);
        if (checked) {
            mouse_drags_ = false;
            ui->streamPlot->setInteractions(QCP::Interactions());
            ui->streamPlot->setFocus();
            ui->hintLabel->setText(tr("Drag across time, or press Enter to measure the visible range."));
        }
    });
    tracer_ = new QCPItemTracer(sp);

    // Default the legend to the top left
    sp->axisRect()->insetLayout()->setInsetAlignment(0, Qt::AlignTop|Qt::AlignLeft);

    // Triggers fillGraph() [ UNLESS the index is already graph_idx!! ]
    if (graph_idx != ui->graphTypeComboBox->currentIndex())
        // changing the current index will call fillGraph
        ui->graphTypeComboBox->setCurrentIndex(graph_idx);
    else
        // the current index is what we want - so fillGraph() manually
        fillGraph();

    sp->setMouseTracking(true);

    PlotTheme::track(sp, [this]() { applySeriesColors(); });

    tracer_->setVisible(false);
    toggleTracerStyle(true);

    QPushButton *save_bt = ui->buttonBox->button(QDialogButtonBox::Save);
    save_bt->setText(tr("Save As…"));

    QPushButton *close_bt = ui->buttonBox->button(QDialogButtonBox::Close);
    if (close_bt) {
        close_bt->setDefault(true);
    }

    ProgressFrame::addToButtonBox(ui->buttonBox, parent);

    connect(sp, SIGNAL(mousePress(QMouseEvent*)), this, SLOT(graphClicked(QMouseEvent*)));
    connect(sp, SIGNAL(mouseMove(QMouseEvent*)), this, SLOT(mouseMoved(QMouseEvent*)));
    connect(sp, SIGNAL(mouseRelease(QMouseEvent*)), this, SLOT(mouseReleased(QMouseEvent*)));
    connect(sp, SIGNAL(axisClick(QCPAxis*,QCPAxis::SelectablePart,QMouseEvent*)),
            this, SLOT(axisClicked(QCPAxis*,QCPAxis::SelectablePart,QMouseEvent*)));
    connect(sp->yAxis, SIGNAL(rangeChanged(QCPRange)), this, SLOT(transformYRange(QCPRange)));

    connect(sp, &QCustomPlot::beforeReplot, this, &TCPStreamDialog::fillLegend);
    connect(sp, &QCustomPlot::afterReplot, this, &TCPStreamDialog::fitXAxisTicks);

    this->setResult(QDialog::Accepted);
}

TCPStreamDialog::~TCPStreamDialog()
{
    if (tapping_) {
        remove_tap_listener(&graph_);
    }

    graph_segment_list_free(&graph_);

    delete ui;
}

void TCPStreamDialog::showEvent(QShowEvent *)
{
    resetAxes();
}

void TCPStreamDialog::keyPressEvent(QKeyEvent *event)
{
    int pan_pixels = event->modifiers() & Qt::ShiftModifier ? 1 : 10;

    QWidget* focusWidget = QApplication::focusWidget();

    if (ui->measureRadio->isChecked() && (event->key() == Qt::Key_Enter || event->key() == Qt::Key_Return)) {
        const auto range = ui->streamPlot->xAxis->range();
        cursor_times_ = {range.lower + ts_offset_, range.upper + ts_offset_};
        ui->dragRadioButton->setChecked(true);
        updateCursors();
        ui->streamPlot->replot();
        event->accept();
        return;
    }

    // Block propagation of "Enter" key when focus is not default (e.g. SpinBox)
    //  [ Note that if focus was on, e.g. Close button, event would never reach
    //      here ]
    if ((event->key() == Qt::Key_Enter || event->key() == Qt::Key_Return) &&
        focusWidget !=NULL && focusWidget != ui->streamPlot) {

        // reset focus to default, and accept event
        ui->streamPlot->setFocus();
        event->accept();
        return;
    }

    // XXX - This differs from the main window but matches other applications (e.g. Mozilla and Safari)
    switch(event->key()) {
    case Qt::Key_Escape:
        if (ui->measureRadio->isChecked()) {
            ui->dragRadioButton->setChecked(true);
            event->accept();
            return;
        }
        break;
    case Qt::Key_Minus:
    case Qt::Key_Underscore:    // Shifted minus on U.S. keyboards
    case Qt::Key_O:             // GTK+
        zoomAxes(false);
        break;
    case Qt::Key_Plus:
    case Qt::Key_Equal:         // Unshifted plus on U.S. keyboards
    case Qt::Key_I:             // GTK+
        zoomAxes(true);
        break;
    case Qt::Key_X:             // Zoom X axis only
        if (event->modifiers() & Qt::ShiftModifier) {
            zoomXAxis(false);   // upper case X -> Zoom out
        } else {
            zoomXAxis(true);    // lower case x -> Zoom in
        }
        break;
    case Qt::Key_Y:             // Zoom Y axis only
        if (event->modifiers() & Qt::ShiftModifier) {
            zoomYAxis(false);   // upper case Y -> Zoom out
        } else {
            zoomYAxis(true);    // lower case y -> Zoom in
        }
        break;
    case Qt::Key_Right:
    case Qt::Key_L:
        panAxes(pan_pixels, 0);
        break;
    case Qt::Key_Left:
    case Qt::Key_H:
        panAxes(-1 * pan_pixels, 0);
        break;
    case Qt::Key_Up:
    case Qt::Key_K:
        panAxes(0, pan_pixels);
        break;
    case Qt::Key_Down:
    case Qt::Key_J:
        panAxes(0, -1 * pan_pixels);
        break;

    case Qt::Key_Space:
        toggleTracerStyle();
        break;

    case Qt::Key_0:
    case Qt::Key_ParenRight:    // Shifted 0 on U.S. keyboards
    case Qt::Key_R:
    case Qt::Key_Home:
        resetAxes();
        break;

    case Qt::Key_PageUp:
        on_actionNextStream_triggered();
        break;
    case Qt::Key_PageDown:
        on_actionPreviousStream_triggered();
        break;

    case Qt::Key_D:
        on_actionSwitchDirection_triggered();
        break;
    case Qt::Key_G:
        on_actionGoToPacket_triggered();
        break;
    case Qt::Key_S:
        on_actionToggleSequenceNumbers_triggered();
        break;
    case Qt::Key_T:
        on_actionToggleTimeOrigin_triggered();
        break;
    case Qt::Key_U:
        toggleUnits();
        break;
    case Qt::Key_Z:
        on_actionDragZoom_triggered();
        break;

    case Qt::Key_1:
        on_actionRoundTripTime_triggered();
        break;
    case Qt::Key_2:
        on_actionThroughput_triggered();
        break;
    case Qt::Key_3:
        on_actionStevens_triggered();
        break;
    case Qt::Key_4:
        on_actionTcptrace_triggered();
        break;
    case Qt::Key_5:
        on_actionWindowScaling_triggered();
        break;
        // Alas, there is no Blade Runner-style Qt::Key_Enhance
    }

    QDialog::keyPressEvent(event);
}

void TCPStreamDialog::mousePressEvent(QMouseEvent *event)
{
    // if no-one else wants the event, then this is a click on blank space.
    //   Use this opportunity to set focus back to default, and accept event.
    ui->streamPlot->setFocus();
    event->accept();
}

void TCPStreamDialog::mouseReleaseEvent(QMouseEvent *event)
{
    mouseReleased(event);
}

void TCPStreamDialog::captureEvent(CaptureEvent e)
{
    switch (e.captureContext()) {
    case CaptureEvent::Retap:
        switch (e.eventType())
        {
        case CaptureEvent::Started:
            // This Dialog might not have retapped, but we can't retap while another
            // tap is going on anyway (it produces a console warning about nested
            // process_specified_records) so don't allow it.
            ui->streamNumberSpinBox->setReadOnly(true);
            if (tapping_) {
                disconnect(ui->streamPlot, &QCustomPlot::mouseMove, this, &TCPStreamDialog::mouseMoved);
            }
            break;
        case CaptureEvent::Finished:
            if (tapping_) {
                fillGraph(true, /*set_focus =*/false);
                connect(ui->streamPlot, &QCustomPlot::mouseMove, this, &TCPStreamDialog::mouseMoved);
                tapping_ = false;
            }
            ui->streamNumberSpinBox->setReadOnly(false);
            break;
        default:
            break;
        }
        break;
    case CaptureEvent::File:
        switch (e.eventType())
        {
        case CaptureEvent::Closing:
            ui->streamNumberSpinBox->setEnabled(false);
            break;
        case CaptureEvent::Closed:
            // Once the initial file is closed, don't allow tapping,
            // click to go to packet, etc. The existing graph information
            // is valid (can switch graph type or direction, just not streams.)
            // XXX - Likely having an internal CaptureFile instead of a
            // reference to the main one would work instead, but we'd have to
            // remove the captureFileCallback listener from it here so that
            // it didn't switch to any newly opened files later.
            file_closed_ = true;
            if (graph_.type == GRAPH_RTT) {
                pinned_rtt_sample_.reset();
                mouseMoved(nullptr);
            }
            disconnect(&cap_file_, &CaptureFile::captureEvent, this, &TCPStreamDialog::captureEvent);
            break;
        default:
            break;
        }
        break;
    default:
        break;
    }
}

void TCPStreamDialog::findStream()
{
    if (file_closed_ || !cap_file_.isValid()) {
        return;
    }

    timeline_.clear();
    trace_hits_.clear();
    cursor_times_ = {};
    saved_time_range_.reset();
    plotted_time_axis_ = false;
    capture_end_ = nstime_to_sec(&cap_file_.capFile()->elapsed_time);
    tapping_ = true;
    graph_segment_list_get(cap_file_.capFile(), &graph_);
}

// Series and the colored y axes follow the theme's graph colors, which
// change with the theme and with light/dark mode.
void TCPStreamDialog::applySeriesColors()
{
    QCustomPlot *sp = ui->streamPlot;
    const ThemeManager *tm = ThemeManager::instance();
    auto set_pen = [](QCPAbstractPlottable *p, const QColor &c) {
        p->setPen(QPen(QBrush(c), series_pen_width_));
    };
    const QColor c1 = tm->graphColor(1);
    const QColor c2 = tm->graphColor(2);
    const QColor c3 = tm->graphColor(3);
    headroom_->setPen(QPen(tm->graphColor(4), 1, Qt::DashLine));
    set_pen(base_graph_, c1);
    set_pen(tput_graph_, c2);
    set_pen(goodput_graph_, c3);
    set_pen(seg_eb_, c1);
    set_pen(ack_graph_, c2);
    set_pen(sack_eb_, tm->graphColor(4));
    set_pen(sack2_eb_, tm->graphColor(5));
    set_pen(rwin_graph_, c3);

    // QCustomPlot doesn't have QCPScatterStyle::ssTick so we have to make our own.
    const int tick_len = 3 * devicePixelRatio();
    QPainterPath da_path;
    da_path.lineTo(0, tick_len);
    QPen da_tick_pen(c2);
    da_tick_pen.setWidthF(series_pen_width_);
    dup_ack_graph_->setScatterStyle(QCPScatterStyle(da_path, da_tick_pen));
    zero_win_graph_->setScatterStyle(QCPScatterStyle(QCPScatterStyle::ssCross, c1, 5));

    const std::array<QCPScatterStyle::ScatterShape, EventCount> shapes = {
        QCPScatterStyle::ssTriangle, QCPScatterStyle::ssTriangleInverted, QCPScatterStyle::ssDiamond,
        QCPScatterStyle::ssSquare, QCPScatterStyle::ssCircle, QCPScatterStyle::ssPlus, QCPScatterStyle::ssStar
    };
    for (size_t i = 0; i < event_graphs_.size(); ++i)
        event_graphs_[i]->setScatterStyle(QCPScatterStyle(shapes[i], tm->graphColor(1 + i % 5), 8));
    cursor_lines_[0]->setPen(QPen(c1, 1, Qt::DashLine));
    cursor_lines_[1]->setPen(QPen(c2, 1, Qt::DotLine));
    QColor band = tm->graphColor(3);
    band.setAlpha(40);
    for (auto *rect : std::as_const(window_bands_))
        rect->setBrush(band);

    sp->yAxis->setLabelColor(c1);
    sp->yAxis->setTickLabelColor(c1);
    applyYAxis2Color();
}

void TCPStreamDialog::applyYAxis2Color()
{
    QCustomPlot *sp = ui->streamPlot;
    const ThemeManager *tm = ThemeManager::instance();
    const QColor y2 = tm->graphColor(graph_.type == GRAPH_WSCALE ? 3 : 2);
    sp->yAxis2->setLabelColor(y2);
    sp->yAxis2->setTickLabelColor(y2);
}

void TCPStreamDialog::fillGraph(bool reset_axes, bool set_focus)
{
    QCustomPlot *sp = ui->streamPlot;

    if (sp->graphCount() < 1) return;

    rtt_samples_.clear();
    pinned_rtt_sample_.reset();
    ui->hintLabel->setTextInteractionFlags(Qt::LinksAccessibleByMouse);
    selected_ack_ = 0;
    periods_->ranges.clear();
    periods_->setVisible(false);
    trace_hits_.clear();
    window_intervals_.clear();
    for (auto *rect : std::as_const(window_bands_))
        sp->removeItem(rect);
    window_bands_.clear();
    last_pick_frame_ = 0;
    original_frame_ = 0;
    packet_num_ = 0;
    base_graph_->setLineStyle(QCPGraph::lsNone);
    tracer_->setGraph(nullptr);

    // base_graph_ is always visible.
    for (int i = 0; i < sp->graphCount(); i++) {
        sp->graph(i)->data()->clear();
        sp->graph(i)->setVisible(i == 0 ? true : false);
    }
    // also clear and hide ErrorBars plottables
    seg_eb_->setVisible(false);
    seg_eb_->data()->clear();
    sack_eb_->setVisible(false);
    sack_eb_->data()->clear();
    sack2_eb_->setVisible(false);
    sack2_eb_->data()->clear();

    base_graph_->setScatterStyle(QCPScatterStyle(QCPScatterStyle::ssDisc, pkt_point_size_));

    sp->xAxis->setLabel(QObject::tr("Time"));
    // Most graphs have Seconds as the x-Axis
    setAxisUnits(sp->xAxis, FORMAT_SIZE_UNIT_SECONDS);
    // Most graphs have Bytes as the y-Axis
    setAxisUnits(sp->yAxis, FORMAT_SIZE_UNIT_BYTES);
    // Most graphs don't have a second y-Axis
    sp->yAxis2->setVisible(false);
    sp->yAxis2->setLabel(QString());

    /* For graphs other than receive window, the axes are not in sync. */
    disconnect(sp->yAxis, QOverload<const QCPRange&>::of(&QCPAxis::rangeChanged), sp->yAxis2, QOverload<const QCPRange&>::of(&QCPAxis::setRange));

#if 0
    if (!cap_file_.capFile()) {
        QString dlg_title = tr("No Capture Data");
        setWindowTitle(dlg_title);
        title_->setText(dlg_title);
        sp->setEnabled(false);
        sp->yAxis->setLabel(QString());
        sp->replot();
        return;
    }
#endif

    ts_offset_ = 0;
    seq_offset_ = 0;
    bool ts_unset = ts_origin_conn_;
    // seq_origin_zero_ defaults to true. It really means something like
    // "use relative or absolute depending on the TCP dissector preferences".
    // If it's false, then calculate the offset to convert to the other.
    bool seq_unset = !seq_origin_zero_;
    uint64_t bytes_fwd = 0;
    uint64_t bytes_rev = 0;
    int pkts_fwd = 0;
    int pkts_rev = 0;

    if (timeline_.isEmpty()) {
        for (auto *seg = graph_.segments; seg; seg = seg->next)
            timeline_.append(seg);
        const auto by_time = [](const segment *a, const segment *b) {
            return nstime_cmp(&a->rel_ts, &b->rel_ts) < 0;
        };
        if (!std::is_sorted(timeline_.begin(), timeline_.end(), by_time))
            std::stable_sort(timeline_.begin(), timeline_.end(), by_time);
    }
    time_stamp_map_.clear();
    for (struct segment *seg = graph_.segments; seg != NULL; seg = seg->next) {
        // NOTE - adding both forward and reverse packets to time_stamp_map_
        //   so that both data and acks are selectable
        //   (this is important especially in selecting particular SACK pkts)
        bool insert = true;
        if (!compareHeaders(seg)) {
            bytes_rev += seg->th_seglen;
            pkts_rev++;
            // only insert reverse packets if SACK present
            insert = (seg->num_sack_ranges != 0);
        } else {
            bytes_fwd += seg->th_seglen;
            pkts_fwd++;
        }
        double ts = nstime_to_sec(&seg->rel_ts);
        if (ts_unset) {
            ts_offset_ = ts;
            ts_unset = false;
        }
        if (seq_unset) {
            if (compareHeaders(seg)) {
                if (seg->th_seq != seg->th_rawseq) {
                    seq_offset_ = seg->th_seq - seg->th_rawseq;
                } else {
                    // As with the TCP dissector, if this isn't the SYN or SYN-ACK,
                    // start the relative sequence numbers at 1.
                    if (seg->th_flags & TH_SYN) {
                        seq_offset_ = seg->th_seq;
                    } else {
                        seq_offset_ = seg->th_seq - 1;
                    }
                }
                seq_unset = false;
            } else {
                // A SYN in the reverse direction does not tell us the base
                // sequence number, but for other segments (including SYN-ACK)
                // start the offset at 1, like the TCP dissector.
                if ((seg->th_flags & TH_SYN) != TH_SYN) {
                    if (seg->th_seq != seg->th_rawseq) {
                        seq_offset_ = seg->th_seq - seg->th_rawseq;
                    } else {
                        seq_offset_ -= seg->th_ack - 1;
                    }
                    seq_unset = false;
                }
            }
        }
        if (insert && graph_.type != GRAPH_TSEQ_TCPTRACE && graph_.type != GRAPH_RTT) {
            time_stamp_map_.insert(ts - ts_offset_, seg);
        }
    }

    switch (graph_.type) {
    case GRAPH_TSEQ_STEVENS:
        fillStevens();
        break;
    case GRAPH_TSEQ_TCPTRACE:
        fillTcptrace();
        break;
    case GRAPH_THROUGHPUT:
        fillThroughput();
        break;
    case GRAPH_RTT:
        fillRoundTripTime();
        break;
    case GRAPH_WSCALE:
        fillWindowScale();
        break;
    default:
        break;
    }
    sp->setEnabled(true);

    stream_desc_ = tr("%1 %2 pkts, %3 %4 %5 pkts, %6 ")
            .arg(UTF8_RIGHTWARDS_ARROW)
            .arg(gchar_free_to_qstring(format_size(pkts_fwd, FORMAT_SIZE_UNIT_NONE, FORMAT_SIZE_PREFIX_SI)))
            .arg(gchar_free_to_qstring(format_size(bytes_fwd, FORMAT_SIZE_UNIT_BYTES, FORMAT_SIZE_PREFIX_SI)))
            .arg(UTF8_LEFTWARDS_ARROW)
            .arg(gchar_free_to_qstring(format_size(pkts_rev, FORMAT_SIZE_UNIT_NONE, FORMAT_SIZE_PREFIX_SI)))
            .arg(gchar_free_to_qstring(format_size(bytes_rev, FORMAT_SIZE_UNIT_BYTES, FORMAT_SIZE_PREFIX_SI)));
    plotted_time_axis_ = hasTimeAxis();
    ui->idleMs->setVisible(graph_.type == GRAPH_TSEQ_STEVENS && ui->periodCheck->isChecked());
    updateCursors();
    mouseMoved(NULL);
    if (reset_axes)
        resetAxes();
    else
        sp->replot();
    // Throughput and Window Scale graphs can hide base_graph_
    if (base_graph_->visible() && graph_.type != GRAPH_TSEQ_TCPTRACE && graph_.type != GRAPH_RTT)
        tracer_->setGraph(base_graph_);

    // XXX QCustomPlot doesn't seem to draw any sort of focus indicator.
    if (set_focus)
        sp->setFocus();
}

void TCPStreamDialog::showWidgetsForGraphType()
{
    if (graph_.type == GRAPH_RTT) {
        ui->bySeqNumberCheckBox->setVisible(true);
        ui->samplingMethodComboBox->setVisible(true);
        ui->samplingLabel->setVisible(true);
    } else {
        ui->bySeqNumberCheckBox->setVisible(false);
        ui->samplingMethodComboBox->setVisible(false);
        ui->samplingLabel->setVisible(false);
    }
    if (graph_.type == GRAPH_THROUGHPUT) {
#ifdef MA_1_SECOND
        ui->maWindowSizeLabel->setVisible(true);
        ui->maWindowSizeSpinBox->setVisible(true);
        ui->maWindowSizeSpinBox->setValue(recent.gui_tsgd_ma_window_size);
#else
        ui->maWindowSizeLabel->setVisible(false);
        ui->maWindowSizeSpinBox->setVisible(false);
#endif
        ui->showSegLengthCheckBox->setVisible(true);
        ui->showThroughputCheckBox->setVisible(true);
        ui->showThroughputCheckBox->setChecked(recent.gui_tsgd_throughput_show);
        ui->showGoodputCheckBox->setVisible(true);
        ui->showGoodputCheckBox->setChecked(recent.gui_tsgd_goodput_show);
    } else {
        ui->maWindowSizeLabel->setVisible(false);
        ui->maWindowSizeSpinBox->setVisible(false);
        ui->showSegLengthCheckBox->setVisible(false);
        ui->showThroughputCheckBox->setVisible(false);
        ui->showGoodputCheckBox->setVisible(false);
    }

    const bool stevens = graph_.type == GRAPH_TSEQ_STEVENS;
    ui->periodCheck->setVisible(stevens || graph_.type == GRAPH_WSCALE);
    ui->periodCheck->setText(stevens ? tr("Bursts and gaps") : tr("Window headroom"));
    ui->periodCheck->setToolTip(stevens ? tr("Start a new burst after this idle gap.") :
                               tr("Highlight periods with at least 90% of the advertised window in flight."));
    ui->idleMs->setVisible(stevens && ui->periodCheck->isChecked());
    ui->measureRadio->setEnabled(hasTimeAxis());
    if (!hasTimeAxis() && ui->measureRadio->isChecked()) ui->dragRadioButton->setChecked(true);
    ui->eventsCheckBox->setVisible(graph_.type == GRAPH_TSEQ_TCPTRACE);
    ui->windowBandsCheckBox->setVisible(graph_.type == GRAPH_TSEQ_TCPTRACE);
    if (graph_.type == GRAPH_TSEQ_TCPTRACE) {
        ui->selectSACKsCheckBox->setVisible(true);
    } else {
        ui->selectSACKsCheckBox->setVisible(false);
    }

    if (graph_.type == GRAPH_WSCALE) {
        ui->showRcvWinCheckBox->setVisible(true);
        ui->showBytesOutCheckBox->setVisible(true);
    } else {
        ui->showRcvWinCheckBox->setVisible(false);
        ui->showBytesOutCheckBox->setVisible(false);
    }
}

void TCPStreamDialog::zoomAxes(bool in)
{
    QCustomPlot *sp = ui->streamPlot;
    double h_factor = sp->axisRect()->rangeZoomFactor(Qt::Horizontal);
    double v_factor = sp->axisRect()->rangeZoomFactor(Qt::Vertical);

    if (!in) {
        h_factor = pow(h_factor, -1);
        v_factor = pow(v_factor, -1);
    }

    sp->xAxis->scaleRange(h_factor, sp->xAxis->range().center());
    sp->yAxis->scaleRange(v_factor, sp->yAxis->range().center());
    sp->replot();
}

void TCPStreamDialog::zoomXAxis(bool in)
{
    QCustomPlot *sp = ui->streamPlot;
    double h_factor = sp->axisRect()->rangeZoomFactor(Qt::Horizontal);

    if (!in) {
        h_factor = pow(h_factor, -1);
    }

    sp->xAxis->scaleRange(h_factor, sp->xAxis->range().center());
    sp->replot();
}

void TCPStreamDialog::zoomYAxis(bool in)
{
    QCustomPlot *sp = ui->streamPlot;
    double v_factor = sp->axisRect()->rangeZoomFactor(Qt::Vertical);

    if (!in) {
        v_factor = pow(v_factor, -1);
    }

    sp->yAxis->scaleRange(v_factor, sp->yAxis->range().center());
    sp->replot();
}

void TCPStreamDialog::panAxes(int x_pixels, int y_pixels)
{
    QCustomPlot *sp = ui->streamPlot;
    double h_pan = 0.0;
    double v_pan = 0.0;

    h_pan = sp->xAxis->range().size() * x_pixels / sp->xAxis->axisRect()->width();
    v_pan = sp->yAxis->range().size() * y_pixels / sp->yAxis->axisRect()->height();
    // The GTK+ version won't pan unless we're zoomed. Should we do the same here?
    if (h_pan) {
        sp->xAxis->moveRange(h_pan);
        sp->replot();
    }
    if (v_pan) {
        sp->yAxis->moveRange(v_pan);
        sp->replot();
    }
}

void TCPStreamDialog::resetAxes()
{
    QCustomPlot *sp = ui->streamPlot;

    y_axis_xfrm_.reset();
    double pixel_pad = 10.0; // per side

    sp->rescaleAxes(true);
    if (!window_intervals_.isEmpty())
        sp->xAxis->setRangeUpper(std::max(sp->xAxis->range().upper, window_intervals_.last().end));
//    tput_graph_->rescaleValueAxis(false, true);
//    base_graph_->rescaleAxes(false, true);
//    for (int i = 0; i < sp->graphCount(); i++) {
//        sp->graph(i)->rescaleValueAxis(false, true);
//    }

    double axis_pixels = sp->xAxis->axisRect()->width();
    sp->xAxis->scaleRange((axis_pixels + (pixel_pad * 2)) / axis_pixels,
                          sp->xAxis->range().center());

    if (sp->yAxis2->visible()) {
        double ratio = sp->yAxis2->range().size() / sp->yAxis->range().size();
        y_axis_xfrm_.translate(0.0, sp->yAxis2->range().lower - (sp->yAxis->range().lower * ratio));
        y_axis_xfrm_.scale(1.0, ratio);
    }

    axis_pixels = sp->yAxis->axisRect()->height();
    sp->yAxis->scaleRange((axis_pixels + (pixel_pad * 2)) / axis_pixels,
                          sp->yAxis->range().center());

    sp->replot();
}

void TCPStreamDialog::setAxisUnits(QCPAxis *axis, format_size_units_e units)
{
    QSharedPointer<QCPAxisTickerSi> si_ticker = qSharedPointerDynamicCast<QCPAxisTickerSi>(axis->ticker());
    if (si_units_) {
        if (si_ticker) {
            si_ticker->setUnit(units);
        } else {
            axis->setTicker(QSharedPointer<QCPAxisTickerSi>(new QCPAxisTickerSi(units)));
        }
    } else {
        if (si_ticker) {
            axis->setTicker(QSharedPointer<QCPAxisTicker>(new QCPAxisTicker));
        }
    }
}

void TCPStreamDialog::fitXAxisTicks()
{
    static const int default_tick_count = QCPAxisTicker().tickCount();
    QCustomPlot *sp = ui->streamPlot;
    QCPAxis *axis = sp->xAxis;
    QSharedPointer<QCPAxisTicker> ticker = axis->ticker();
    const int axis_width = axis->axisRect()->width();

    if (axis_width != x_axis_width_) {
        x_axis_width_ = axis_width;
        if (ticker->tickCount() != default_tick_count) {
            ticker->setTickCount(default_tick_count);
            sp->replot(QCustomPlot::rpQueuedReplot);
            return;
        }
    }

    const QVector<QString> labels = axis->tickVectorLabels();
    const QFontMetrics fm(axis->tickLabelFont());
    int label_width = 0;
    for (const QString &label : labels) {
        label_width = qMax(label_width, fm.horizontalAdvance(label));
    }
    if (ticker->tickCount() > 1 &&
            labels.size() * (label_width + fm.averageCharWidth() * 2) > axis_width) {
        ticker->setTickCount(ticker->tickCount() - 1);
        sp->replot(QCustomPlot::rpQueuedReplot);
    }
}

void TCPStreamDialog::fillLegend()
{
    QCustomPlot *sp = ui->streamPlot;

    sp->legend->clearItems();

    /* Add all plottables, inc. QCPErrorBarsNotSelectable to legend */
    for (int i = 0; i < sp->plottableCount(); ++i) {
        if (sp->plottable(i)->visible()) {
            QCPGraph *graph = dynamic_cast<QCPGraph*>(sp->plottable(i));
            if (graph) {
                // Don't add graphs which would have no icon (these are
                // only used by the tcptrace graph for the error bars.)
                if ((graph->scatterStyle().shape() != QCPScatterStyle::ssNone) ||
                    (graph->lineStyle() != QCPGraph::LineStyle::lsNone)) {

                    sp->plottable(i)->addToLegend();
                }
            } else {
                sp->plottable(i)->addToLegend();
            }
        }
    }
    sp->legend->setVisible(legend_visible_);
}

void TCPStreamDialog::moveLegend()
{
    if (QAction *contextAction = qobject_cast<QAction*>(sender())) {
        if (contextAction->data().canConvert<Qt::Alignment::Int>()) {
            ui->streamPlot->axisRect()->insetLayout()->setInsetAlignment(0, Qt::Alignment::fromInt(contextAction->data().value<Qt::Alignment::Int>()));
            ui->streamPlot->replot();
        }
    }
}

void TCPStreamDialog::toggleLegend()
{
    legend_visible_ = !legend_visible_;
    ui->streamPlot->replot();
}

void TCPStreamDialog::fillStevens()
{
    QString dlg_title = tr("Sequence Numbers (Stevens)") + streamDescription();
    setWindowTitle(dlg_title);
    title_->setText(dlg_title);

    QCustomPlot *sp = ui->streamPlot;
    sp->yAxis->setLabel(QObject::tr("Sequence Number"));

    // True Stevens-style graphs don't have lines but I like them - gcc
    base_graph_->setLineStyle(QCPGraph::lsStepLeft);
    base_graph_->setName(QObject::tr("Sequence Number"));

    QVector<double> rel_time, seq;
    std::optional<double> first, previous;
    unsigned count = 0;
    const double gap = ui->idleMs->value() / 1000.;
    for (auto *seg : std::as_const(timeline_)) {
        if (!compareHeaders(seg)) continue;
        const double ts = nstime_to_sec(&seg->rel_ts) - ts_offset_;
        rel_time.append(ts);
        seq.append(seg->th_seq - seq_offset_);
        if (!ui->periodCheck->isChecked() || !seg->th_seglen || seg->dup_orig_frame) continue;
        if (previous && ts - *previous >= gap) {
            periods_->ranges.append({*first, *previous, StreamPeriods::Burst, count});
            periods_->ranges.append({*previous, ts, StreamPeriods::Idle, 0});
            first.reset();
            count = 0;
        }
        if (!first) first = ts;
        previous = ts;
        ++count;
    }
    if (first) periods_->ranges.append({*first, *previous, StreamPeriods::Burst, count});
    periods_->setVisible(!periods_->ranges.isEmpty());
    base_graph_->setData(rel_time, seq);
}

std::optional<TCPStreamDialog::TraceEvent> TCPStreamDialog::retransmissionType(uint16_t flags)
{
    if (flags & TCP_A_FAST_RETRANSMISSION)
        return FastRetransmission;
    if (flags & TCP_A_SPURIOUS_RETRANSMISSION)
        return SpuriousRetransmission;
    if (flags & TCP_A_RETRANSMISSION)
        return Retransmission;
    return std::nullopt;
}

bool TCPStreamDialog::hasTimeAxis() const
{
    return graph_.type != GRAPH_RTT || !ui->bySeqNumberCheckBox->isChecked();
}

void TCPStreamDialog::showCaptureRange(double start, double end)
{
    ts_origin_conn_ = false;
    fillGraph(true, false);
    cursor_times_ = {start, end};
    updateCursors();
    ui->streamPlot->xAxis->setRange(start, end);
    ui->streamPlot->replot();
}

void TCPStreamDialog::changeGraphAxes()
{
    auto *sp = ui->streamPlot;
    if (!tracer_)
        return;
    if (plotted_time_axis_)
        saved_time_range_ = sp->xAxis->range() + ts_offset_;
    fillGraph(true, false);
    if (hasTimeAxis() && saved_time_range_) {
        sp->xAxis->setRange(*saved_time_range_ - ts_offset_);
        sp->replot();
    }
}

void TCPStreamDialog::drawWindowIntervals()
{
    auto *sp = ui->streamPlot;
    QColor color = ThemeManager::instance()->graphColor(3);
    color.setAlpha(40);
    for (const auto &interval : std::as_const(window_intervals_)) {
        auto *band = new QCPItemRect(sp);
        band->setLayer("grid");
        band->setPen(Qt::NoPen);
        band->setBrush(color);
        for (auto *position : {band->topLeft, band->bottomRight}) {
            position->setTypeX(QCPItemPosition::ptPlotCoords);
            position->setTypeY(QCPItemPosition::ptAxisRectRatio);
        }
        band->topLeft->setCoords(interval.start, 0);
        band->bottomRight->setCoords(interval.end, 1);
        window_bands_.append(band);
    }
}

void TCPStreamDialog::pickRttSample(const QPoint &pos, bool pin)
{
    auto *plot = ui->streamPlot;
    const int radius = plot->selectionTolerance();
    const RttSample *best = nullptr;
    double distance = radius;
    if (plot->axisRect()->rect().contains(pos)) {
        const double lower = plot->xAxis->pixelToCoord(pos.x() - radius);
        const double upper = plot->xAxis->pixelToCoord(pos.x() + radius);
        auto it = std::lower_bound(rtt_samples_.cbegin(), rtt_samples_.cend(), lower,
                                   [](const auto &sample, double key) { return sample.key < key; });
        for (; it != rtt_samples_.cend() && it->key <= upper; ++it) {
            const double d = std::hypot(plot->xAxis->coordToPixel(it->key) - pos.x(),
                                        plot->yAxis->coordToPixel(it->seconds) - pos.y());
            if (d < distance) { best = &*it; distance = d; }
        }
    }
    selected_ack_ = best ? best->ack_frame : 0;
    packet_num_ = best ? best->data_frame : 0;
    tracer_->setVisible(best);
    if (best) {
        tracer_->position->setCoords(best->key, best->seconds);
    }
    if (pin) {
        pinned_rtt_sample_ = best ? std::optional<RttSample>(*best) : std::nullopt;
        ui->hintLabel->setTextInteractionFlags(best ? Qt::LinksAccessibleByMouse | Qt::LinksAccessibleByKeyboard
                                                    : Qt::LinksAccessibleByMouse);
    }
    if (pinned_rtt_sample_ && !file_closed_) {
        const auto &sample = *pinned_rtt_sample_;
        ui->hintLabel->setText(tr("<a href=\"data\">Data frame %1</a> → <a href=\"ack\">ACK frame %2</a> · RTT %3 ms")
                .arg(sample.data_frame).arg(sample.ack_frame).arg(sample.seconds * 1000, 0, 'g', 6));
    } else if (best) {
        ui->hintLabel->setText(tr("Data frame %1 → ACK frame %2 · RTT %3 ms")
                .arg(best->data_frame).arg(best->ack_frame).arg(best->seconds * 1000, 0, 'g', 6));
    } else {
        ui->hintLabel->setText(hasTimeAxis()
                ? tr("Drag to pan. Click a sample to inspect its frames. Choose Measure to select a time range.")
                : tr("Drag to pan. Click a sample to inspect its frames."));
    }
    plot->replot(QCustomPlot::rpQueuedReplot);
}

QString TCPStreamDialog::throughputSummary(double start, double end)
{
    // Count repeated payload by sequence overlap, including partial retransmissions.
    // Unwrap each sequence number near the greatest sequence position observed.
    std::map<int64_t, int64_t> seen;
    std::optional<int64_t> anchor, ack_start, ack_end;
    uint64_t sent = 0, repeated = 0;
    for (auto *seg : std::as_const(timeline_)) {
        const double ts = nstime_to_sec(&seg->rel_ts);
        if (ts > end) break;
        if (seg->dup_orig_frame) continue;
        const bool forward = compareHeaders(seg);
        if (!forward && !(seg->th_flags & TH_ACK)) continue;
        const uint32_t raw = forward ? seg->th_rawseq : seg->th_rawack;
        const int64_t seq = anchor ? *anchor + int32_t(raw - uint32_t(*anchor)) : int64_t(raw);
        anchor = std::max(anchor.value_or(seq), seq);
        if (!forward) {
            ack_end = std::max(ack_end.value_or(seq), seq);
            if (ts <= start) ack_start = ack_end;
            continue;
        }
        if (!seg->th_seglen) continue;
        int64_t lo = seq + ((seg->th_flags & TH_SYN) ? 1 : 0), hi = lo + seg->th_seglen;
        if (ts >= start) sent += seg->th_seglen;
        auto it = seen.lower_bound(lo);
        if (it != seen.begin() && std::prev(it)->second >= lo) --it;
        auto merged_lo = lo, merged_hi = hi;
        while (it != seen.end() && it->first <= hi) {
            if (ts >= start) repeated += std::max<int64_t>(0, std::min(hi, it->second) - std::max(lo, it->first));
            merged_lo = std::min(merged_lo, it->first);
            merged_hi = std::max(merged_hi, it->second);
            it = seen.erase(it);
        }
        seen.emplace_hint(it, merged_lo, merged_hi);
    }
    QString result = tr("Payload sent %1 B · repeated %2 B").arg(sent).arg(repeated);
    if (ack_start && ack_end) {
        uint64_t confirmed = 0;
        for (const auto &[lo, hi] : seen)
            confirmed += std::max<int64_t>(0, std::min(hi, *ack_end) - std::max(lo, *ack_start));
        result += tr(" · captured payload acknowledged %1 B").arg(confirmed);
    }
    return result;
}

void TCPStreamDialog::updateCursors()
{
    QStringList summary;
    for (size_t i = 0; i < cursor_times_.size(); ++i) {
        const bool visible = hasTimeAxis() && cursor_times_[i].has_value();
        cursor_lines_[i]->setVisible(visible);
        if (visible) {
            const double time = *cursor_times_[i] - ts_offset_;
            cursor_lines_[i]->start->setCoords(time, 0);
            cursor_lines_[i]->end->setCoords(time, 1);
            summary << tr("%1 = %2 s").arg(i == 0 ? QStringLiteral("A") : QStringLiteral("B"))
                       .arg(time, 0, 'g', 9);
        }
    }
    if (!summary.isEmpty() && cursor_times_[0] && cursor_times_[1]) {
        const auto [start, end] = std::minmax(*cursor_times_[0], *cursor_times_[1]);
        std::optional<uint32_t> highest_ack;
        std::optional<uint64_t> baseline;
        uint64_t progress = 0;
        unsigned retransmissions = 0;
        for (auto *seg : std::as_const(timeline_)) {
            const double time = nstime_to_sec(&seg->rel_ts);
            if (time > end)
                break;
            if (compareHeaders(seg)) {
                if (time >= start && retransmissionType(seg->analysis_flags))
                    ++retransmissions;
            } else if (seg->th_flags & TH_ACK) {
                if (!highest_ack) {
                    highest_ack = seg->th_rawack;
                } else if (tcp_seq_after(seg->th_rawack, *highest_ack)) {
                    progress += uint32_t(seg->th_rawack - *highest_ack);
                    highest_ack = seg->th_rawack;
                }
                if (time <= start)
                    baseline = progress;
            }
        }
        if (graph_.type == GRAPH_THROUGHPUT)
            summary << throughputSummary(start, end);
        if (graph_.type == GRAPH_RTT) {
            QVector<double> delays;
            for (const auto &sample : std::as_const(rtt_samples_))
                if (sample.key + ts_offset_ >= start && sample.key + ts_offset_ <= end)
                    delays.append(sample.seconds * 1000);
            std::sort(delays.begin(), delays.end());
            if (delays.isEmpty()) summary << tr("No RTT samples");
            else {
                auto percentile = [&](int p) { return delays[(delays.size() * qint64(p) - 1) / 100]; };
                summary << tr("%1 RTT samples · P50 %2 / P95 %3 / P99 %4 ms").arg(delays.size())
                    .arg(percentile(50), 0, 'g', 5).arg(percentile(95), 0, 'g', 5).arg(percentile(99), 0, 'g', 5);
            }
        }
        summary << tr("Elapsed %1 s").arg(end - start, 0, 'g', 9);
        summary << (baseline ? tr("ACK advance %1 B").arg(progress - *baseline) : tr("ACK baseline unavailable"));
        if (prefs_get_bool_value(prefs_find_preference(prefs_find_module("tcp"), "analyze_sequence_numbers"), pref_current))
            summary << tr("Retransmissions %1").arg(retransmissions);
        else
            summary << tr("TCP sequence analysis disabled");
    }
    ui->measurementLabel->setText(summary.join(QStringLiteral("   ·   ")));
    ui->measurementLabel->setVisible(!summary.isEmpty());
    ui->clearMeasure->setVisible(!summary.isEmpty());
    clear_cursors_action_->setEnabled(!summary.isEmpty());
}

void TCPStreamDialog::pickTracePacket(const QPoint &pos, bool cycle)
{
    auto *sp = ui->streamPlot;
    const bool inside = sp->axisRect()->rect().contains(pos);
    const double time = sp->xAxis->pixelToCoord(pos.x());
    QStringList hint;
    original_frame_ = window_first_frame_ = window_last_frame_ = packet_num_ = 0;
    tracer_->setVisible(false);
    if (inside) {
        const double tolerance = sp->selectionTolerance();
        const double from = sp->xAxis->pixelToCoord(pos.x() - tolerance);
        const double to = sp->xAxis->pixelToCoord(pos.x() + tolerance);
        auto hit = std::lower_bound(trace_hits_.cbegin(), trace_hits_.cend(), from,
                [](const TraceHit &h, double t) { return h.timestamp < t; });
        QVector<const TraceHit *> closest;
        QSet<uint32_t> frames;
        double best = tolerance * tolerance;
        for (; hit != trace_hits_.cend() && hit->timestamp <= to; ++hit) {
            const double x = sp->xAxis->coordToPixel(hit->timestamp);
            const double y = std::clamp(double(pos.y()), sp->yAxis->coordToPixel(hit->high),
                                       sp->yAxis->coordToPixel(hit->low));
            const double distance = (x - pos.x()) * (x - pos.x()) + (y - pos.y()) * (y - pos.y());
            if (distance > best + 0.001)
                continue;
            if (distance < best - 0.001) {
                closest.clear();
                frames.clear();
                best = distance;
            }
            if (!frames.contains(hit->packet->num)) {
                frames.insert(hit->packet->num);
                closest.append(&*hit);
            }
        }
        if (!closest.isEmpty()) {
            qsizetype index = 0;
            if (last_pick_position_ == pos) {
                auto previous = std::find_if(closest.cbegin(), closest.cend(), [this](const TraceHit *h) {
                    return h->packet->num == last_pick_frame_;
                });
                if (previous != closest.cend())
                    index = (previous - closest.cbegin() + (cycle ? 1 : 0)) % closest.size();
            }
            const TraceHit &selected = *closest[index];
            const auto *seg = selected.packet;
            packet_num_ = seg->num;
            original_frame_ = seg->dup_orig_frame;
            if (cycle) {
                last_pick_position_ = pos;
                last_pick_frame_ = packet_num_;
            }
            tracer_->position->setCoords(selected.timestamp, std::clamp(sp->yAxis->pixelToCoord(pos.y()),
                                                                   selected.low, selected.high));
            tracer_->setVisible(true);
            hint << tr("Frame %1").arg(packet_num_)
                 << tr("%1 s, Len %2, Seq %3, ACK %4, Win %5").arg(selected.timestamp, 0, 'g', 9)
                    .arg(seg->th_seglen).arg(seg->th_seq).arg(seg->th_ack).arg(seg->th_win);
            if (selected.sack_block > 0)
                hint << tr("SACK %1 [%2, %3)").arg(selected.sack_block).arg(selected.low, 0, 'f', 0)
                        .arg(selected.high, 0, 'f', 0);
            else if (selected.sack_block == 0)
                hint << tr("ACK %1").arg(uint32_t(seg->th_ack - seq_offset_));
            else if (seq_offset_)
                hint << tr("Graph Seq %1").arg(uint32_t(seg->th_seq - seq_offset_));
            if (auto type = retransmissionType(seg->analysis_flags))
                hint << event_graphs_[*type]->name();
            if (seg->analysis_flags & TCP_A_OUT_OF_ORDER) hint << event_graphs_[OutOfOrder]->name();
            if (seg->analysis_flags & TCP_A_ZERO_WINDOW_PROBE) hint << event_graphs_[WindowProbe]->name();
            if (original_frame_) hint << tr("First captured copy: frame %1").arg(original_frame_);
            if (closest.size() > 1) hint << tr("%1/%2 overlapping frames; click to cycle").arg(index + 1).arg(closest.size());
        }
        auto next = std::upper_bound(window_intervals_.cbegin(), window_intervals_.cend(), time,
                [](double t, const WindowInterval &w) { return t < w.start; });
        if (next != window_intervals_.cbegin()) {
            const auto &w = *std::prev(next);
            if (time <= w.end) {
                window_first_frame_ = w.first_frame;
                window_last_frame_ = w.last_frame;
                hint << tr("Receiver zero window: %1 s from frame %2, %3 probes")
                        .arg(w.end - w.start, 0, 'g', 9).arg(w.first_frame).arg(w.probes);
                if (!w.last_frame)
                    hint << tr("Through end of capture");
                else if (w.reset)
                    hint << tr("Reset in frame %1").arg(w.last_frame);
                else
                    hint << tr("Reopened in frame %1").arg(w.last_frame);
            }
        }
    }
    if (hint.isEmpty())
        hint << tr("Click a segment to select its frame. Right-click to set measurement cursors.") << stream_desc_;
    ui->hintLabel->setText(hint.join(QStringLiteral("   ·   ")));
    sp->replot(QCustomPlot::rpQueuedReplot);
}

void TCPStreamDialog::fillTcptrace()
{
    QString dlg_title = tr("Sequence Numbers (tcptrace)") + streamDescription();
    setWindowTitle(dlg_title);
    title_->setText(dlg_title);

    bool allow_sack_select = ui->selectSACKsCheckBox->isChecked();

    QCustomPlot *sp = ui->streamPlot;
    sp->yAxis->setLabel(QObject::tr("Sequence Number"));

    base_graph_->setName(QObject::tr("Sequence Number"));
    base_graph_->setScatterStyle(QCPScatterStyle(QCPScatterStyle::ssNone));

    seg_graph_->setVisible(true);
    seg_eb_->setVisible(true);
    ack_graph_->setVisible(true);
    sack_graph_->setVisible(true);
    sack_eb_->setVisible(true);
    sack2_graph_->setVisible(true);
    sack2_eb_->setVisible(true);
    rwin_graph_->setVisible(true);
    dup_ack_graph_->setVisible(true);
    zero_win_graph_->setVisible(true);

    QVector<double> pkt_time, pkt_seqnums;
    QVector<double> sb_time, sb_center, sb_span;
    QVector<double> ackrwin_time, ack, rwin;
    QVector<double> sack_time, sack_center, sack_span;
    QVector<double> sack2_time, sack2_center, sack2_span;
    QVector<double> dup_ack_time, dup_ack;
    QVector<double> zero_win_time, zero_win;

    const bool show_events = ui->eventsCheckBox->isChecked();
    const bool show_windows = ui->windowBandsCheckBox->isChecked();
    std::optional<WindowInterval> closed_window;
    for (auto *seg : std::as_const(timeline_)) {
        const double ts = nstime_to_sec(&seg->rel_ts) - ts_offset_;
        const bool forward = compareHeaders(seg);
        const double seq = seg->th_seq - seq_offset_;
        const double ackno = seg->th_ack - seq_offset_;
        const double center = forward ? seq + seg->th_seglen / 2.0 : ackno;
        const bool advertises = !forward && (seg->th_flags & TH_ACK) &&
                !(seg->th_flags & (TH_SYN | TH_RST | TH_FIN));
        bool reopened = false;
        if (show_windows) {
            if (closed_window && ((advertises && seg->th_win) || (seg->th_flags & TH_RST))) {
                closed_window->end = ts;
                closed_window->last_frame = seg->num;
                closed_window->reset = (seg->th_flags & TH_RST) != 0;
                reopened = !closed_window->reset;
                window_intervals_.append(*closed_window);
                closed_window.reset();
            } else if (advertises && !seg->th_win && !closed_window) {
                closed_window = WindowInterval{ts, ts, seg->num, 0, 0, false};
            }
            if (closed_window && forward && (seg->analysis_flags & TCP_A_ZERO_WINDOW_PROBE))
                ++closed_window->probes;
        }
        if (forward) {
            pkt_time.append(ts);
            pkt_seqnums.append(center);
            if (seg->th_seglen > 0) {
                sb_time.append(ts);
                sb_center.append(center);
                sb_span.append(seg->th_seglen / 2.0);
            }
            trace_hits_.append({ts, seq, seq + seg->th_seglen, seg, -1});
            if (seg->th_win == 0 && !(seg->th_flags & (TH_RST | TH_FIN | TH_SYN))) {
                zero_win_time.append(ts);
                zero_win.append(center);
            }
        } else {
            if (!(seg->th_flags & TH_ACK))
                continue;
            for (int i = 0; i < seg->num_sack_ranges; ++i) {
                const double low = seg->sack_left_edge[i] - seq_offset_;
                const double span = uint32_t(seg->sack_right_edge[i] - seg->sack_left_edge[i]);
                const double mid = low + span / 2;
                if (i == 0) {
                    sack_time.append(ts);
                    sack_center.append(mid);
                    sack_span.append(span / 2);
                } else {
                    sack2_time.append(ts);
                    sack2_center.append(mid);
                    sack2_span.append(span / 2);
                }
                if (allow_sack_select)
                    trace_hits_.append({ts, low, low + span, seg, i + 1});
            }
            const double previous = ack.isEmpty() ? ackno : ack.last();
            trace_hits_.append({ts, std::min(previous, ackno), std::max(previous, ackno), seg, 0});
            if (seg->analysis_flags & TCP_A_DUPLICATE_ACK) {
                dup_ack_time.append(ts);
                dup_ack.append(ackno);
            }
            ackrwin_time.append(ts);
            ack.append(ackno);
            rwin.append(ackno + seg->th_win);
        }
        if (show_events) {
            const auto mark = [&](TraceEvent event) { event_graphs_[event]->addData(ts, center); };
            if (forward) {
                if (auto type = retransmissionType(seg->analysis_flags))
                    mark(*type);
                if (seg->analysis_flags & TCP_A_OUT_OF_ORDER)
                    mark(OutOfOrder);
            }
            if (seg->dup_orig_frame)
                mark(CaptureDuplicate);
        }
        if (show_windows && forward && (seg->analysis_flags & TCP_A_ZERO_WINDOW_PROBE))
            event_graphs_[WindowProbe]->addData(ts, center);
        if (reopened)
            event_graphs_[WindowReopened]->addData(ts, center);
    }
    if (closed_window) {
        closed_window->end = std::max(closed_window->start, capture_end_ - ts_offset_);
        window_intervals_.append(*closed_window);
    }
    drawWindowIntervals();
    for (auto *graph : event_graphs_)
        graph->setVisible(!graph->data()->isEmpty());
    base_graph_->setData(pkt_time, pkt_seqnums, true);
    ack_graph_->setData(ackrwin_time, ack, true);
    seg_graph_->setData(sb_time, sb_center, true);
    seg_eb_->setData(sb_span);
    sack_graph_->setData(sack_time, sack_center, true);
    sack_eb_->setData(sack_span);
    sack2_graph_->setData(sack2_time, sack2_center, true);
    sack2_eb_->setData(sack2_span);
    rwin_graph_->setValueAxis(sp->yAxis);
    rwin_graph_->setData(ackrwin_time, rwin, true);
    dup_ack_graph_->setData(dup_ack_time, dup_ack, true);
    zero_win_graph_->setData(zero_win_time, zero_win, true);
}

// If the current implementation of incorporating SACKs in goodput calc
//   is slow, comment out the following line to ignore SACKs in goodput calc.
#define USE_SACKS_IN_GOODPUT_CALC

#ifdef USE_SACKS_IN_GOODPUT_CALC
// to incorporate SACKED segments into goodput calculation,
//   need to keep track of all the SACK blocks we haven't yet
//   fully ACKed.
// I expect this to be _relatively_ small, so using vector to store
//   them.  If this performs badly, it can be refactored with std::list
//   or std::map.
typedef std::pair<uint32_t, uint32_t> sack_t;
typedef std::vector<sack_t> sack_list_t;
static inline bool compare_sack(const sack_t& s1, const sack_t& s2) {
    return tcp_seq_before(s1.first, s2.first);
}

// Helper function to adjust an acked seglen for goodput:
//   - removes previously sacked ranges from seglen (and from old_sacks),
//   - adds newly sacked ranges to seglen (and to old_sacks)
static void
goodput_adjust_for_sacks(uint32_t *seglen, uint32_t last_ack,
                         sack_list_t& new_sacks, uint8_t num_sack_ranges,
                         sack_list_t& old_sacks) {

    // Step 1 - For any old_sacks acked by last_ack,
    //   delete their acked length from seglen,
    //   and remove the sack block (or portion)
    //   from (sorted) old_sacks.
    sack_list_t::iterator unacked = old_sacks.begin();
    while (unacked != old_sacks.end()) {
        // break on first sack not fully acked
        if (tcp_seq_before(last_ack, unacked->second)) {
            if (tcp_seq_after(last_ack, unacked->first)) {
                // partially acked - modify to remove acked part
                *seglen -= (last_ack - unacked->first);
                unacked->first = last_ack;
            }
            break;
        }
        // remove fully acked sacks from seglen and move on
        //   (we'll actually remove from the list when loop is done)
        *seglen -= (unacked->second - unacked->first);
        ++unacked;
    }
    // actually remove all fully acked sacks from old_sacks list
    if (unacked != old_sacks.begin())
        old_sacks.erase(old_sacks.begin(), unacked);

    // Step 2 - for any new_sacks that precede last_ack,
    //   ignore them. (These would generally be SACKed dup-acks of
    //   a retransmitted seg).
    //   [ in the unlikely case that any new SACK straddles last_ack,
    //       the sack block will be modified to remove the acked portion ]
    int next_new_idx = 0;
    while (next_new_idx < num_sack_ranges) {
        if (tcp_seq_before(last_ack, new_sacks[next_new_idx].second)) {
            // if a new SACK block is unacked by its own packet, then it's
            //   likely fully unacked, but let's check for partial ack anyway,
            //   and truncate the SACK so that it's fully unacked:
            if (tcp_seq_before(new_sacks[next_new_idx].first, last_ack))
                new_sacks[next_new_idx].first = last_ack;
            break;
        }
        ++next_new_idx;
    }

    // Step 3 - for any byte ranges in remaining new_sacks
    //   that don't already exist in old_sacks, add
    //   their length to seglen
    //   and add that range (by extension, if possible) to
    //   the list of old_sacks.

    sack_list_t::iterator next_old = old_sacks.begin();

    while (next_new_idx < num_sack_ranges &&
           next_old != old_sacks.end()) {
        sack_t* next_new = &new_sacks[next_new_idx];

        // Assumptions / Invariants:
        //  - new and old lists are sorted
        //  - span of leftmost to rightmost endpt. is less than half uint32 range
        //      [ensures transitivity - e.g. before(a,b) and before(b,c) ==> before(a,c)]
        //  - all SACKs are non-empty (sack.left before sack.right)
        //  - adjacent SACKs in list always have a gap between them
        //      (sack.right before next_sack.left)

        // Given these assumptions, and noting that there are only three
        //   possible comparisons for a pair of points (before/equal/after),
        //   there are only a few possible relative configurations
        //   of next_old and next_new:
        // next_new:
        //                         [-------------)
        // next_old:
        //  1.             [---)
        //  2.             [-------)
        //  3.             [----------------)
        //  4.             [---------------------)
        //  5.             [----------------------------)
        //  6.                     [--------)
        //  7.                     [-------------)
        //  8.                     [--------------------)
        //  9.                          [---)
        // 10.                          [--------)
        // 11.                          [---------------)
        // 12.                                   [------)
        // 13.                                       [--)

        // Case 1: end of next_old is before beginning of next_new
        // next_new:
        //                         [-------------) ... <end>
        // next_old:
        //  1.             [---) ... <end>
        if (tcp_seq_before(next_old->second, next_new->first)) {
            // Actions:
            //   advance to the next sack in old_sacks
            ++next_old;
            //   retry from the top
            continue;
        }

        // Case 13: end of next_new is before beginning of next_old
        // next_new:
        //                         [-------------)   ... <end>
        // next_old:
        // 13.                                       [--) ... <end>
        if (tcp_seq_before(next_new->second, next_old->first)) {
            // Actions:
            //   add then entire length of next_new into seglen
            *seglen += (next_new->second - next_new->first);
            //   insert next_new before next_old in old_sacks
            // (be sure to save and restore next_old iterator around insert!)
            int next_old_idx = int(next_old - old_sacks.begin());
            old_sacks.insert(next_old, *next_new);
            next_old = old_sacks.begin() + next_old_idx + 1;
            //   advance to the next remaining sack in new_sacks
            ++next_new_idx;
            //   retry from the top
            continue;
        }

        // Remaining possible configurations:
        // next_new:
        //                         [-------------)
        // next_old:
        //  2.             [-------)
        //  3.             [----------------)
        //  4.             [---------------------)
        //  5.             [----------------------------)
        //  6.                     [--------)
        //  7.                     [-------------)
        //  8.                     [--------------------)
        //  9.                          [---)
        // 10.                          [--------)
        // 11.                          [---------------)
        // 12.                                   [------)

        // Cases 2,3,6,9: end of next_old is before end of next_new
        // next_new:
        //                         [-------------)
        // next_old:
        //  2.             [-------)
        //  3.             [----------------)
        //  6.                     [--------)
        //  9.                          [---)
        // Actions:
        //   until end of next_old is equal or after end of next_new,
        //     repeatedly extend next_old, coalescing with next_next_old
        //     if necessary.  (and add extended bytes to seglen)
        while (tcp_seq_before(next_old->second, next_new->second)) {
            // if end of next_new doesn't collide with start of next_next_old,
            if (((next_old+1) == old_sacks.end()) ||
                tcp_seq_before(next_new->second, (next_old + 1)->first)) {
                // extend end of next_old up to end of next_new,
                // adding extended bytes to seglen
                *seglen += (next_new->second - next_old->second);
                next_old->second = next_new->second;
            }
            // otherwise, coalesce next_old with next_next_old
            else {
                // add bytes to close gap between sacks to seglen
                *seglen += ((next_old + 1)->first - next_old->second);
                // coalesce next_next_old into next_old
                next_old->second = (next_old + 1)->second;
                old_sacks.erase(next_old + 1);
            }
        }
        // This operation turns:
        //   Cases 2 and 3 into Case 4 or 5
        //   Case 6 into Case 7
        //   Case 9 into Case 10
        // Leaving:

        // Remaining possible configurations:
        // next_new:
        //                         [-------------)
        // next_old:
        //  4.             [---------------------)
        //  5.             [----------------------------)
        //  7.                     [-------------)
        //  8.                     [--------------------)
        // 10.                          [--------)
        // 11.                          [---------------)
        // 12.                                   [------)

        // Cases 10,11,12: start of next_new is before start of next_old
        // next_new:
        //                         [-------------)
        // next_old:
        // 10.                          [--------)
        // 11.                          [---------------)
        // 12.                                   [------)
        if (tcp_seq_before(next_new->first, next_old->first)) {
            // Actions:
            //   add the unaccounted bytes in next_new to seglen
            *seglen += (next_old->first - next_new->first);
            //   then pull the start of next_old back to the start of next_new
            next_old->first = next_new->first;
        }
        // This operation turns:
        //   Case 10 into Case 7
        //   Cases 11 and 12 into Case 8
        // Leaving:

        // Remaining possible configurations:
        // next_new:
        //                         [-------------)
        // next_old:
        //  4.             [---------------------)
        //  5.             [----------------------------)
        //  7.                     [-------------)
        //  8.                     [--------------------)

        // In these cases, the bytes in next_new are fully accounted
        //   by the bytes in next_old, so we can move on to look at
        //   the next sack block in new_sacks
        ++next_new_idx;
    }
    // Conditions for leaving loop:
    //   - we processed all remaining new_sacks - nothing left to do
    //     (next_new_idx == num_sack_ranges)
    //  OR
    //   - all remaining new_sacks start at least one byte after
    //       the rightmost edge of the last old_sack
    //     (meaning we can just add the remaining new_sacks to old_sacks list,
    //      and add them directly to the goodput seglen)
    while (next_new_idx < num_sack_ranges) {
        sack_t* next_new = &new_sacks[next_new_idx];
        *seglen += (next_new->second - next_new->first);
        old_sacks.push_back(*next_new);
        ++next_new_idx;
    }
}
#endif // USE_SACKS_IN_GOODPUT_CALC

void TCPStreamDialog::fillThroughput()
{
    QString dlg_title = tr("Throughput") + streamDescription();
#ifdef MA_1_SECOND
    dlg_title.append(tr(" (MA)"));
#else
    dlg_title.append(tr(" (%1 Segment MA)").arg(moving_avg_period_));
#endif
    setWindowTitle(dlg_title);
    title_->setText(dlg_title);

    QCustomPlot *sp = ui->streamPlot;
    sp->yAxis->setLabel(QObject::tr("Segment Length"));
    sp->yAxis2->setLabel(QObject::tr("Average Throughput"));
    applyYAxis2Color();
    setAxisUnits(sp->yAxis2, FORMAT_SIZE_UNIT_BITS_S);
    sp->yAxis2->setVisible(true);

    base_graph_->setName(QObject::tr("Segment Length"));
    base_graph_->setVisible(ui->showSegLengthCheckBox->isChecked());
    tput_graph_->setVisible(ui->showThroughputCheckBox->isChecked());
    goodput_graph_->setVisible(ui->showGoodputCheckBox->isChecked());

#ifdef MA_1_SECOND
    if (!graph_.segments) {
#else
    if (!graph_.segments || !graph_.segments->next) {
#endif
        dlg_title.append(tr(" [not enough data]"));
        return;
    }

    QVector<double> seg_rel_times, ack_rel_times;
    QVector<double> seg_lens, ack_lens;
    QVector<double> tput_times, gput_times;
    QVector<double> tputs, gputs;
    int oldest_seg = 0, oldest_ack = 0;
    uint64_t seg_sum = 0, ack_sum = 0;
    uint32_t seglen = 0;

#ifdef USE_SACKS_IN_GOODPUT_CALC
    // to incorporate SACKED segments into goodput calculation,
    //   need to keep track of all the SACK blocks we haven't yet
    //   fully ACKed.
    sack_list_t old_sacks, new_sacks;
    new_sacks.reserve(MAX_TCP_SACK_RANGES);
    // statically allocate current_sacks vector
    //   [ std::array might be better, but that is C++11 ]
    for (int i = 0; i < MAX_TCP_SACK_RANGES; ++i) {
        new_sacks.push_back(sack_t(0,0));
    }
    old_sacks.reserve(2*MAX_TCP_SACK_RANGES);
#endif // USE_SACKS_IN_GOODPUT_CALC

    // need first acked sequence number to jump-start
    //    computation of acked bytes per packet
    uint32_t last_ack = 0;
    for (struct segment *seg = graph_.segments; seg != NULL; seg = seg->next) {
        // first reverse packet with ACK flag tells us first acked sequence #
        if (!compareHeaders(seg) && (seg->th_flags & TH_ACK)) {
            last_ack = seg->th_ack;
            break;
        }
    }
    // Financial charts don't show MA data until a full period has elapsed.
    //  [ NOTE - this is because they assume that there's old data that they
    //      don't have access to - but in our case we know that there's NO
    //      data prior to the first packet in the stream - so it's fine to
    //      spit out the MA immediately... ]
    // The Rosetta Code MA examples start spitting out values immediately.
    // For now use not-really-correct initial values just to keep our vector
    // lengths the same.
#ifdef MA_1_SECOND
    // NOTE that for the time-based MA case, you certainly can start with the
    //  first segment!
    for (struct segment *seg = graph_.segments; seg != NULL; seg = seg->next) {
#else
    for (struct segment *seg = graph_.segments->next; seg != NULL; seg = seg->next) {
#endif
        bool is_forward_seg = compareHeaders(seg);
        QVector<double>& r_pkt_times = is_forward_seg ? seg_rel_times : ack_rel_times;
        QVector<double>& r_lens = is_forward_seg ? seg_lens : ack_lens;
        QVector<double>& r_Xput_times = is_forward_seg ? tput_times : gput_times;
        QVector<double>& r_Xputs = is_forward_seg ? tputs : gputs;
        int& r_oldest = is_forward_seg ? oldest_seg : oldest_ack;
        uint64_t& r_sum = is_forward_seg ? seg_sum : ack_sum;

        double ts = nstime_to_sec(&seg->rel_ts) - ts_offset_;

        if (is_forward_seg) {
            seglen = seg->th_seglen;
        } else {
            if ((seg->th_flags & TH_ACK) &&
                tcp_seq_eq_or_after(seg->th_ack, last_ack)) {
                seglen = seg->th_ack - last_ack;
                last_ack = seg->th_ack;
#ifdef USE_SACKS_IN_GOODPUT_CALC
                // copy any sack_ranges into new_sacks, and sort.
                for (int i = 0; i < seg->num_sack_ranges; ++i) {
                    new_sacks[i].first = seg->sack_left_edge[i];
                    new_sacks[i].second = seg->sack_right_edge[i];
                }
                std::sort(new_sacks.begin(),
                          new_sacks.begin() + seg->num_sack_ranges,
                          compare_sack);

                // adjust the seglen based on new and old sacks,
                //   and update the old_sacks list
                goodput_adjust_for_sacks(&seglen, last_ack,
                                         new_sacks, seg->num_sack_ranges,
                                         old_sacks);
#endif // USE_SACKS_IN_GOODPUT_CALC
            } else {
                seglen = 0;
            }
        }

        r_pkt_times.append(ts);
        r_lens.append(seglen);

#ifdef MA_1_SECOND
        while (r_oldest < r_pkt_times.size() && ts - r_pkt_times[r_oldest] > ma_window_size_) {
            r_sum -= r_lens[r_oldest];
            // append points where a packet LEAVES the MA window
            //   (as well as, below, where they ENTER the MA window)
            r_Xputs.append(r_sum * 8.0 / ma_window_size_);
            r_Xput_times.append(r_pkt_times[r_oldest] + ma_window_size_);
            r_oldest++;
        }
#else
        if (r_lens.size() > moving_avg_period_) {
            r_sum -= r_lens[r_oldest];
            r_oldest++;
        }
#endif

        // av_Xput computes Xput, i.e.:
        //    throughput for forward packets
        //    goodput for reverse packets
        double av_Xput;
        r_sum += seglen;
#ifdef MA_1_SECOND
        // for time-based MA, delta_t is constant
        av_Xput = r_sum * 8.0 / ma_window_size_;
#else
        double dtime = 0.0;
        if (r_oldest > 0)
            dtime = ts - r_pkt_times[r_oldest-1];
        if (dtime > 0.0) {
            av_Xput = r_sum * 8.0 / dtime;
        } else {
            av_Xput = 0.0;
        }
#endif

        // Add a data point only if our time window has advanced. Otherwise
        // update the most recent point. (We might want to show a warning
        // for out-of-order packets.)
        if (r_Xput_times.size() > 0 && ts <= r_Xput_times.last()) {
            r_Xputs[r_Xputs.size() - 1] = av_Xput;
        } else {
            r_Xputs.append(av_Xput);
            r_Xput_times.append(ts);
        }
    }
    base_graph_->setData(seg_rel_times, seg_lens);
    tput_graph_->setData(tput_times, tputs);
    goodput_graph_->setData(gput_times, gputs);
}

// rtt_selectively_ack_range:
//    "Helper" function for fillRoundTripTime
//    given an rtt_unack list, two pointers to a range of segments in the list,
//    and the [left,right) edges of a SACK block, selectively ACKs the range
//    from "begin" to "end" - possibly splitting one segment in the range
//    into two (and relinking the new segment in order after the first)
//
// Assumptions:
//    "begin must be non-NULL
//    "begin" must precede "end" (or "end" must be NULL)
//    [ there are minor optimizations that could be added if
//        the range from "begin" to "end" are in sequence number order.
//        (this function would preserve that as an invariant). ]
static struct rtt_unack *
rtt_selectively_ack_range(const std::function<void(const rtt_unack *, uint32_t)> &record,
                    struct rtt_unack **list,
                    struct rtt_unack *begin, struct rtt_unack *end,
                    unsigned int left, unsigned int right) {
    struct rtt_unack *cur, *next;
    // sanity check:
    if (tcp_seq_eq_or_after(left, right))
        return begin;
    // real work:
    for (cur = begin; cur != end; cur = next) {
        next = cur->next;
        // check #1: does [left,right) intersect current unack at all?
        //   (if not, we can just move on to the next unack)
        if (tcp_seq_eq_or_after(cur->seqno, right) ||
            tcp_seq_eq_or_after(left, cur->end_seqno)) {
            // no intersection - just skip this.
            continue;
        }
        // yes, we intersect!
        int left_end_acked = tcp_seq_eq_or_after(cur->seqno, left);
        int right_end_acked = tcp_seq_eq_or_after(right, cur->end_seqno);
        // check #2 - did we fully ack the current unack?
        //   (if so, we can delete it and move on)
        if (left_end_acked && right_end_acked) {
            // ACK the whole segment
            record(cur, cur->seqno);
            // in this case, we will delete current unack
            // [ update "begin" if necessary - we will return it to the
            //     caller to let them know we deleted it ]
            if (cur == begin)
                begin = next;
             rtt_delete_unack_from_list(list, cur);
             continue;
        }
        // check #3 - did we ACK the left-hand side of the current unack?
        //   (if so, we can just modify it and move on)
        if (left_end_acked) { // and right_end_not_acked
            // ACK the left end
            record(cur, cur->seqno);
            // in this case, "right" marks the start of remaining bytes
            cur->seqno = right;
            continue;
        }
        // check #4 - did we ACK the right-hand side of the current unack?
        //   (if so, we can just modify it and move on)
        if (right_end_acked) { // and left_end_not_acked
            // ACK the right end
            record(cur, left);
            // in this case, "left" is just beyond the remaining bytes
            cur->end_seqno = left;
            continue;
        }
        // at this point, we know:
        //   - the SACK block does intersect this unack, but
        //   - it does not intersect the left or right endpoints
        // Therefore, it must intersect the middle, so we must split the unack
        //   into left and right unacked segments:
        // ACK the SACK block
        record(cur, left);
        // then split cur into two unacked segments
        //   (linking the right-hand unack after the left)
        cur->next = rtt_get_new_unack(cur->time, right, cur->end_seqno - right);
        cur->next->frame = cur->frame;
        cur->next->next = next;
        cur->end_seqno = left;
    }
    return begin;
}

void TCPStreamDialog::fillRoundTripTime()
{
    QString dlg_title = tr("Round Trip Time") + streamDescription();
    setWindowTitle(dlg_title);
    title_->setText(dlg_title);

    QCustomPlot *sp = ui->streamPlot;
    bool bySeqNumber = ui->bySeqNumberCheckBox->isChecked();

    if (bySeqNumber) {
        sp->xAxis->setLabel(QObject::tr("Sequence Number"));
        setAxisUnits(sp->xAxis, FORMAT_SIZE_UNIT_BYTES);
    }
    sp->yAxis->setLabel(QObject::tr("Round Trip Time"));
    setAxisUnits(sp->yAxis, FORMAT_SIZE_UNIT_SECONDS);

    base_graph_->setName(QObject::tr("Round Trip Time"));
    base_graph_->setLineStyle(QCPGraph::lsLine);

    QVector<double> x_vals, rtt;
    uint32_t seq_base = 0;
    struct rtt_unack *unack_list = NULL, *u = NULL;
    for (struct segment *seg = graph_.segments; seg != NULL; seg = seg->next) {
        // XXX - Should this just use seq_offset_? Our comparisons are
        // wraparound now and should be fine without computing a base
        // (we're not doing anything to extend sequence numbers to handle
        // connections longer than 4 GiB), and that would let the user swap.
        // (We should make clicking the X axis swap seq_origin_zero_ if
        // bySeqNumber is checked.)
        if (compareHeaders(seg)) {
            seq_base = seg->th_seq;
            break;
        }
    }
    for (struct segment *seg = graph_.segments; seg != NULL; seg = seg->next) {
        /* sender traffic analysis */
        if (compareHeaders(seg)) {
            uint32_t seqno = seg->th_seq - seq_base;
            if (seg->th_seglen && !rtt_is_retrans(unack_list, seqno)) {
                double rt_val = nstime_to_sec(&seg->rel_ts);
                rt_val -= ts_offset_;
                u = rtt_get_new_unack(rt_val, seqno, seg->th_seglen);
                if (!u) {
                    // make sure to free list before returning!
                    rtt_destroy_unack_list(&unack_list);
                    return;
                }
                u->frame = seg->num;
                rtt_put_unack_on_list(&unack_list, u);
            }
            /* else: ignore redundant sequences (Keep-Alives, Spurious,..) */
        }
        /* receiver traffic analysis */
        else {
            uint32_t ack_no = seg->th_ack - seq_base;
            double rt_val = nstime_to_sec(&seg->rel_ts);
            rt_val -= ts_offset_;
            if (!(seg->th_flags & TH_ACK)) continue;
            const auto record = [&](const rtt_unack *sent, uint32_t seq) {
                const double elapsed = rt_val - sent->time;
                if (elapsed < 0) return;
                const double key = bySeqNumber ? seq : sent->time;
                x_vals.append(key);
                rtt.append(elapsed);
                rtt_samples_.append({key, elapsed, sent->frame, seg->num});
            };
            struct rtt_unack *v;

            for (u = unack_list; u; u = v) {
                // full or partial ack of seg by ack_no
                if (tcp_seq_after(ack_no, u->seqno)) {
                    // fully acked segment, but we're also acking a newer one on the next round
                    if (tcp_seq_after(ack_no, u->end_seqno)) {
                        /* breach RFC, take more RTT samples */
                        if( graph_.rtt_sampling & RTT_ALL) {

                            record(u, u->seqno);
                        }
                        v = u->next;
                        rtt_delete_unack_from_list(&unack_list, u);
                        // no need to compare SACK blocks for fully ACKed seg
                        continue;
                    }

                    // fully acked segment, currently the one being acked now
                    else if (tcp_seq_eq(ack_no, u->end_seqno)) {
                        if(!(graph_.rtt_sampling & RTT_KRN && (seg->ack_karn)) ) {
                            record(u, u->seqno);
                        }
                        /* else: ignore Karn ambiguous ACKs */

                        v = u->next;
                        rtt_delete_unack_from_list(&unack_list, u);
                        // no need to compare SACK blocks for fully ACKed seg
                        continue;
                    }

                    // partial ack of seg by ack_no
                    else {
                        if(!(graph_.rtt_sampling & RTT_KRN && (seg->ack_karn)) ) {
                            record(u, u->seqno);
                            // partial ack of GSO seg
                            u->seqno = ack_no;
                            // (keep going - still need to compare SACK blocks...)
                        }
                        /* else: ignore Karn ambiguous ACKs */
                    }
                }

                v = u->next;
                // selectively acking u more than once
                //   can shatter it into multiple intervals.
                //   If we link those back into the list between u and v,
                //   then each subsequent SACK selectively ACKs that range.
                if( graph_.rtt_sampling & RTT_SAK ) {
                    for (int i = 0; i < seg->num_sack_ranges; ++i) {
                        uint32_t left = seg->sack_left_edge[i] - seq_base;
                        uint32_t right = seg->sack_right_edge[i] - seq_base;
                        u = rtt_selectively_ack_range(record,
                                                      &unack_list, u, v,
                                                      left, right);
                        // if range is empty after selective ack, we can
                        //   skip the rest of the SACK blocks
                        if (u == v) break;
                    }
                }
            }
        }
    }
    // it's possible there's still unacked segs - so be sure to free list!
    rtt_destroy_unack_list(&unack_list);
    std::stable_sort(rtt_samples_.begin(), rtt_samples_.end(), [](auto &a, auto &b) { return a.key < b.key; });
    base_graph_->setData(x_vals, rtt);
}

void TCPStreamDialog::fillWindowScale()
{
    QString dlg_title = tr("Window Scaling") + streamDescription();
    setWindowTitle(dlg_title);
    title_->setText(dlg_title);

    QCustomPlot *sp = ui->streamPlot;
    // use base_graph_ to represent unacked window size
    //  (estimate of congestion window)
    base_graph_->setLineStyle(QCPGraph::lsStepLeft);
    // use rwin_graph_ here to show rwin window scale
    //  (derived from ACK packets)
    base_graph_->setVisible(ui->showBytesOutCheckBox->isChecked());
    rwin_graph_->setVisible(ui->showRcvWinCheckBox->isChecked());

    QVector<double> rel_time, win_size;
    QVector<double> cwnd_time, cwnd_size;
    QVector<double> room_time, room;
    std::optional<uint32_t> highest, ack, window;
    std::optional<double> pressure_start;
    double last_ts = 0;
    const bool details = ui->periodCheck->isChecked();
    for (auto *seg : std::as_const(timeline_)) {
        const double ts = nstime_to_sec(&seg->rel_ts) - ts_offset_;
        last_ts = ts;
        if (compareHeaders(seg)) {
            const uint32_t next = seg->th_rawseq + seg->th_seglen + ((seg->th_flags & TH_SYN) ? 1U : 0U);
            if (!highest || tcp_seq_after(next, *highest)) highest = next;
        } else if ((seg->th_flags & TH_ACK) && !(seg->th_flags & TH_RST)) {
            if (ack && tcp_seq_before(seg->th_rawack, *ack)) continue;
            ack = seg->th_rawack;
            if (!(seg->th_flags & TH_SYN)) {
                window = seg->th_win;
                rel_time.append(ts);
                win_size.append(*window);
            }
        }
        if (!ack || !highest) continue;
        const uint32_t flight = tcp_seq_after(*highest, *ack) ? *highest - *ack : 0;
        cwnd_time.append(ts);
        cwnd_size.append(flight);
        if (details && window) {
            room_time.append(ts);
            room.append(*window > flight ? *window - flight : 0U);
            const bool window_nearly_full = *window && uint64_t(flight) * 10 >= uint64_t(*window) * 9 && !(seg->th_flags & TH_RST);
            if (window_nearly_full && !pressure_start) pressure_start = ts;
            if (!window_nearly_full && pressure_start) {
                if (ts > *pressure_start)
                    periods_->ranges.append({*pressure_start, ts, StreamPeriods::WindowPressure, 0});
                pressure_start.reset();
            }
        }
    }
    if (pressure_start && last_ts > *pressure_start) periods_->ranges.append({*pressure_start, last_ts, StreamPeriods::WindowPressure, 0});
    periods_->setVisible(!periods_->ranges.isEmpty());
    headroom_->setData(room_time, room, true);
    headroom_->setVisible(details && !room.isEmpty());
    /* base_graph_ is the one that the tracer is on and allows selecting
     * segments. XXX - Is the congestion window more interesting to see
     * the exact value and select?
     *
     * We'll put the graphs on the same axis so they'll use the same scale.
     */
    base_graph_->setName(QObject::tr("Unacked (Outstanding) Bytes"));
    base_graph_->setData(cwnd_time, cwnd_size);
    rwin_graph_->setValueAxis(sp->yAxis);
    rwin_graph_->setData(rel_time, win_size);

    /* The left axis has the color and label for the unacked bytes,
     * and the right axis will have the color and label for the window size.
     */
    sp->yAxis->setLabel(QObject::tr("Unacked (Outstanding) Bytes"));
    sp->yAxis2->setLabel(QObject::tr("Window Size"));
    applyYAxis2Color();
    setAxisUnits(sp->yAxis2, FORMAT_SIZE_UNIT_BYTES);

    sp->yAxis2->setVisible(true);

    /* Keep the ticks on the two axes in sync. */
    connect(sp->yAxis, QOverload<const QCPRange&>::of(&QCPAxis::rangeChanged), sp->yAxis2, QOverload<const QCPRange&>::of(&QCPAxis::setRange));
}

QString TCPStreamDialog::streamDescription()
{
    QString description(tr(" for %1:%2 %3 %4:%5")
            .arg(address_to_qstring(&graph_.src_address))
            .arg(graph_.src_port)
            .arg(UTF8_RIGHTWARDS_ARROW)
            .arg(address_to_qstring(&graph_.dst_address))
            .arg(graph_.dst_port));
    return description;
}

bool TCPStreamDialog::compareHeaders(segment *seg)
{
    return (compare_headers(&graph_.src_address, &graph_.dst_address,
                         graph_.src_port, graph_.dst_port,
                         &seg->ip_src, &seg->ip_dst,
                         seg->th_sport, seg->th_dport,
                            COMPARE_CURR_DIR));
}

void TCPStreamDialog::toggleTracerStyle(bool force_default)
{
    if (!tracer_->visible() && !force_default) return;

    QPen sp_pen = ui->streamPlot->graph(0)->pen();
    QCPItemTracer::TracerStyle tstyle = QCPItemTracer::tsCrosshair;
    QPen tr_pen = QPen(tracer_->pen());
    QColor tr_color = sp_pen.color();

    if (force_default || tracer_->style() != QCPItemTracer::tsCircle) {
        tstyle = QCPItemTracer::tsCircle;
        tr_color.setAlphaF(1.0);
        tr_pen.setWidthF(1.5);
    } else {
        tr_color.setAlphaF(0.5);
        tr_pen.setWidthF(1.0);
    }

    tracer_->setStyle(tstyle);
    tr_pen.setColor(tr_color);
    tracer_->setPen(tr_pen);
    ui->streamPlot->replot();
}

QRectF TCPStreamDialog::getZoomRanges(QRect zoom_rect)
{
    QRectF zoom_ranges = QRectF();

    QCustomPlot *sp = ui->streamPlot;
    QRect zr = zoom_rect.normalized();

    if (zr.width() < min_zoom_pixels_ && zr.height() < min_zoom_pixels_) {
        return zoom_ranges;
    }

    QRect ar = sp->axisRect()->rect();
    if (ar.intersects(zr)) {
        QRect zsr = ar.intersected(zr);
        zoom_ranges.setX(sp->xAxis->range().lower
                         + sp->xAxis->range().size() * (zsr.left() - ar.left()) / ar.width());
        zoom_ranges.setWidth(sp->xAxis->range().size() * zsr.width() / ar.width());

        // QRects grow down
        zoom_ranges.setY(sp->yAxis->range().lower
                         + sp->yAxis->range().size() * (ar.bottom() - zsr.bottom()) / ar.height());
        zoom_ranges.setHeight(sp->yAxis->range().size() * zsr.height() / ar.height());
    }
    return zoom_ranges;
}

void TCPStreamDialog::showContextMenu(const QPoint& pos)
{
    if (ui->streamPlot->legend->visible() && ui->streamPlot->legend->selectTest(pos, false) >= 0) {
        // XXX - Should we check if the legend is visible before showing
        // its context menu instead of the main context menu?
        QMenu *menu = new QMenu(this);
        menu->setAttribute(Qt::WA_DeleteOnClose);
        menu->addAction(ui->actionLegend);
        menu->addSeparator();
        menu->addAction(tr("Move to top left"), this, &TCPStreamDialog::moveLegend)->setData((Qt::AlignTop|Qt::AlignLeft).toInt());
        menu->addAction(tr("Move to top center"), this, &TCPStreamDialog::moveLegend)->setData((Qt::AlignTop|Qt::AlignHCenter).toInt());
        menu->addAction(tr("Move to top right"), this, &TCPStreamDialog::moveLegend)->setData((Qt::AlignTop|Qt::AlignRight).toInt());
        menu->addAction(tr("Move to bottom left"), this, &TCPStreamDialog::moveLegend)->setData((Qt::AlignBottom|Qt::AlignLeft).toInt());
        menu->addAction(tr("Move to bottom center"), this, &TCPStreamDialog::moveLegend)->setData((Qt::AlignBottom|Qt::AlignHCenter).toInt());
        menu->addAction(tr("Move to bottom right"), this, &TCPStreamDialog::moveLegend)->setData((Qt::AlignBottom|Qt::AlignRight).toInt());
        menu->popup(ui->streamPlot->mapToGlobal(pos));
    } else {
        auto *sp = ui->streamPlot;
        const bool inside = sp->axisRect()->rect().contains(pos);
        context_time_ = sp->xAxis->pixelToCoord(pos.x()) + ts_offset_;
        cursor_a_action_->setEnabled(inside && hasTimeAxis());
        cursor_b_action_->setEnabled(inside && hasTimeAxis());
        clear_cursors_action_->setEnabled(cursor_times_[0] || cursor_times_[1]);
        if (graph_.type == GRAPH_TSEQ_TCPTRACE)
            pickTracePacket(pos, false);
        original_action_->setVisible(graph_.type == GRAPH_TSEQ_TCPTRACE && original_frame_ && !file_closed_);
        window_first_action_->setVisible(graph_.type == GRAPH_TSEQ_TCPTRACE && window_first_frame_ && !file_closed_);
        window_last_action_->setVisible(graph_.type == GRAPH_TSEQ_TCPTRACE && window_last_frame_ && !file_closed_);
        if (graph_.type == GRAPH_RTT) pickRttSample(pos);
        data_action_->setData(packet_num_);
        ack_action_->setData(selected_ack_);
        data_action_->setVisible(graph_.type == GRAPH_RTT && packet_num_ && !file_closed_);
        ack_action_->setVisible(graph_.type == GRAPH_RTT && selected_ack_ && !file_closed_);
        ctx_menu_.popup(sp->mapToGlobal(pos));
    }
}

void TCPStreamDialog::graphClicked(QMouseEvent *event)
{
    QCustomPlot *sp = ui->streamPlot;

    switch (event->button()) {
    case Qt::LeftButton:
        if (mouse_drags_) {
            if (sp->axisRect()->rect().contains(event->pos())) {
                sp->setCursor(QCursor(Qt::ClosedHandCursor));
            }
            if (graph_.type == GRAPH_TSEQ_TCPTRACE)
                pickTracePacket(event->pos(), true);
            if (graph_.type == GRAPH_RTT) pickRttSample(event->pos(), true);
            on_actionGoToPacket_triggered();
        } else {
            if (!rubber_band_) {
                rubber_band_ = new QRubberBand(QRubberBand::Rectangle, sp);
            }
            rb_origin_ = event->pos();
            rubber_band_->setGeometry(QRect(rb_origin_, QSize()));
            rubber_band_->show();
        }
        break;
    default:
        if (mouse_drags_) {
            sp->setCursor(QCursor(Qt::OpenHandCursor));
        }
    }

    // mouse press on graph should reset focus to graph
    sp->setFocus();
}

void TCPStreamDialog::axisClicked(QCPAxis *axis, QCPAxis::SelectablePart, QMouseEvent *)
{
    QCustomPlot *sp = ui->streamPlot;

    if (axis == sp->xAxis) {
        switch (graph_.type) {
        case GRAPH_THROUGHPUT:
        case GRAPH_TSEQ_STEVENS:
        case GRAPH_TSEQ_TCPTRACE:
        case GRAPH_WSCALE:
        case GRAPH_RTT:
            ts_origin_conn_ = ts_origin_conn_ ? false : true;
            fillGraph();
            break;
        default:
            break;
        }
    } else if (axis == sp->yAxis) {
        switch (graph_.type) {
        case GRAPH_TSEQ_STEVENS:
        case GRAPH_TSEQ_TCPTRACE:
            seq_origin_zero_ = seq_origin_zero_ ? false : true;
            fillGraph();
            break;
        default:
            break;
        }
    }
}

// Setting mouseTracking on our streamPlot may not be as reliable
// as we need. If it's not we might want to poll the mouse position
// using a QTimer instead.
void TCPStreamDialog::mouseMoved(QMouseEvent *event)
{
    QCustomPlot *sp = ui->streamPlot;
    Qt::CursorShape shape = Qt::ArrowCursor;
    if (event) {
        if (event->buttons().testFlag(Qt::LeftButton)) {
            if (mouse_drags_) {
                /// XXX - We might not actually be dragging. QCustomPlot
                /// iRangeDrag stops dragging when a button other than
                /// leftButton is released (even if leftButton is still
                /// held down.)
                shape = Qt::ClosedHandCursor;
            } else {
                shape = Qt::CrossCursor;
            }
        } else {
            if (sp->axisRect()->rect().contains(event->pos())) {
                if (mouse_drags_) {
                    shape = Qt::OpenHandCursor;
                } else {
                    shape = Qt::CrossCursor;
                }
            }
        }
    }
    sp->setCursor(QCursor(shape));

    if (graph_.type == GRAPH_TSEQ_TCPTRACE && mouse_drags_) {
        pickTracePacket(event ? event->pos() : QPoint(-1, -1), false);
        return;
    }
    if (graph_.type == GRAPH_RTT && mouse_drags_) {
        pickRttSample(event ? event->pos() : QPoint(-1, -1));
        return;
    }
    if (ui->measureRadio->isChecked()) {
        if (event && rubber_band_ && rubber_band_->isVisible()) {
            const QRect bounds = sp->axisRect()->rect();
            rubber_band_->setGeometry(QRect(QPoint(rb_origin_.x(), bounds.top()), QPoint(event->pos().x(), bounds.bottom())).normalized().intersected(bounds));
        }
        ui->hintLabel->setText(tr("Drag across time, or press Enter to measure the visible range."));
        return;
    }
    QString hint = "<small><i>";
    if (mouse_drags_) {
        double tr_key = tracer_->position->key();
        struct segment *packet_seg = NULL;
        packet_num_ = 0;

        // XXX If we have multiple packets with the same timestamp tr_key
        // may not return the packet we want. It might be possible to fudge
        // unique keys using nextafter().
        if (event && tracer_->graph() && tracer_->position->axisRect()->rect().contains(event->pos())) {
            switch (graph_.type) {
            case GRAPH_TSEQ_STEVENS:
            case GRAPH_THROUGHPUT:
            case GRAPH_WSCALE:
                packet_seg = time_stamp_map_.value(tr_key, NULL);
                break;
            default:
                break;
            }
        }

        if (!packet_seg) {
            tracer_->setVisible(false);
            hint += "Hover over the graph for details. " + stream_desc_ + "</i></small>";
            ui->hintLabel->setText(hint);
            if (event && periods_->visible()) {
                const auto desc = periods_->description(sp->xAxis->pixelToCoord(event->pos().x()));
                if (!desc.isEmpty()) ui->hintLabel->setText(desc);
            }
            ui->streamPlot->replot(QCustomPlot::rpQueuedReplot);
            return;
        }

        tracer_->setVisible(true);
        packet_num_ = packet_seg->num;
        // XXX - We should probably change the sequence number displayed by
        // seq_offset_ but in that case we should also store a base sequence
        // number for the other direction so the th_ack can also be adjusted
        // to a relative sequence number.
        hint += tr("%1 %2 (%3s len %4 seq %5 ack %6 win %7)")
                .arg((!file_closed_ && cap_file_.isValid()) ? tr("Click to select packet") : tr("Packet"))
                .arg(packet_num_)
                .arg(QString::number(nstime_to_sec(&packet_seg->rel_ts), 'g', 4))
                .arg(packet_seg->th_seglen)
                .arg(packet_seg->th_seq) // - seq_offset_)
                .arg(packet_seg->th_ack)
                .arg(packet_seg->th_win);
        tracer_->setGraphKey(ui->streamPlot->xAxis->pixelToCoord(event->pos().x()));
        sp->replot(QCustomPlot::rpQueuedReplot);
    } else {
        if (rubber_band_ && rubber_band_->isVisible() && event) {
            rubber_band_->setGeometry(QRect(rb_origin_, event->pos()).normalized());
            QRectF zoom_ranges = getZoomRanges(QRect(rb_origin_, event->pos()));
            if (zoom_ranges.width() > 0.0 && zoom_ranges.height() > 0.0) {
                hint += tr("Release to zoom, x = %1 to %2, y = %3 to %4")
                        .arg(zoom_ranges.x())
                        .arg(zoom_ranges.x() + zoom_ranges.width())
                        .arg(zoom_ranges.y())
                        .arg(zoom_ranges.y() + zoom_ranges.height());
            } else {
                hint += tr("Unable to select range.");
            }
        } else {
            hint += tr("Drag a rectangle to zoom.");
        }
    }
    hint += " " + stream_desc_ + "</i></small>";
    ui->hintLabel->setText(hint);
    if (event && periods_->visible()) {
        const auto desc = periods_->description(sp->xAxis->pixelToCoord(event->pos().x()));
        if (!desc.isEmpty()) ui->hintLabel->setText(desc);
    }
}

void TCPStreamDialog::mouseReleased(QMouseEvent *event)
{
    if (rubber_band_ && rubber_band_->isVisible() && event->button() == Qt::LeftButton) {
        rubber_band_->hide();
        if (ui->measureRadio->isChecked()) {
            auto *plot = ui->streamPlot;
            const QRect bounds = plot->axisRect()->rect();
            if (bounds.contains(rb_origin_) && std::abs(event->pos().x() - rb_origin_.x()) >= QApplication::startDragDistance()) {
                cursor_times_[0] = ts_offset_ + plot->xAxis->pixelToCoord(rb_origin_.x());
                cursor_times_[1] = ts_offset_ + plot->xAxis->pixelToCoord(std::clamp(event->pos().x(), bounds.left(), bounds.right()));
                updateCursors();
                plot->replot();
                ui->dragRadioButton->setChecked(true);
            }
            return;
        }
        if (!mouse_drags_) {
            QRectF zoom_ranges = getZoomRanges(QRect(rb_origin_, event->pos()));
            if (zoom_ranges.width() > 0.0 && zoom_ranges.height() > 0.0) {
                QCustomPlot *sp = ui->streamPlot;
                sp->xAxis->setRangeLower(zoom_ranges.x());
                sp->xAxis->setRangeUpper(zoom_ranges.x() + zoom_ranges.width());
                sp->yAxis->setRangeLower(zoom_ranges.y());
                sp->yAxis->setRangeUpper(zoom_ranges.y() + zoom_ranges.height());
                sp->replot();
            }
        }
    } else if (ui->streamPlot->cursor().shape() == Qt::ClosedHandCursor) {
        /// XXX - QCustomPlot iRangeDrag stops dragging when a button other
        /// than leftButton is released (even if leftButton is still held
        /// down), so change our icon.
        ui->streamPlot->setCursor(QCursor(Qt::OpenHandCursor));
    }
}

void TCPStreamDialog::transformYRange(const QCPRange &y_range1)
{
    if (y_axis_xfrm_.isIdentity()) return;

    QCustomPlot *sp = ui->streamPlot;
    QLineF yp1 = QLineF(1.0, y_range1.lower, 1.0, y_range1.upper);
    QLineF yp2 = y_axis_xfrm_.map(yp1);

    sp->yAxis2->setRangeUpper(yp2.y2());
    sp->yAxis2->setRangeLower(yp2.y1());
}

// XXX - We have similar code in io_graph_dialog and packet_diagram. Should this be a common routine?
void TCPStreamDialog::on_buttonBox_accepted()
{
    QString file_name;
    QDir path(mainApp->openDialogInitialDir());
    QString pdf_filter = tr("Portable Document Format (*.pdf)");
    QString png_filter = tr("Portable Network Graphics (*.png)");
    QString bmp_filter = tr("Windows Bitmap (*.bmp)");
    // Gaze upon my beautiful graph with lossy artifacts!
    QString jpeg_filter = tr("JPEG File Interchange Format (*.jpeg *.jpg)");
    QString filter = QStringLiteral("%1;;%2;;%3;;%4").arg(
        pdf_filter,
        png_filter,
        bmp_filter,
        jpeg_filter
    );
    QString extension = png_filter;

    file_name = WiresharkFileDialog::getSaveFileName(this, mainApp->windowTitleString(tr("Save Graph As…")),
                                             path.canonicalPath(), filter, &extension);

    if (file_name.length() > 0) {
        bool save_ok = false;
        if (extension.compare(pdf_filter) == 0) {
            save_ok = ui->streamPlot->savePdf(file_name);
        } else if (extension.compare(png_filter) == 0) {
            save_ok = ui->streamPlot->savePng(file_name);
        } else if (extension.compare(bmp_filter) == 0) {
            save_ok = ui->streamPlot->saveBmp(file_name);
        } else if (extension.compare(jpeg_filter) == 0) {
            save_ok = ui->streamPlot->saveJpg(file_name);
        }
        // else error dialog?
        if (save_ok) {
            mainApp->setLastOpenDirFromFilename(file_name);
        }
    }
}

void TCPStreamDialog::on_graphTypeComboBox_currentIndexChanged(int index)
{
    if (index < 0) return;
    graph_.type = static_cast<tcp_graph_type>(ui->graphTypeComboBox->itemData(index).toInt());
    showWidgetsForGraphType();

    changeGraphAxes();
}

void TCPStreamDialog::on_resetButton_clicked()
{
    resetAxes();
}

void TCPStreamDialog::updateGraph()
{
    graph_updater_.doUpdate(get_stream_count_);
}

void TCPStreamDialog::on_streamNumberSpinBox_valueChanged(int new_stream)
{
    if (new_stream >= 0 && new_stream < int(get_stream_count_())) {
        graph_updater_.triggerUpdate(1000, /*reset_axes =*/true);
    }
}

void TCPStreamDialog::on_streamNumberSpinBox_editingFinished()
{
    updateGraph();
}

void TCPStreamDialog::on_maWindowSizeSpinBox_valueChanged(double new_ma_size)
{
    if (new_ma_size > 0.0) {
        ma_window_size_ = new_ma_size;
        graph_updater_.triggerUpdate(1000, /*reset_axes =*/false);

        /* update the recent kv */
        recent.gui_tsgd_ma_window_size = new_ma_size;
    }
}

void TCPStreamDialog::on_maWindowSizeSpinBox_editingFinished()
{
    updateGraph();
}

void TCPStreamDialog::on_selectSACKsCheckBox_stateChanged(int /* state */)
{
    fillGraph(/*reset_axes=*/false, /*set_focus=*/false);
}

void TCPStreamDialog::on_otherDirectionButton_clicked()
{
    on_actionSwitchDirection_triggered();
}

void TCPStreamDialog::on_dragRadioButton_toggled(bool checked)
{
    if (checked) {
        mouse_drags_ = true;
        if (graph_.type == GRAPH_RTT && tracer_)
            pickRttSample(QPoint(-1, -1));
        else
            ui->hintLabel->setText(tr("Drag to pan. Hover over the graph for details."));
        if (rubber_band_ && rubber_band_->isVisible())
            rubber_band_->hide();
        ui->streamPlot->setInteractions(
                    QCP::iRangeDrag |
                    QCP::iRangeZoom
                    );
    }
}

void TCPStreamDialog::on_zoomRadioButton_toggled(bool checked)
{
    if (checked) {
        ui->hintLabel->setText(tr("Drag a rectangle to zoom."));
        mouse_drags_ = false;
        ui->streamPlot->setInteractions(QCP::Interactions());
    }
}

void TCPStreamDialog::on_samplingMethodComboBox_currentIndexChanged(int index)
{
    if (index < 0) return;

    // reset flags
    graph_.rtt_sampling = 0;

    switch (index) {
    case 0:
    default:
        graph_.rtt_sampling |= RTT_ALL;
        break;
    case 1:
        graph_.rtt_sampling |= RTT_ALL;
        graph_.rtt_sampling |= RTT_SAK;
        break;
    case 2:
        graph_.rtt_sampling |= RTT_RTT;
        break;
    case 3:
        graph_.rtt_sampling |= RTT_KRN;
        break;
    }

    fillGraph(/*reset_axes=*/true, /*set_focus=*/false);
}

void TCPStreamDialog::on_bySeqNumberCheckBox_stateChanged(int /* state */)
{
    showWidgetsForGraphType();
    changeGraphAxes();
}

void TCPStreamDialog::on_showSegLengthCheckBox_stateChanged(int state)
{
    bool visible = (state != 0);
    if (graph_.type == GRAPH_THROUGHPUT && base_graph_ != NULL) {
        base_graph_->setVisible(visible);
        tracer_->setGraph(visible ? base_graph_ : NULL);
        ui->streamPlot->replot();
    }
}

void TCPStreamDialog::on_showThroughputCheckBox_stateChanged(int state)
{
    bool visible = (state != 0);
    if (graph_.type == GRAPH_THROUGHPUT && tput_graph_ != NULL) {
        tput_graph_->setVisible(visible);
        ui->streamPlot->replot();
    }

    /* update the recent kv */
    recent.gui_tsgd_throughput_show = ui->showThroughputCheckBox->isChecked();
}

void TCPStreamDialog::on_showGoodputCheckBox_stateChanged(int state)
{
    bool visible = (state != 0);
    if (graph_.type == GRAPH_THROUGHPUT && goodput_graph_ != NULL) {
        goodput_graph_->setVisible(visible);
        ui->streamPlot->replot();
    }

    /* update the recent kv */
    recent.gui_tsgd_goodput_show = ui->showGoodputCheckBox->isChecked();
}

void TCPStreamDialog::on_showRcvWinCheckBox_stateChanged(int state)
{
    bool visible = (state != 0);
    if (graph_.type == GRAPH_WSCALE && rwin_graph_ != NULL) {
        rwin_graph_->setVisible(visible);
        ui->streamPlot->replot();
    }
}

void TCPStreamDialog::on_showBytesOutCheckBox_stateChanged(int state)
{
    bool visible = (state != 0);
    if (graph_.type == GRAPH_WSCALE && base_graph_ != NULL) {
        base_graph_->setVisible(visible);
        tracer_->setGraph(visible ? base_graph_ : NULL);
        ui->streamPlot->replot();
    }
}

void TCPStreamDialog::on_actionZoomIn_triggered()
{
    zoomAxes(true);
}

void TCPStreamDialog::on_actionZoomInX_triggered()
{
    zoomXAxis(true);
}

void TCPStreamDialog::on_actionZoomInY_triggered()
{
    zoomYAxis(true);
}

void TCPStreamDialog::on_actionZoomOut_triggered()
{
    zoomAxes(false);
}

void TCPStreamDialog::on_actionZoomOutX_triggered()
{
    zoomXAxis(false);
}

void TCPStreamDialog::on_actionZoomOutY_triggered()
{
    zoomYAxis(false);
}

void TCPStreamDialog::on_actionReset_triggered()
{
    on_resetButton_clicked();
}

void TCPStreamDialog::on_actionMoveRight10_triggered()
{
    panAxes(10, 0);
}

void TCPStreamDialog::on_actionMoveLeft10_triggered()
{
    panAxes(-10, 0);
}

void TCPStreamDialog::on_actionMoveUp10_triggered()
{
    panAxes(0, 10);
}

void TCPStreamDialog::on_actionMoveDown10_triggered()
{
    panAxes(0, -10);
}

void TCPStreamDialog::on_actionMoveRight1_triggered()
{
    panAxes(1, 0);
}

void TCPStreamDialog::on_actionMoveLeft1_triggered()
{
    panAxes(-1, 0);
}

void TCPStreamDialog::on_actionMoveUp1_triggered()
{
    panAxes(0, 1);
}

void TCPStreamDialog::on_actionMoveDown1_triggered()
{
    panAxes(0, -1);
}

void TCPStreamDialog::on_actionNextStream_triggered()
{
    if (int(graph_.stream) < int(get_stream_count_()) - 1) {
        ui->streamNumberSpinBox->setValue(graph_.stream + 1);
        updateGraph();
    }
}

void TCPStreamDialog::on_actionPreviousStream_triggered()
{
    if (graph_.stream > 0) {
        ui->streamNumberSpinBox->setValue(graph_.stream - 1);
        updateGraph();
    }
}

void TCPStreamDialog::on_actionSwitchDirection_triggered()
{
    address tmp_addr;
    uint16_t tmp_port;

    copy_address(&tmp_addr, &graph_.src_address);
    tmp_port = graph_.src_port;
    free_address(&graph_.src_address);
    copy_address(&graph_.src_address, &graph_.dst_address);
    graph_.src_port = graph_.dst_port;
    free_address(&graph_.dst_address);
    copy_address(&graph_.dst_address, &tmp_addr);
    graph_.dst_port = tmp_port;
    free_address(&tmp_addr);

    fillGraph(/*reset_axes=*/true, /*set_focus=*/false);
}

void TCPStreamDialog::on_actionGoToPacket_triggered()
{
    if (tracer_->visible() && !file_closed_ && cap_file_.isValid() && packet_num_ > 0) {
        emit goToPacket(packet_num_);
    }
}

void TCPStreamDialog::on_actionDragZoom_triggered()
{
    if (mouse_drags_) {
        ui->zoomRadioButton->toggle();
    } else {
        ui->dragRadioButton->toggle();
    }
}

void TCPStreamDialog::on_actionToggleSequenceNumbers_triggered()
{
    seq_origin_zero_ = seq_origin_zero_ ? false : true;
    fillGraph();
}

void TCPStreamDialog::on_actionToggleTimeOrigin_triggered()
{
    ts_origin_conn_ = ts_origin_conn_ ? false : true;
    fillGraph();
}

void TCPStreamDialog::toggleUnits()
{
    si_units_ = !si_units_;
    fillGraph(/*reset_axes=*/false, /*set_focus=*/false);
}

void TCPStreamDialog::on_actionRoundTripTime_triggered()
{
    ui->graphTypeComboBox->setCurrentIndex(ui->graphTypeComboBox->findData(GRAPH_RTT));
}

void TCPStreamDialog::on_actionThroughput_triggered()
{
    ui->graphTypeComboBox->setCurrentIndex(ui->graphTypeComboBox->findData(GRAPH_THROUGHPUT));
}

void TCPStreamDialog::on_actionStevens_triggered()
{
    ui->graphTypeComboBox->setCurrentIndex(ui->graphTypeComboBox->findData(GRAPH_TSEQ_STEVENS));
}

void TCPStreamDialog::on_actionTcptrace_triggered()
{
    ui->graphTypeComboBox->setCurrentIndex(ui->graphTypeComboBox->findData(GRAPH_TSEQ_TCPTRACE));
}

void TCPStreamDialog::on_actionWindowScaling_triggered()
{
    ui->graphTypeComboBox->setCurrentIndex(ui->graphTypeComboBox->findData(GRAPH_WSCALE));
}

void TCPStreamDialog::GraphUpdater::triggerUpdate(int timeout, bool reset_axes)
{
    if (!hasPendingUpdate()) {
        graph_update_timer_ = new QTimer(dialog_);
        graph_update_timer_->setSingleShot(true);
        dialog_->connect(graph_update_timer_, SIGNAL(timeout()), dialog_, SLOT(updateGraph()));
    }
    reset_axes_ = (reset_axes_ || reset_axes);
    graph_update_timer_->start(timeout);
}

void TCPStreamDialog::GraphUpdater::clearPendingUpdate()
{
    if (hasPendingUpdate()) {
        if (graph_update_timer_->isActive())
            graph_update_timer_->stop();
        delete graph_update_timer_;
        graph_update_timer_ = NULL;
        reset_axes_ = false;
    }
}

void TCPStreamDialog::GraphUpdater::doUpdate(follow_stream_count_func get_count)
{
    if (hasPendingUpdate()) {
        bool reset_axes = reset_axes_;
        clearPendingUpdate();
        // if the stream has changed, update the data here
        // XXX - Unhandled edge case - if live capturing, arguably retapping
        // is correct even if the stream has not changed.
        int new_stream = dialog_->ui->streamNumberSpinBox->value();
        if ((int(dialog_->graph_.stream) != new_stream) &&
            (new_stream >= 0 && new_stream < int(get_count()))) {
            dialog_->graph_.stream = new_stream;
            dialog_->findStream();
            // findStream() will retap and fill the graph when it finishes.
        } else {
            dialog_->fillGraph(reset_axes, /*set_focus =*/false);
        }
    }
}

void TCPStreamDialog::on_buttonBox_helpRequested()
{
    mainApp->helpTopicAction(HELP_STATS_TCP_STREAM_GRAPHS_DIALOG);
}

