/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "http_waterfall_dialog.h"
#include "utils/packet_batch_reader.h"

#include <QComboBox>
#include <QDialogButtonBox>
#include <QElapsedTimer>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPushButton>
#include <QSortFilterProxyModel>
#include <QSpinBox>
#include <QStyledItemDelegate>
#include <QTableView>
#include <QVBoxLayout>
#include <algorithm>

using HttpWaterfall::Request;
namespace {
enum Column { Frame, Stream, Method, Host, Path, Status, Response, Length, Elapsed, Timeline, Columns };
enum Mode { All, Slow, Errors, Unanswered };
enum Role { SortRole = Qt::UserRole, StartRole, ResponseRole, EndRole, ErrorRole, SlowRole };

bool isError(const Request &r) { return r.reset || r.status >= 400; }

class WaterfallDelegate : public QStyledItemDelegate
{
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter *p, const QStyleOptionViewItem &option, const QModelIndex &index) const override
    {
        QStyledItemDelegate::paint(p, option, index);
        auto start = index.data(StartRole);
        if (!start.isValid()) return;
        p->save();
        p->setClipRect(option.rect);
        const auto area = option.rect.adjusted(4, 0, -4, 0);
        const int center = area.center().y();
        const auto pos = [&](int role) { return area.left() + qRound(index.data(role).toDouble() * area.width()); };
        const bool selected = option.state & QStyle::State_Selected;
        QColor grid = option.palette.text().color();
        grid.setAlpha(30);
        for (int i = 1; i < 4; ++i)
            p->fillRect(area.left() + i * area.width() / 4, area.top(), 1, area.height(), grid);
        const auto ink = selected ? option.palette.highlightedText().color() :
                         index.data(ErrorRole).toBool() ? QColor(204, 70, 58) :
                         index.data(SlowRole).toBool() ? QColor(200, 126, 22) : option.palette.link().color();
        const int x = pos(StartRole);
        p->setPen(Qt::NoPen);
        p->setBrush(ink);
        if (index.data(ResponseRole).isValid()) {
            const int y = pos(ResponseRole);
            p->drawRoundedRect(QRectF(x, center - 4, std::max(2, y - x), 8), 2, 2);
            if (index.data(EndRole).isValid() && pos(EndRole) > y) {
                QColor tail = ink;
                tail.setAlpha(115);
                p->fillRect(y, center - 4, pos(EndRole) - y, 8, tail);
            }
        } else {
            p->setPen(QPen(ink, 1.5));
            p->setBrush(Qt::NoBrush);
            p->drawEllipse(QPoint(x, center), 3, 3);
        }
        p->restore();
    }
};
}

class HttpRequestModel : public QAbstractTableModel
{
public:
    using QAbstractTableModel::QAbstractTableModel;
    HttpWaterfall::Analyzer analyzer;
    int threshold = 500;
    int rowCount(const QModelIndex &parent = {}) const override { return parent.isValid() ? 0 : published_; }
    int columnCount(const QModelIndex &parent = {}) const override { return parent.isValid() ? 0 : Columns; }
    void clear()
    {
        beginResetModel();
        published_ = 0;
        analyzer = HttpWaterfall::Analyzer();
        endResetModel();
    }
    void publish()
    {
        const int count = static_cast<int>(analyzer.requests().size());
        const int previous = published_;
        if (count > published_) {
            beginInsertRows({}, published_, count - 1);
            published_ = count;
            endInsertRows();
        }
        if (analyzer.firstChanged() < previous)
            emit dataChanged(index(analyzer.firstChanged(), Status), index(previous - 1, Timeline));
        if (analyzer.firstChanged() < count) emit headerDataChanged(Qt::Horizontal, Timeline, Timeline);
        analyzer.markPublished();
    }
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override
    {
        if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
        if (section == Timeline && published_)
            return HttpWaterfallDialog::tr("Waterfall · 0 – %1 ms")
                    .arg(double(analyzer.lastNs() - analyzer.firstNs()) / 1e6, 0, 'f', 2);
        const QStringList labels = {HttpWaterfallDialog::tr("Request"), HttpWaterfallDialog::tr("Stream"),
            HttpWaterfallDialog::tr("Method"), HttpWaterfallDialog::tr("Host"), HttpWaterfallDialog::tr("Path"),
            HttpWaterfallDialog::tr("Status"), HttpWaterfallDialog::tr("Response"), QStringLiteral("Content-Length"),
            HttpWaterfallDialog::tr("Interval (ms)"), HttpWaterfallDialog::tr("Waterfall")};
        return labels.value(section);
    }
    QVariant data(const QModelIndex &idx, int role) const override
    {
        if (!idx.isValid() || idx.row() >= published_) return {};
        const auto &r = analyzer.requests().at(idx.row());
        const auto elapsed = r.elapsed();
        const bool slow = elapsed && *elapsed >= qint64(threshold) * 1000000;
        if (role == ErrorRole) return isError(r);
        if (role == SlowRole) return slow;
        if (role == Qt::ForegroundRole && idx.column() != Timeline) {
            if (idx.column() == Status && isError(r)) return QColor(204, 70, 58);
            if (idx.column() == Elapsed && slow) return QColor(196, 119, 16);
        }
        if (role == Qt::ToolTipRole) {
            if (idx.column() == Host) return r.host;
            if (idx.column() == Path) return r.path;
            if (idx.column() == Timeline && r.startNs) {
                const auto ms = [this](std::optional<qint64> time) {
                    return time ? QString::number(double(*time - analyzer.firstNs()) / 1e6, 'f', 3) : QStringLiteral("—");
                };
                return HttpWaterfallDialog::tr("Request %1 ms · Response %2 ms · End %3 ms")
                        .arg(ms(r.startNs), ms(r.responseNs), ms(r.endNs));
            }
            if (r.reset) return HttpWaterfallDialog::tr("Reset in frame %1").arg(r.reset);
            if (r.response && !elapsed) return HttpWaterfallDialog::tr("Missing or out-of-order timestamps");
            if (r.end) return HttpWaterfallDialog::tr("HTTP/2 response ended in frame %1").arg(r.end);
            return {};
        }
        if (role >= StartRole && role <= EndRole) {
            const auto point = role == StartRole ? r.startNs : role == ResponseRole ? r.responseNs : r.endNs;
            if (!point || (role != StartRole && !elapsed) ||
                    (role == EndRole && *point < *r.responseNs)) return {};
            return double(*point - analyzer.firstNs()) / std::max<qint64>(1, analyzer.lastNs() - analyzer.firstNs());
        }
        const bool sort = role == SortRole;
        if (!sort && role != Qt::DisplayRole) return {};
        switch (idx.column()) {
        case Frame: return r.frame;
        case Stream:
            if (sort) return (quint64(r.tcp) << 32) | r.stream;
            return r.stream ? QStringLiteral("H2 %1/%2").arg(r.tcp).arg(r.stream)
                                    : QStringLiteral("H1 %1").arg(r.tcp);
        case Method: return r.method;
        case Host: return r.host;
        case Path: return r.path;
        case Status:
            if (sort) return r.reset ? -1 : r.status;
            if (r.reset) return r.status ? QStringLiteral("%1 / RST").arg(r.status) : QStringLiteral("RST");
            return r.status ? QString::number(r.status) : HttpWaterfallDialog::tr("No response seen");
        case Response: if (r.response) return r.response; break;
        case Length: if (r.contentLength) return *r.contentLength; break;
        case Elapsed:
            if (elapsed) {
                if (sort) return *elapsed;
                return QString::number(double(*elapsed) / 1000000, 'f', 3);
            }
            break;
        case Timeline: if (sort && r.startNs) return *r.startNs; return {};
        }
        return sort ? QVariant() : QVariant(QStringLiteral("—"));
    }
private:
    int published_ = 0;
};

class HttpRequestProxy : public QSortFilterProxyModel
{
public:
    explicit HttpRequestProxy(HttpRequestModel *model, QObject *parent) :
        QSortFilterProxyModel(parent), model_(model)
    {
        setSourceModel(model);
        setSortRole(SortRole);
    }
    void filter(int mode, const QString &text, int threshold)
    {
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
        beginFilterChange();
#endif
        mode_ = mode;
        text_ = text.trimmed();
        model_->threshold = threshold;
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
        endFilterChange(QSortFilterProxyModel::Direction::Rows);
#else
        invalidateFilter();
#endif
    }
protected:
    bool filterAcceptsRow(int row, const QModelIndex &) const override
    {
        const auto &r = model_->analyzer.requests().at(row);
        if (mode_ == Slow && r.elapsed().value_or(-1) < qint64(model_->threshold) * 1000000) return false;
        if (mode_ == Errors && !isError(r)) return false;
        if (mode_ == Unanswered && (r.response || r.reset)) return false;
        return text_.isEmpty() || r.host.contains(text_, Qt::CaseInsensitive) ||
               r.path.contains(text_, Qt::CaseInsensitive) || r.method.contains(text_, Qt::CaseInsensitive) ||
               (r.status && QString::number(r.status).contains(text_));
    }
private:
    HttpRequestModel *model_;
    int mode_ = All;
    QString text_;
};

HttpWaterfallDialog::HttpWaterfallDialog(QWidget &parent, CaptureFile &capture) :
    GeometryStateDialog(&parent, Qt::Window), capture_(capture),
    model_(new HttpRequestModel(this)), proxy_(new HttpRequestProxy(model_, this)), table_(new QTableView(this))
{
    setAttribute(Qt::WA_DeleteOnClose);
    setObjectName("httpWaterfallDialog");
    setWindowTitle(tr("HTTP Request Waterfall — %1").arg(capture.fileTitle()));
    loadGeometry(1280, 640, "HttpWaterfall");
    auto *layout = new QVBoxLayout(this);
    auto *tools = new QHBoxLayout;
    auto *search = new QLineEdit(this);
    search->setObjectName("waterfallSearch");
    search->setPlaceholderText(tr("Find a host, path, method or status code"));
    search->setClearButtonEnabled(true);
    auto *mode = new QComboBox(this);
    mode->setObjectName("waterfallMode");
    mode->addItems({tr("All requests"), tr("Slow requests"), tr("4xx, 5xx and resets"), tr("No response seen")});
    auto *threshold = new QSpinBox(this);
    threshold->setRange(1, 3600000);
    threshold->setSuffix(tr(" ms"));
    threshold->setValue(model_->threshold);
    tools->addWidget(search, 1);
    tools->addWidget(mode);
    tools->addWidget(new QLabel(tr("Slow at or above"), this));
    tools->addWidget(threshold);
    layout->addLayout(tools);

    table_->setObjectName("waterfallTable");
    table_->setModel(proxy_);
    table_->setItemDelegateForColumn(Timeline, new WaterfallDelegate(table_));
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setAlternatingRowColors(true);
    table_->setShowGrid(false);
    table_->verticalHeader()->hide();
    table_->verticalHeader()->setDefaultSectionSize(fontMetrics().height() + 10);
    table_->horizontalHeader()->setStretchLastSection(true);
    const int widths[] = {74, 78, 72, 138, 168, 115, 81, 118, 105, 240};
    for (int i = 0; i < Columns; ++i) table_->setColumnWidth(i, widths[i]);
    table_->sortByColumn(Frame, Qt::AscendingOrder);
    table_->setSortingEnabled(true);
    layout->addWidget(table_, 1);
    summary_ = new QLabel(this);
    summary_->setObjectName("waterfallSummary");
    summary_->setWordWrap(true);
    summary_->setTextFormat(Qt::PlainText);
    layout->addWidget(summary_);
    auto *legend = new QLabel(tr("Solid bars span the decoded request and response frames. Light tails extend to HTTP/2 END_STREAM. "
                                 "Hollow circles have no measured interval. Capture timing includes reassembly."), this);
    legend->setWordWrap(true);
    layout->addWidget(legend);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    jump_ = buttons->addButton(tr("Go to Request"), QDialogButtonBox::ActionRole);
    reply_ = buttons->addButton(tr("Go to Response"), QDialogButtonBox::ActionRole);
    end_ = buttons->addButton(tr("Go to End"), QDialogButtonBox::ActionRole);
    end_->setObjectName("waterfallEnd");
    follow_ = buttons->addButton(tr("Follow Stream"), QDialogButtonBox::ActionRole);
    refresh_ = buttons->addButton(tr("Refresh"), QDialogButtonBox::ActionRole);
    jump_->setObjectName("waterfallRequest");
    reply_->setObjectName("waterfallResponse");
    follow_->setObjectName("waterfallFollow");
    layout->addWidget(buttons);

    auto filter = [this, mode, search, threshold]() {
        proxy_->filter(mode->currentIndex(), search->text(), threshold->value());
        table_->viewport()->update();
        updateActions();
    };
    connect(search, &QLineEdit::textChanged, this, filter);
    connect(mode, &QComboBox::currentIndexChanged, this, filter);
    connect(threshold, &QSpinBox::valueChanged, this, filter);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::close);
    connect(refresh_, &QPushButton::clicked, this, &HttpWaterfallDialog::refresh);
    connect(table_->selectionModel(), &QItemSelectionModel::currentChanged, this, &HttpWaterfallDialog::updateActions);
    connect(jump_, &QPushButton::clicked, this, [this] {
        if (const auto *r = selected()) emit goToPacket(r->frame);
    });
    connect(reply_, &QPushButton::clicked, this, [this] {
        if (const auto *r = selected()) emit goToPacket(r->response ? r->response : r->reset);
    });
    connect(table_, &QTableView::doubleClicked, this, [this](const QModelIndex &index) {
        if (index.column() == Response || index.column() == Status) reply_->click();
        else jump_->click();
    });
    connect(end_, &QPushButton::clicked, this, [this] {
        if (const auto *r = selected()) emit goToPacket(r->reset ? r->reset : r->end);
    });
    connect(follow_, &QPushButton::clicked, this, [this] {
        if (const auto *r = selected()) emit followRequest(r->tcp, r->stream);
    });
    connect(&capture_, &CaptureFile::captureEvent, this, [this](CaptureEvent e) {
        if ((e.captureContext() == CaptureEvent::File && e.eventType() == CaptureEvent::Closing) ||
                (e.captureContext() == CaptureEvent::Reload && e.eventType() == CaptureEvent::Started)) {
            valid_ = false;
            timer_.stop();
            updateActions();
        } else if (valid_ && e.captureContext() == CaptureEvent::Rescan && e.eventType() == CaptureEvent::Finished) {
            refresh();
        }
    });
    timer_.setSingleShot(true);
    connect(&timer_, &QTimer::timeout, this, &HttpWaterfallDialog::scan);
    timer_.start(0);
    updateActions();
}

const Request *HttpWaterfallDialog::selected() const
{
    const auto index = proxy_->mapToSource(table_->currentIndex());
    return valid_ && index.isValid() ? &model_->analyzer.requests().at(index.row()) : nullptr;
}

void HttpWaterfallDialog::updateActions()
{
    const auto *r = selected();
    jump_->setEnabled(r);
    reply_->setEnabled(r && (r->response || r->reset));
    reply_->setText(r && r->reset && !r->response ? tr("Go to Reset") : tr("Go to Response"));
    end_->setEnabled(r && r->response && (r->reset || (r->end && r->end != r->response)));
    end_->setText(r && r->reset && r->response ? tr("Go to Reset") : tr("Go to End"));
    follow_->setEnabled(r);
    refresh_->setEnabled(valid_);
    auto *cf = valid_ ? capture_.capFile() : nullptr;
    QString info = tr("%1 of %2 requests · %3 ms span").arg(proxy_->rowCount()).arg(model_->rowCount())
            .arg(double(model_->analyzer.lastNs() - model_->analyzer.firstNs()) / 1000000, 0, 'f', 3);
    if (!cf) info += tr(" · Capture closed");
    else if (!error_.isEmpty()) info += QStringLiteral(" · ") + error_;
    else if (model_->analyzer.limited()) info += tr(" · Request or text limit reached. Results are incomplete.");
    else if (nextFrame_ <= cf->count) info += tr(" · Scanning all packets (%1/%2)").arg(nextFrame_ - 1).arg(cf->count);
    else if (!model_->rowCount()) info += tr(" · No decoded HTTP/1 or HTTP/2 requests. Encrypted traffic may need TLS secrets.");
    else info += tr(" · All captured packets");
    summary_->setText(info);
}

void HttpWaterfallDialog::refresh()
{
    if (!valid_) return;
    nextFrame_ = 1;
    error_.clear();
    model_->clear();
    updateActions();
    timer_.start(0);
}

void HttpWaterfallDialog::scan()
{
    auto *cf = valid_ ? capture_.capFile() : nullptr;
    if (!cf) return;
    if (cf->read_lock || cf->state == FILE_READ_PENDING) { timer_.start(100); return; }
    if (nextFrame_ > cf->count) { timer_.start(500); return; }
    {
        PacketBatchReader reader(cf, model_->analyzer.fields());
        QElapsedTimer budget;
        budget.start();
        while (nextFrame_ <= cf->count && budget.elapsed() < 15) {
            auto *frame = frame_data_sequence_find(cf->provider.frames, nextFrame_++);
            if (!frame || frame->ignored) continue;
            if (!reader.read(frame)) {
                error_ = tr("Could not read packet %1. Results are incomplete.").arg(frame->num);
                break;
            }
            model_->analyzer.addPacket(reader, *frame);
            if (model_->analyzer.limited()) break;
        }
    }
    const bool done = nextFrame_ > cf->count;
    const bool stopped = !error_.isEmpty() || model_->analyzer.limited();
    if (done || stopped || !lastUpdate_.isValid() || lastUpdate_.elapsed() >= 200) {
        model_->publish();
        table_->viewport()->update(); // The time scale also changes for earlier rows.
        updateActions();
        lastUpdate_.start();
    }
    if (!stopped) timer_.start(done ? 500 : 0);
}
