/* timeline_delegate.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <ui/qt/models/timeline_delegate.h>
#include <ui/qt/models/atap_data_model.h>

#include <ui/qt/utils/color_utils.h>
#include <ui/qt/utils/theme_styler.h>

#include <QApplication>
#include <QPainter>
#include <QMouseEvent>
#include <QHelpEvent>
#include <QRubberBand>
#include <QToolTip>
#include <QHeaderView>
#include <cmath>
#include <optional>
#include <algorithm>
#include <QTreeView>
#include <QAbstractProxyModel>

// XXX We might want to move this to conversation_dialog.cpp.

// PercentBarDelegate uses a stronger blend value, but its bars are also
// more of a prominent feature. Make the blend weaker here so that we don't
// obscure our text.
static const double bar_blend_ = 0.16;

namespace {
struct TimelineAxis {
    double left, width, first, last;
    double pixel(double time) const { return left + width * ((time - first) / (last - first)); }
    double time(double x) const { return first + std::clamp((x - left) / width, 0., 1.) * (last - first); }
};

std::optional<TimelineAxis> axisFor(QTreeView *tree, const QModelIndex &index, const timeline_span &span)
{
    auto *proxy = tree ? qobject_cast<QAbstractProxyModel *>(tree->model()) : nullptr;
    if (!proxy || !index.isValid() || !(span.maxRelTime > span.minRelTime)) return {};
    const auto source = proxy->mapToSource(index);
    auto start = proxy->mapFromSource(source.siblingAtColumn(span.colStart));
    auto duration = proxy->mapFromSource(source.siblingAtColumn(span.colDuration));
    if (index != start && index != duration) return {};
    QRect rect = tree->visualRect(index);
    if (start.isValid() && duration.isValid() && !tree->isColumnHidden(start.column()) && !tree->isColumnHidden(duration.column())
        && std::abs(tree->header()->visualIndex(start.column()) - tree->header()->visualIndex(duration.column())) == 1)
        rect = tree->visualRect(start).united(tree->visualRect(duration));
    if (rect.width() <= 0) return {};
    return TimelineAxis{double(rect.left()), double(rect.width()), span.minRelTime, span.maxRelTime};
}
}

TimelineDelegate::TimelineDelegate(QWidget *parent) :
    QStyledItemDelegate(parent)
{
    _dataRole = Qt::UserRole;
    if (auto *tree = qobject_cast<QTreeView *>(parent)) {
        tree->viewport()->installEventFilter(this);
        tree->installEventFilter(this);
    }
}

void TimelineDelegate::setDataRole(int dataRole)
{
    _dataRole = dataRole;
}

void TimelineDelegate::paint(QPainter *painter, const QStyleOptionViewItem &option,
                               const QModelIndex &index) const
{
    QStyleOptionViewItem option_vi = option;
    QStyledItemDelegate::initStyleOption(&option_vi, index);

    auto *tree = qobject_cast<QTreeView *>(parent());
    const auto span = index.data(_dataRole).value<timeline_span>();
    const auto axis = axisFor(tree, index, span);
    if (!axis) {
        QStyledItemDelegate::paint(painter, option, index);
        return;
    }

    // Paint our rect with no text using the current style, then draw our
    // bar and text over it.
    option_vi.text = QString();
    QStyle *style = option_vi.widget ? option_vi.widget->style() : QApplication::style();
    style->drawControl(QStyle::CE_ItemViewItem, &option_vi, painter, option_vi.widget);

    if (ThemeStyler::baseStyleName() == QLatin1String("windowsvista")) {
        // The windowsvista style draws selected items in the normal text color
        // on a light selection background. Unfortunately there doesn't appear to
        // be a more general way to do this. ThemeStyler has the windows11 style
        // draw them in HighlightedText on Highlight, as other styles do.
        option_vi.palette.setColor(QPalette::All, QPalette::HighlightedText,
                               option_vi.palette.color(QPalette::Active, QPalette::Text));
    }

    QPalette::ColorGroup cg = option_vi.state & QStyle::State_Enabled
                              ? QPalette::Normal : QPalette::Disabled;
    QColor text_color = option_vi.palette.color(cg, QPalette::Text);
    QColor bar_color = option_vi.features.testFlag(QStyleOptionViewItem::Alternate) ?
                       option_vi.palette.color(cg, QPalette::AlternateBase) :
                       option_vi.palette.color(cg, QPalette::Base);
    bar_color = ColorUtils::alphaBlend(text_color, bar_color, bar_blend_);

    if (cg == QPalette::Normal && !(option_vi.state & QStyle::State_Active))
        cg = QPalette::Inactive;
    if (option_vi.state & QStyle::State_Selected) {
        text_color = option_vi.palette.color(cg, QPalette::HighlightedText);
        bar_color = ColorUtils::alphaBlend(text_color,
                                           option_vi.palette.color(cg, QPalette::Highlight),
                                           bar_blend_);
    }

    painter->save();
    painter->setClipRect(option.rect);
    const double top = option.rect.top() + 1, height = option.rect.height() - 2;
    if (span.activity.buckets.isEmpty()) {
        painter->fillRect(QRectF(axis->pixel(span.startTime), top,
                std::max(1., axis->pixel(span.stopTime) - axis->pixel(span.startTime)), height), bar_color);
    } else {
        quint64 peak = 1;
        for (const auto &pair : span.activity.buckets) peak = std::max(peak, pair[0] + pair[1]);
        const auto &bins = span.activity.buckets;
        for (auto it = bins.cbegin(); it != bins.cend(); ++it) {
            const double left = std::min(axis->pixel(it.key() * span.activity.width), axis->left + axis->width - 1);
            const double right = axis->pixel((it.key() + 1) * span.activity.width);
            const double intensity = std::log1p(it.value()[0] + it.value()[1]) / std::log1p(peak);
            const QColor color = ColorUtils::alphaBlend(text_color, bar_color, 0.12 + 0.30 * intensity);
            painter->fillRect(QRectF(left, top, std::max(1., right - left), height), color);
        }
    }
    painter->restore();

    painter->save();
    painter->setPen(text_color);
    painter->drawText(option.rect, Qt::AlignCenter, index.data(Qt::DisplayRole).toString());
    painter->restore();
}

bool TimelineDelegate::helpEvent(QHelpEvent *event, QAbstractItemView *view, const QStyleOptionViewItem &option,
                                 const QModelIndex &index)
{
    auto *tree = qobject_cast<QTreeView *>(view);
    const auto span = index.data(_dataRole).value<timeline_span>();
    const auto axis = axisFor(tree, index, span);
    if (!axis || span.activity.width <= 0) return QStyledItemDelegate::helpEvent(event, view, option, index);
    const double bucket = std::floor(axis->time(event->pos().x()) / span.activity.width);
    const auto pair = span.activity.buckets.value(bucket);
    QToolTip::showText(event->globalPos(), tr("%1–%2 s · A → B: %3 bytes · B → A: %4 bytes\nDrag across time to open an I/O graph.")
            .arg(bucket * span.activity.width, 0, 'g', 7).arg((bucket + 1) * span.activity.width, 0, 'g', 7)
            .arg(pair[0]).arg(pair[1]), tree);
    return true;
}

bool TimelineDelegate::eventFilter(QObject *object, QEvent *event)
{
    auto *tree = qobject_cast<QTreeView *>(parent());
    if (!tree) return false;
    if (event->type() == QEvent::KeyPress && static_cast<QKeyEvent *>(event)->key() == Qt::Key_Escape && pressed_index_.isValid()) {
        pressed_index_ = QModelIndex();
        if (selection_band_) selection_band_->hide();
        return true;
    }
    if (object != tree->viewport()) return false;
    if (event->type() != QEvent::MouseButtonPress && event->type() != QEvent::MouseMove && event->type() != QEvent::MouseButtonRelease)
        return false;
    auto *mouse = static_cast<QMouseEvent *>(event);
    const QPoint pos = mouse->position().toPoint();
    if (event->type() == QEvent::MouseButtonPress) {
        pressed_index_ = QModelIndex();
        if (selection_band_) selection_band_->hide();
        if (mouse->button() != Qt::LeftButton || mouse->modifiers() != Qt::NoModifier) return false;
        const auto index = tree->indexAt(pos);
        if (auto axis = axisFor(tree, index, index.data(_dataRole).value<timeline_span>())) {
            pressed_index_ = index;
            press_time_ = axis->time(pos.x());
            press_pos_ = pos;
        }
        return false;
    }
    if (!pressed_index_.isValid()) {
        if (selection_band_) selection_band_->hide();
        return false;
    }
    auto axis = axisFor(tree, pressed_index_, pressed_index_.data(_dataRole).value<timeline_span>());
    if (!axis) return false;
    const double time = axis->time(pos.x());
    const bool dragged = std::abs(pos.x() - press_pos_.x()) >= QApplication::startDragDistance();
    if (event->type() == QEvent::MouseButtonRelease) {
        const QModelIndex index = pressed_index_;
        pressed_index_ = QModelIndex();
        if (selection_band_) selection_band_->hide();
        if (mouse->button() == Qt::LeftButton && dragged && time != press_time_) {
            emit rangeSelected(index, std::min(time, press_time_), std::max(time, press_time_));
            return true;
        }
    } else if (dragged && mouse->buttons().testFlag(Qt::LeftButton)) {
        if (!selection_band_) selection_band_ = new QRubberBand(QRubberBand::Rectangle, tree->viewport());
        const QRect row = tree->visualRect(pressed_index_);
        selection_band_->setGeometry(QRect(QPoint(qRound(axis->pixel(press_time_)), row.top()),
                                           QPoint(qRound(axis->pixel(time)), row.bottom())).normalized());
        selection_band_->show();
        return true;
    }
    return false;
}
