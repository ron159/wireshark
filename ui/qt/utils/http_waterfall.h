/* SPDX-License-Identifier: GPL-2.0-or-later */
#pragma once

#include <QHash>
#include <QSet>
#include <QString>
#include <QVector>
#include <optional>

class PacketBatchReader;
struct _frame_data;

namespace HttpWaterfall {
struct Request {
    QString method, host, path;
    quint32 tcp = 0, stream = 0; // A nonzero stream ID identifies HTTP/2.
    quint32 frame = 0, response = 0, reset = 0, end = 0;
    quint32 expected = 0, responsePort = 0;
    int status = 0;
    std::optional<quint64> contentLength;
    std::optional<qint64> startNs, responseNs, endNs;
    std::optional<qint64> elapsed() const;
};

class Analyzer
{
public:
    Analyzer();
    void addPacket(const PacketBatchReader &reader, const _frame_data &frame);
    const QVector<int> &fields() const { return fields_; }
    const QVector<Request> &requests() const { return requests_; }
    int firstChanged() const { return changed_; }
    void markPublished() { changed_ = static_cast<int>(requests_.size()); }
    bool limited() const { return limited_; }
    qint64 firstNs() const { return first_; }
    qint64 lastNs() const { return last_; }

private:
    QVector<int> fields_;
    QVector<Request> requests_;
    QHash<quint64, QList<int>> pending_;
    QHash<quint64, int> streams_;
    QHash<quint32, QSet<int>> open_;
    qint64 first_ = 0, last_ = 0;
    int changed_ = 0;
    qsizetype textSize_ = 0;
    bool limited_ = false;
    bool haveTime_ = false;
};
} // namespace HttpWaterfall
