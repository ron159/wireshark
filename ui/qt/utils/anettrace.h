/* SPDX-License-Identifier: GPL-2.0-or-later */
#pragma once

#include <QByteArray>
#include <QHash>
#include <QVector>
#include <QString>
#include <atomic>
#include <memory>

class QHostAddress;

namespace AnetTrace {

// Sorted endpoints, with IPv4 mapped to IPv6. Capture and trace share the
// same binary key in both directions. TCP and UDP are always distinct.
QByteArray tuple(int protocol, const QHostAddress &src, quint16 sport,
                 const QHostAddress &dst, quint16 dport);

struct Thread {
    quint32 pid = 0, tid = 0;
    QString name;
};

struct Observation {
    qint64 epochNs;
    quint64 track;
    bool syscall;
};

struct Trace {
    QHash<quint64, Thread> threads;
    QHash<QByteArray, QVector<Observation>> packets;
    QString error;
    int skipped = 0;
};

using Cancellation = std::shared_ptr<std::atomic_bool>;
Trace read(const QString &path, const Cancellation &cancel = {});

struct Attribution {
    QVector<Thread> threads;
    bool syscall = false;
    bool truncated = false;
};

struct Matches {
    struct Frame {
        quint32 number;
        int stream;
    };
    QVector<Frame> frames;
    QVector<Attribution> streams;
    quint32 matched = 0, matchedStreams = 0, observedOnly = 0;
    const Attribution *lookup(quint32 frame) const;
};

// Resolve the trace against actual captured packet times first, then carry
// each result over just the corresponding Wireshark transport stream.
class Matcher {
public:
    explicit Matcher(Trace trace);
    bool add(quint32 frame, const QByteArray &key, qint64 epochNs, quint32 stream);
    Matches finish(const Cancellation &cancel = {});
private:
    struct Timed { qint64 epochNs; int stream; };
    struct Bucket {
        QVector<Timed> packets;
        QHash<quint32, int> streamIds;
    };
    Trace trace_;
    QHash<QByteArray, Bucket> buckets_;
    Matches result_;
};
} // namespace AnetTrace
