/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "wireless_analysis.h"
#include <QCoreApplication>
#include <QHash>
#include <algorithm>
#include <cmath>
#include <limits>

namespace WirelessAnalysis {
namespace {
constexpr quint64 UnknownBand = quint64(1) << 32;
quint64 identity(const Sample &sample, Group group)
{
    if (group == Group::AccessPoint) return sample.bssid;
    if (group == Group::Station) return sample.sta;
    return sample.frequency ? static_cast<quint64>(sample.frequency)
                            : (sample.channel ? UnknownBand | sample.channel : 0);
}
QString identityLabel(quint64 id, Group group)
{
    if (group != Group::Channel) return id ? macString(id) : QString();
    if (!id) return QCoreApplication::translate("WirelessAnalysis", "Unknown");
    if (id & UnknownBand) return QCoreApplication::translate("WirelessAnalysis", "Channel %1 (band unknown)").arg(id & ~UnknownBand);
    return QString::number(id) + QStringLiteral(" MHz");
}
}
QString macString(Mac address)
{
    QStringList bytes;
    for (int i = 5; i >= 0; --i)
        bytes << QStringLiteral("%1").arg((address >> (8 * i)) & 0xff, 2, 16, QLatin1Char('0'));
    return bytes.join(QLatin1Char(':'));
}

std::optional<double> Stats::retryPercent() const
{
    return retryEligible ? std::optional<double>(100.0 * retries / retryEligible) : std::nullopt;
}
std::optional<double> Stats::signal() const
{
    return signalCount ? std::optional<double>(signalSum / signalCount) : std::nullopt;
}
std::optional<double> Stats::rate() const
{
    return rateCount ? std::optional<double>(rateSum / rateCount) : std::nullopt;
}
void Stats::add(const Sample &p)
{
    ++packets;
    if (p.retryEligible) { ++retryEligible; retries += p.retry; }
    if (p.signalDbm && std::isfinite(*p.signalDbm)) { ++signalCount; signalSum += *p.signalDbm; }
    if (p.rateMbps && std::isfinite(*p.rateMbps) && *p.rateMbps > 0) { ++rateCount; rateSum += *p.rateMbps; }
}

bool Model::append(const Sample &sample)
{
    if (!sample.frame || sample.frame <= lastFrame_) return false;
    if (samples_.size() >= SampleLimit) { limited_ = true; return false; }
    samples_.append(sample);
    lastFrame_ = sample.frame;
    return true;
}
void Model::clear()
{
    samples_.clear(); lastFrame_ = 0; limited_ = false;
}
namespace {
bool earlier(const Sample *a, const Sample *b)
{
    return a->timeNs == b->timeNs ? a->frame < b->frame : a->timeNs < b->timeNs;
}
bool targetExchange(Phase phase)
{
    return phase == Phase::Authentication || phase == Phase::AssocRequest || phase == Phase::AssocResponse ||
           phase == Phase::ReassocRequest || phase == Phase::ReassocResponse || phase == Phase::Eapol ||
           phase == Phase::ProbeRequest || phase == Phase::ProbeResponse;
}
qint64 difference(qint64 end, qint64 start)
{
    // Subtract in unsigned arithmetic to handle extreme capture timestamps.
    return static_cast<qint64>(std::min<quint64>(quint64(end) - quint64(start), std::numeric_limits<qint64>::max()));
}
}
qint64 Roam::gapNs() const { return difference(newTimeNs, oldTimeNs); }

QVector<Roam> Model::roaming(bool management, bool nonzeroOnly) const
{
    QVector<const Sample *> ordered;
    for (const auto &p : samples_) {
        if (!p.sta || !p.bssid) continue;
        if ((p.roamingEligible && !p.retry) || (management && p.phase != Phase::None))
            ordered.append(&p);
    }
    std::sort(ordered.begin(), ordered.end(), earlier);
    QHash<Mac, const Sample *> last;
    QVector<Roam> result;
    for (const auto *p : ordered) {
        const auto *old = last.value(p->sta, nullptr);
        if (p->roamingEligible && !p->retry) {
            if (!management && old && old->bssid != p->bssid)
                result.append({p->sta, old->bssid, p->bssid, old->frame, p->frame,
                               old->timeNs, p->timeNs, old->interfaceId != p->interfaceId});
            last[p->sta] = p;
            continue;
        }
        if (!management || (nonzeroOnly && p->status <= 0)) continue;
        const bool target = p->peer && (p->phase == Phase::FtRequest || p->phase == Phase::FtResponse ||
                                         p->phase == Phase::BtmResponse);
        result.append({p->sta, old ? old->bssid : 0, target ? p->peer : p->bssid,
                       old ? old->frame : 0, p->frame, old ? old->timeNs : p->timeNs,
                       p->timeNs, old && old->interfaceId != p->interfaceId, p->phase, p->status});
    }
    return result;
}

Journey Model::journey(const Roam &event) const
{
    Journey result;
    // The previous AP may still be carrying traffic during discovery and FT.
    // Include up to five seconds of preparation, but never cross a previous
    // visit to the target AP. Standalone exchanges get local context only.
    constexpr qint64 context = 5000000000LL;
    constexpr qsizetype maxSteps = 1000;
    const bool transition = event.phase == Phase::None;
    const auto start = transition ? event.oldTimeNs : event.newTimeNs;
    const Sample *old = nullptr, *current = nullptr, *previousVisit = nullptr;
    QVector<const Sample *> steps;
    Mac priorAp = event.oldBssid;
    if (!transition && !priorAp) {
        // A reassociation request identifies the prior AP even when capture
        // started after the last data frame. Never fabricate that frame.
        const Sample *request = nullptr;
        for (const auto &p : samples_) {
            if (p.sta != event.sta || p.bssid != event.newBssid || p.phase != Phase::ReassocRequest ||
                    !p.peer || p.timeNs > start || difference(start, p.timeNs) > context ||
                    (p.timeNs == start && p.frame > event.newFrame)) continue;
            if (!request || earlier(request, &p)) request = &p;
        }
        if (request) priorAp = request->peer;
    }
    for (const auto &p : samples_) {
        if (p.sta != event.sta) continue;
        if (p.frame == event.oldFrame) { old = &p; continue; }
        if (p.frame == event.newFrame) { current = &p; continue; }
        if (p.bssid != priorAp && p.bssid != event.newBssid) continue;
        if (p.timeNs < start && difference(start, p.timeNs) > context) continue;
        if (p.timeNs > event.newTimeNs || (p.timeNs == event.newTimeNs && p.frame > event.newFrame)) {
            if (difference(p.timeNs, event.newTimeNs) > context) continue;
            if (transition && (p.bssid != event.oldBssid ||
                    (p.phase != Phase::Disassoc && p.phase != Phase::Deauth))) continue;
        }
        if (p.roamingEligible && !p.retry) {
            if (transition && p.bssid == event.newBssid && (!previousVisit || earlier(previousVisit, &p)))
                previousVisit = &p;
            continue;
        }
        if (p.phase == Phase::None && !(p.roamingEligible && p.retry)) continue;
        if (transition) {
            if (targetExchange(p.phase) && p.bssid != event.newBssid) continue;
            if (p.phase == Phase::ReassocRequest && p.peer && p.peer != event.oldBssid) continue;
            if ((p.phase == Phase::FtRequest || p.phase == Phase::FtResponse || p.phase == Phase::BtmResponse) &&
                    p.peer && p.peer != event.newBssid) continue;
            if (p.phase >= Phase::NeighborRequest && p.phase <= Phase::BtmResponse && p.bssid != event.oldBssid) continue;
        }
        steps.append(&p);
    }
    if (!current) return result;
    if (previousVisit) {
        steps.erase(std::remove_if(steps.begin(), steps.end(), [&](const Sample *p) {
            return earlier(p, previousVisit);
        }), steps.end());
    }
    if (steps.size() > maxSteps - 2) {
        std::partial_sort(steps.begin(), steps.begin() + maxSteps - 2, steps.end(), earlier);
        steps.resize(maxSteps - 2);
        result.limited = true;
    }
    if (old) steps.append(old);
    steps.append(current);
    std::sort(steps.begin(), steps.end(), earlier);
    const Sample *auth = nullptr, *assoc = nullptr, *key = nullptr;
    std::optional<qint64> setupStart, associated;
    int expectedKey = 1;
    for (const auto *p : steps) {
        result.crossInterface |= p->interfaceId != current->interfaceId;
        auto step = *p;
        if (p == old) step.phase = Phase::LastData;
        else if (p == current && transition) step.phase = Phase::FirstData;
        else if (step.phase == Phase::None && step.retry) step.phase = Phase::Retry;
        result.steps.append(step);
        if (!transition || p->retry || result.limited) continue;
        const bool ft = p->phase == Phase::FtRequest || p->phase == Phase::FtResponse;
        if (ft ? p->peer != event.newBssid : p->bssid != event.newBssid) continue;
        // Pair complete, successful exchanges only. Individual failures and
        // retries stay visible in the timeline even if timing is unavailable.
        if (p->phase == Phase::FtRequest || (p->phase == Phase::Authentication && !p->fromAp &&
                p->sequence == 1 && (p->algorithm == 0 || p->algorithm == 2))) {
            auth = p;
            assoc = key = nullptr;
            setupStart.reset();
            associated.reset();
            result.authNs.reset();
            result.associationNs.reset();
            result.setupNs.reset();
            result.keyNs.reset();
        } else if (p->phase == Phase::FtResponse || (p->phase == Phase::Authentication && p->fromAp && p->sequence == 2)) {
            if (auth && auth->bssid == p->bssid && p->status == 0 && auth->algorithm == p->algorithm &&
                    (auth->phase == Phase::FtRequest) == ft) {
                result.authNs = difference(p->timeNs, auth->timeNs);
                setupStart = auth->timeNs;
            }
            auth = nullptr;
        } else if (p->phase == Phase::AssocRequest || p->phase == Phase::ReassocRequest) {
            assoc = p;
            key = nullptr;
            associated.reset();
            result.associationNs.reset();
            result.setupNs.reset();
            result.keyNs.reset();
        } else if (p->phase == Phase::AssocResponse || p->phase == Phase::ReassocResponse) {
            if (assoc && p->status == 0 && ((assoc->phase == Phase::ReassocRequest) == (p->phase == Phase::ReassocResponse))) {
                result.associationNs = difference(p->timeNs, assoc->timeNs);
                associated = p->timeNs;
                if (setupStart) result.setupNs = difference(*associated, *setupStart);
            }
            assoc = nullptr;
        } else if (p->phase == Phase::Eapol && p->keyMessage) {
            if (p->keyMessage == 1 && p->fromAp) {
                key = p;
                expectedKey = 2;
            } else if (key && p->keyMessage == expectedKey && p->fromAp == (expectedKey % 2 == 1)) {
                if (expectedKey == 4) result.keyNs = difference(p->timeNs, key->timeNs);
                ++expectedKey;
            }
        }
        if (p == current && associated)
            result.firstDataNs = difference(p->timeNs, *associated);
    }
    return result;
}
Range Model::extent() const
{
    if (samples_.isEmpty()) return {};
    Range range{samples_.first().timeNs, samples_.first().timeNs};
    for (const auto &p : samples_) {
        range.first = std::min(range.first, p.timeNs);
        range.last = std::max(range.last, p.timeNs);
    }
    return range;
}
QString Model::groupKey(const Sample &p, Group group)
{
    return identityLabel(identity(p, group), group);
}
QMap<QString, Stats> Model::health(Group group, Range range) const
{
    QHash<quint64, Stats> totals;
    for (const auto &p : samples_) {
        if (!range.contains(p.timeNs)) continue;
        const auto key = identity(p, group);
        if (key || group == Group::Channel) totals[key].add(p);
    }
    QMap<QString, Stats> result;
    for (auto it = totals.cbegin(); it != totals.cend(); ++it)
        result.insert(identityLabel(it.key(), group), it.value());
    return result;
}
QVector<Bucket> Model::trend(Group group, const QString &key, Range range, int bins) const
{
    if (range.first > range.last) return {};
    bins = std::clamp(bins, 1, 2000);
    const long double span = static_cast<long double>(range.last) - range.first;
    QVector<Bucket> result;
    for (int i = 0; i < bins; ++i)
        result.append(Bucket{range.first + static_cast<qint64>(span * i / bins), {}});
    // Resolve a displayed label once. Never format MAC strings per packet in
    // the hot path: large captures must stay responsive during range changes.
    std::optional<quint64> selected;
    if (!key.isEmpty()) {
        QHash<quint64, bool> seen;
        for (const auto &p : samples_) {
            const auto id = identity(p, group);
            if (seen.contains(id)) continue;
            seen.insert(id, true);
            if (identityLabel(id, group) == key) { selected = id; break; }
        }
        if (!selected) return result;
    }
    for (const auto &p : samples_) {
        if (!range.contains(p.timeNs)) continue;
        const auto id = identity(p, group);
        if (selected && *selected != id) continue;
        // Unknown BSSID/STA packets are not part of that grouping's total.
        if (!id && group != Group::Channel) continue;
        const int index = span > 0 ? std::min(bins - 1, static_cast<int>(
                    (static_cast<long double>(p.timeNs) - range.first) * bins / span)) : 0;
        result[index].stats.add(p);
    }
    return result;
}
}
