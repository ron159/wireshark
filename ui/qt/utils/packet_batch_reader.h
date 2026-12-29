/* SPDX-License-Identifier: GPL-2.0-or-later */
#pragma once

#include <file.h>
#include <epan/epan_dissect.h>
#include <epan/frame_data_sequence.h>

#include <QVector>

// A private second-pass dissection context for one GUI time slice. Never keep
// dissection pointers or a reference to the capture across event processing.
class PacketBatchReader
{
public:
    PacketBatchReader(capture_file *cf, const QVector<int> &fields) : cf_(cf), fields_(fields)
    {
        wtap_rec_init(&record_, DEFAULT_INIT_BUFFER_SIZE_2048);
        epan_dissect_init(&edt_, cf_->epan, true, false);
    }
    ~PacketBatchReader()
    {
        epan_dissect_cleanup(&edt_);
        wtap_rec_cleanup(&record_);
    }
    Q_DISABLE_COPY(PacketBatchReader)

    bool read(frame_data *frame)
    {
        if (edt_.pi.rec) epan_dissect_reset(&edt_);
        wtap_rec_reset(&record_);
        if (!cf_read_record_no_alert(cf_, frame, &record_)) return false;
        for (int id : fields_) {
            if (id >= 0) epan_dissect_prime_with_hfid(&edt_, id);
        }
        epan_dissect_run(&edt_, cf_->cd_t, &record_, frame, nullptr);
        return true;
    }
    const proto_tree *tree() const { return edt_.tree; }
    field_info *field(int id) const
    {
        auto *array = id < 0 ? nullptr : proto_get_finfo_ptr_array(edt_.tree, id);
        return array && array->len ? static_cast<field_info *>(array->pdata[array->len - 1]) : nullptr;
    }
    const packet_info &info() const { return edt_.pi; }

private:
    capture_file *cf_;
    QVector<int> fields_;
    wtap_rec record_;
    epan_dissect_t edt_;
};
