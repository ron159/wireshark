/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef FOLLOW_STREAM_DIALOG_H
#define FOLLOW_STREAM_DIALOG_H

#include <config.h>

#include <stdio.h>

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include "file.h"

#include "epan/follow.h"

#include "wireshark_dialog.h"

#include <QFile>
#include <QMap>
#include <QPushButton>
#include <QTimer>
#include <QStringDecoder>

namespace Ui {
class FollowStreamDialog;
}

/**
 * @brief A dialog window for viewing the contents of a network stream.
 */
class FollowStreamDialog : public WiresharkDialog
{
    Q_OBJECT

public:
    /**
     * @brief Constructs a new FollowStreamDialog.
     * @param parent The parent widget.
     * @param cf The capture file containing the stream data.
     * @param proto_id The protocol ID of the stream to follow.
     * @param previous_filter The main display filter at the time of creation
     * @param keep_filter Leave the packet list unchanged when following or switching streams.
     */
    explicit FollowStreamDialog(QWidget &parent, CaptureFile &cf, int proto_id, const QString& previous_filter,
                                bool keep_filter = false);

    /**
     * @brief Destroys the FollowStreamDialog.
     */
    ~FollowStreamDialog();

    /**
     * @brief Adds a map of character encodings to the dialog's codec selection.
     * @param codecMap A map of codec names to their iconv encoding names.
     */
    void addCodecs(const QMap<QString, const char *> &codecMap);

    /**
     * @brief Initiates the stream following process.
     * @param use_stream_index True to follow using a specific stream index rather than the selected packet.
     * @param stream_num The specific stream number to follow (if use_stream_index is true).
     * @param sub_stream_num The specific sub-stream number (e.g., HTTP2 streams within a TCP connection).
     * @return True if the stream was successfully followed, false otherwise.
     */
    bool follow(bool use_stream_index = false, unsigned stream_num = 0, unsigned sub_stream_num = 0);

    /** Attach this window's listener before a shared retap of the selected streams. */
    bool prepareStream(const QString &filter, unsigned stream_num, unsigned sub_stream_num);

protected:
    /**
     * @brief Filters events for the dialog text display.
     * @param obj The object that generated the event.
     * @param event The event to filter.
     * @return True if the event was handled, false otherwise.
     */
    bool eventFilter(QObject *obj, QEvent *event) override;

    /**
     * @brief Handles key press events in the dialog.
     * @param event The key event.
     */
    void keyPressEvent(QKeyEvent *event) override;


    /**
     * @brief Finish collecting the stream after a display-filter scan.
     */
    void endRetapPackets() override;

    /**
     * @brief Slot triggered when the underlying capture file is closed.
     */
    void captureFileClosed() override;

    /**
     * @brief Generates a hint label based on the current packet.
     * @param pkt The packet number.
     * @return The formatted hint string.
     */
    virtual QString labelHint(int pkt = 0);

    /**
     * @brief Gets the number of packets sent by the client.
     * @return The client packet count.
     */
    int client_packet_count() const { return client_packet_count_; }

    /**
     * @brief Gets the number of packets sent by the server.
     * @return The server packet count.
     */
    int server_packet_count() const { return server_packet_count_; }

    /**
     * @brief Gets the number of direction changes (turns) in the stream.
     * @return The number of turns.
     */
    int turns() const { return turns_; }

    /**
     * @brief Retrieves the core follow_info structure.
     * @return A reference to the follow_info_t struct.
     */
    const follow_info_t& followInfo() const { return follow_info_; }

    /**
     * @brief Gets the string representation for the server-to-client direction.
     * @return The direction string.
     */
    virtual QString serverToClientString() const;

    /**
     * @brief Gets the string representation for the client-to-server direction.
     * @return The direction string.
     */
    virtual QString clientToServerString() const;

    /**
     * @brief Gets the string representation for both directions.
     * @return The direction string.
     */
    virtual QString bothDirectionsString() const;


private slots:
    /**
     * @brief Slot triggered when the selected character set changes.
     * @param idx The new character set index.
     */
    void cbCharsetCurrentIndexChanged(int idx);

    /**
     * @brief Slot triggered when the time delta display combobox changes.
     * @param idx The new index.
     */
    void deltaComboBoxCurrentIndexChanged(int idx);

    /**
     * @brief Slot triggered when the traffic direction filter changes.
     * @param idx The new direction index.
     */
    void cbDirectionsCurrentIndexChanged(int idx);

    /**
     * @brief Slot triggered when the Find button is clicked.
     */
    void bFindClicked();

    /**
     * @brief Slot triggered when the Return key is pressed in the Find line edit.
     */
    void leFindReturnPressed();

    /**
     * @brief Slot triggered when the Help button is clicked.
     */
    void helpButton();

    /**
     * @brief Slot triggered when the Back button is clicked.
     */
    void backButton();

    /**
     * @brief Slot triggered to close the dialog.
     */
    void close();

    /**
     * @brief Slot triggered to toggle regex search mode.
     * @param use_regex True to enable regex search, false for plain text.
     */
    void useRegexFind(bool use_regex);

    /**
     * @brief Executes a text search within the stream display.
     * @param go_back True to search backward, false to search forward.
     */
    void findText(bool go_back = true);

    /**
     * @brief Slot triggered to save the stream contents to a file.
     */
    void saveAs();

    /**
     * @brief Slot triggered to print the stream contents.
     */
    void printStream();

    /**
     * @brief Updates the hint label based on the current text cursor position.
     * @param pkt The packet number.
     */
    void fillHintLabel(int pkt = 0);

    /**
     * @brief Selects the corresponding packet in the main window based on the text cursor.
     * @param pkt The packet number.
     */
    void goToPacketForTextPos(int pkt = 0);

    /**
     * @brief Slot triggered when the stream number spin box changes.
     * @param stream_num The new stream number.
     */
    void streamNumberSpinBoxValueChanged(int stream_num);

    /**
     * @brief Slot triggered when the sub-stream number spin box changes.
     * @param sub_stream_num The new sub-stream number.
     */
    void subStreamNumberSpinBoxValueChanged(int sub_stream_num);

    /**
     * @brief Slot triggered when the dialog is rejected.
     */
    void buttonBoxRejected();

signals:
    /**
     * @brief Signal emitted to update the main display filter.
     * @param filter The new display filter.
     * @param force True to force the filter application.
     */
    void updateFilter(QString filter, bool force);

    /**
     * @brief Signal emitted to navigate to a specific packet in the main window.
     * @param packet_num The packet number to jump to.
     */
    void goToPacket(int packet_num);

private:
    /**
     * @brief Callback used by register_tap_listener to reset the stream state.
     * @param tapData Pointer to the tap data.
     */
    static void resetStream(void *tapData);
    static tap_packet_status collectStream(void *tap_data, packet_info *pinfo,
            epan_dissect_t *edt, const void *data, tap_flags_t flags);
    void appendStream();
    void updateLiveWidgets();
    void updateStreamCounters();

    /**
     * @brief Hides or removes UI controls related to stream selection if not applicable.
     */
    void removeStreamControls();

    /**
     * @brief Updates the states of the dialog widgets based on processing status.
     * @param follow_in_progress True if the stream is currently being analyzed.
     */
    void updateWidgets(bool follow_in_progress);

    /**
     * @brief Updates the states of the dialog widgets.
     */
    void updateWidgets() override { updateWidgets(false); } // Needed for WiresharkDialog?

    /**
     * @brief Appends a buffer of stream data to the text display.
     * @param buffer The byte array containing the data.
     * @param nchars The number of characters to display.
     * @param is_from_server True if the data originated from the server.
     * @param packet_num The packet number containing this data.
     * @param abs_ts The absolute timestamp of the packet.
     * @param global_pos Pointer to the global character position tracker.
     */
    void showBuffer(QByteArray &buffer, size_t nchars, bool is_from_server,
                uint32_t packet_num, nstime_t abs_ts, uint32_t *global_pos);

    /**
     * @brief Triggers reading of the stream data.
     */
    void readStream();

    /**
     * @brief Reads the stream data utilizing the specific registered follower.
     */
    void readFollowStream();

    /**
     * @brief Orchestrates the entire follow stream extraction and display process.
     */
    void followStream();

    /**
     * @brief Adds raw text to the display window.
     * @param text The string to append.
     * @param is_from_server True if the text originated from the server.
     * @param packet_num The associated packet number.
     * @param colorize True to apply directional coloring to the text.
     */
    void addText(QString text, bool is_from_server, uint32_t packet_num, bool colorize = true);

    void filterMenuAboutToShow(QMenu *, bool);

    /** Pointer to the generated UI elements. */
    Ui::FollowStreamDialog  *ui;

    /** Pointer to the "Prepare as Filter" button. */
    QPushButton             *b_filter_prepare_;

    /** Pointer to the "Apply as Filter" button. */
    QPushButton             *b_filter_apply_;

    /** Pointer to the "Find" button. */
    QPushButton             *b_find_;

    /** Pointer to the "Print" button. */
    QPushButton             *b_print_;

    /** Pointer to the "Save As" button. */
    QPushButton             *b_save_;

    /** The core structure holding information about the followed stream. */
    follow_info_t           follow_info_;

    /** Pointer to the specific protocol's stream follower functions. */
    register_follow_t*      follower_;

    /** The display filter active before the dialog was opened. */
    QString                 previous_filter_;
    /** Follow this stream without replacing the packet list's filter. */
    const bool              keep_filter_;

    /** The filter string representing this specific stream. */
    QString                 follow_filter_;

    /** Keep the tap attached until the final display-filter scan completes. */
    bool                    follow_filter_pending_;

    /** Whether this dialog received the start of the current rescan. */
    bool                    rescan_active_;

    /** Invalidate a queued render when a newer stream is requested. */
    unsigned                follow_generation_;

    // The follower prepends records. Keep the last rendered head so updates
    // only visit new records, in their original stream order.
    bool                    live_capture_ = false;
    bool                    live_window_ = false;
    bool                    collection_limited_ = false;
    bool                    render_reset_ = true;
    unsigned                render_generation_ = 0;
    uint64_t                collected_capture_bytes_ = 0;
    uint64_t                collected_payload_bytes_ = 0;
    unsigned                collected_packets_ = 0;
    uint32_t                collected_last_packet_ = 0;
    GList                  *rendered_head_ = nullptr;
    uint32_t                global_client_pos_ = 0;
    uint32_t                global_server_pos_ = 0;
    QTimer                  live_timer_;
    QStringDecoder          utf8_decoders_[2] = { QStringDecoder(QStringDecoder::Utf8),
                                                  QStringDecoder(QStringDecoder::Utf8) };

    /** Counter for buffers received from the client. */
    int                     client_buffer_count_;

    /** Counter for buffers received from the server. */
    int                     server_buffer_count_;

    /** Counter for packets sent by the client. */
    int                     client_packet_count_;

    /** Counter for packets sent by the server. */
    int                     server_packet_count_;

    /** The packet number of the last processed packet. */
    uint32_t                last_packet_;

    /** Flag indicating if the last processed data was from the server. */
    bool                    last_from_server_;

    /** Timestamp of the last processed data segment. */
    nstime_t                last_ts_;

    /** Counter for how many times the stream changes direction. */
    int                     turns_;

    /** Flag indicating if the find operation uses regular expressions. */
    bool                    use_regex_find_;

    /** Flag indicating if the dialog is in the process of closing/terminating. */
    bool                    terminating_;

    /** The previously selected sub-stream number. */
    int                     previous_sub_stream_num_;
};

#endif // FOLLOW_STREAM_DIALOG_H
