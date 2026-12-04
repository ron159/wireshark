/* SPDX-License-Identifier: GPL-2.0-or-later */
#define main wireshark_application_main
#include "ui/qt/main.cpp"
#undef main

#include "ui/qt/distribution_dialog.h"
#include "ui/qt/models/distribution_model.h"
#include "ui/qt/proto_tree.h"

#include <QContextMenuEvent>
#include <QMouseEvent>
#include <QTimer>

namespace {
void require(bool result, const char *message)
{
    if (!result) {
        qFatal("%s", message);
    }
}

void clickValue(QTreeView *table, int row)
{
    auto *viewport = table->viewport();
    const QPoint pos = table->visualRect(table->model()->index(row, 0)).center();
    QMouseEvent press(QEvent::MouseButtonPress, pos, viewport->mapToGlobal(pos),
                      Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
    QApplication::sendEvent(viewport, &press);
    QMouseEvent release(QEvent::MouseButtonRelease, pos, viewport->mapToGlobal(pos),
                        Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
    QApplication::sendEvent(viewport, &release);
    QCoreApplication::processEvents();
}

void run()
{
    auto *cf = CaptureFile::globalCapFile();
    if (!mainApp || !mainApp->isInitialized() || !cf->current_frame) {
        QTimer::singleShot(20, run);
        return;
    }
    auto *window = mainApp->mainWindow();
    mainApp->loadLanguage(QStringLiteral("zh_CN"));
    auto *tree = window->findChild<ProtoTree *>();
    require(tree && cf->displayed_count == 3, "Three packets should be displayed");
    tree->goToHfid(proto_registrar_get_id_byname("dns.qry.name"));
    require(tree->currentIndex().isValid(), "DNS question name should be selectable");
    const QPoint pos = tree->visualRect(tree->currentIndex()).center();
    QContextMenuEvent event(QContextMenuEvent::Mouse, pos, tree->viewport()->mapToGlobal(pos));
    QApplication::sendEvent(tree->viewport(), &event);
    auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget());
    require(menu, "Expected packet details context menu");
    QAction *show = nullptr;
    for (auto *action : menu->actions()) {
        if (action->text() == QStringLiteral("查看值分布…")) {
            show = action;
            break;
        }
    }
    require(show && show->isEnabled(), "Distribution action should be enabled for DNS names");
    menu->hide();
    show->trigger();
    QCoreApplication::processEvents();

    auto *dialog = window->findChild<DistributionDialog *>();
    require(dialog, "Field context menu should open the distribution");
    auto *model = dialog->findChild<DistributionModel *>();
    auto *table = dialog->findChild<QTreeView *>("distributionTreeView");
    require(table && model && model->packets() == 2 && model->distinctValues() == 2,
            "Exclude packets outside the scope and packets without the field");
    table->sortByColumn(0, Qt::AscendingOrder);
    auto *sorted = table->model();
    require(sorted->index(0, 1).data().toInt() == 1 && sorted->index(0, 2).data(Qt::UserRole).toDouble() == 50,
            "Two copies of a in one packet count once, as 50 percent");
    require(sorted->index(1, 1).data().toInt() == 2 && sorted->index(1, 2).data(Qt::UserRole).toDouble() == 100,
            "Both packets have b");
    clickValue(table, 0);
    require(cf->displayed_count == 1 && cf->first_displayed == 1, "Click a to display packet 1");
    clickValue(table, 1);
    require(cf->displayed_count == 2 && cf->last_displayed == 2, "Switch to b to display packets 1 and 2");
    dialog->close();

    // Bind the reference to packet 1, then change the selection before opening
    // the distribution. Its filter must still refer to the original scope.
    require(cf_goto_frame(cf, 1, true), "Select the frame used as a filter reference");
    window->setDisplayFilter(QStringLiteral("frame.number <= $frame.number + 2"),
                             FilterAction::ActionApply, FilterAction::ActionTypePlain);
    QCoreApplication::processEvents();
    require(cf->displayed_count == 3 && cf_goto_frame(cf, 2, true), "Select another displayed packet");
    window->showDistributionDialog(QStringLiteral("dns.qry.name"), true);
    QCoreApplication::processEvents();
    dialog = nullptr;
    for (auto *candidate : window->findChildren<DistributionDialog *>()) {
        if (candidate->isVisible()) {
            dialog = candidate;
        }
    }
    require(dialog, "Expected a distribution for the bound filter");
    model = dialog->findChild<DistributionModel *>();
    require(model && model->packets() == 2 && model->distinctValues() == 2,
            "Reopening a bound filter must not admit packet 4");
    table = dialog->findChild<QTreeView *>("distributionTreeView");
    table->sortByColumn(0, Qt::AscendingOrder);
    clickValue(table, 0);
    require(cf->displayed_count == 1 && cf->first_displayed == 1, "Drill down within the bound scope");
    dialog->close();
    QCoreApplication::exit(0);
}

void schedule() { QTimer::singleShot(0, run); }
}

Q_COREAPP_STARTUP_FUNCTION(schedule)
int main(int argc, char **argv) { return wireshark_application_main(argc, argv); }
