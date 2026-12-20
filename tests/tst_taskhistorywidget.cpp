/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: Rainer Größlinger
 */

#include "hashcatquerytesthelpers.h"
#include "potfiletesthelpers.h"
#include "settingsmanager.h"
#include "taskhistorystore.h"
#include "taskhistorywidget.h"
#include "testenvironment.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QMessageBox>
#include <QPromise>
#include <QPushButton>
#include <QSignalSpy>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QTest>
#include <QTextEdit>
#include <QTimeZone>
#include <QTimer>
#include <QUuid>

#include <memory>

namespace
{
struct QueryRequest {
    QString program;
    QStringList args;
    int timeout = 0;
    HashcatRunner::CancelToken cancel;
    std::shared_ptr<QPromise<HashcatResult>> promise;
};

HashcatRunner::Query recordQueries(QList<QueryRequest> &requests)
{
    return [&requests](const QString &program, const QStringList &args, int timeout,
                       const HashcatRunner::CancelToken &cancel) {
        auto promise = std::make_shared<QPromise<HashcatResult>>();
        promise->start();
        auto future = promise->future();
        requests.append(QueryRequest{program, args, timeout, cancel, std::move(promise)});
        return future;
    };
}

void reply(const QueryRequest &request, const HashcatResult &result)
{
    const auto promise = request.promise;
    promise->addResult(result);
    promise->finish();
}

TaskHistoryEntry task(const QString &program, const QString &name, qint64 timeOffset = 0)
{
    TaskHistoryEntry entry;
    entry.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    entry.submittedAt = QDateTime::fromSecsSinceEpoch(1700000000 + timeOffset, QTimeZone::UTC);
    entry.hashcatPath = program;
    entry.hashInput = name + QStringLiteral("-hash");
    entry.queryHashInput = entry.hashInput;
    entry.hashModeName = QStringLiteral("MD5");
    entry.parse.hashType = 0;
    entry.command = QStringLiteral("hashcat <saved-%1> --session %1").arg(name);
    entry.session = name;
    entry.snapshotNote = QStringLiteral("<saved input %1>").arg(name);
    return entry;
}

QTableWidget *tasks(TaskHistoryWidget &widget)
{
    return widget.findChild<QTableWidget *>(QString(AppConstants::TaskHistory::TasksObjectName));
}

QTableWidget *recovered(TaskHistoryWidget &widget)
{
    return widget.findChild<QTableWidget *>(
        QString(AppConstants::TaskHistory::RecoveredObjectName));
}

QTextEdit *status(TaskHistoryWidget &widget)
{
    return widget.findChild<QTextEdit *>(QString(AppConstants::TaskHistory::StatusObjectName));
}

QTextEdit *command(TaskHistoryWidget &widget)
{
    return widget.findChild<QTextEdit *>(QString(AppConstants::TaskHistory::CommandObjectName));
}

QPushButton *refresh(TaskHistoryWidget &widget)
{
    return widget.findChild<QPushButton *>(QString(AppConstants::TaskHistory::RefreshObjectName));
}

QPushButton *cancel(TaskHistoryWidget &widget)
{
    return widget.findChild<QPushButton *>(QString(AppConstants::TaskHistory::CancelObjectName));
}

QPushButton *removeButton(TaskHistoryWidget &widget)
{
    return widget.findChild<QPushButton *>(QString(AppConstants::TaskHistory::RemoveObjectName));
}

QPushButton *clearButton(TaskHistoryWidget &widget)
{
    return widget.findChild<QPushButton *>(QString(AppConstants::TaskHistory::ClearObjectName));
}

struct ClearConfirmation {
    bool seen = false;
    bool defaultNo = false;
    Qt::TextFormat textFormat = Qt::AutoText;
};

ClearConfirmation clearWithAnswer(TaskHistoryWidget &widget, QMessageBox::StandardButton answer)
{
    ClearConfirmation confirmation;
    QTimer timer;
    timer.setInterval(10);
    QObject::connect(&timer, &QTimer::timeout, &timer, [&] {
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (!box) {
            return;
        }
        confirmation.seen = true;
        confirmation.defaultNo = box->defaultButton() == box->button(QMessageBox::No);
        confirmation.textFormat = box->textFormat();
        box->button(answer)->click();
    });
    timer.start();
    clearButton(widget)->click();
    timer.stop();
    return confirmation;
}

int rowFor(TaskHistoryWidget &widget, const QString &id)
{
    QTableWidget *table = tasks(widget);
    for (int row = 0; row < table->rowCount(); ++row) {
        if (table->item(row, 0)->data(Qt::UserRole).toString() == id) {
            return row;
        }
    }
    return -1;
}

TaskHistoryEntry savedTask(const QString &directory, const QString &id)
{
    const auto entries = TaskHistoryStore(directory).entries();
    for (const TaskHistoryEntry &entry : entries) {
        if (entry.id == id) {
            return entry;
        }
    }
    return {};
}

void select(TaskHistoryWidget &widget, const QString &id)
{
    const int row = rowFor(widget, id);
    QVERIFY(row >= 0);
    tasks(widget)->setCurrentCell(row, 0);
    tasks(widget)->selectRow(row);
}
} // namespace

class TestTaskHistoryWidget : public QObject
{
    Q_OBJECT

private slots:
    void init();
    void recordAddedSelectsWithoutQuerying();
    void refreshUsesTheCapturedContext();
    void selectionChangeIgnoresAnOldReply();
    void cancelKeepsThePreviousRecovery();
    void failureKeepsThePreviousRecovery();
    void cachedRecoverySurvivesRestart();
    void disabledPotfileAndAutoDetectStartNoQuery();
    void missingCapturedFileIsNotQueriedAsALiteral();
    void leftFailureLeavesTheRemainingCountUnknown();
    void successfulQueryIsVisibleWhenCacheWriteFails();
    void deleteSelectedUpdatesTheListAndButtons();
    void clearRequiresConfirmationAndClearsDetails();
    void deletionInvalidatesLateReplies_data();
    void deletionInvalidatesLateReplies();
    void failedDeletionKeepsTheListAndDiagnostic_data();
    void failedDeletionKeepsTheListAndDiagnostic();
    void deletionInAnotherWindowDoesNotRestoreTheRecord();
    void deletingAnAlreadyRemovedRecordUpdatesTheList();
};

void TestTaskHistoryWidget::init()
{
    TestEnvironment::resetSettings();
}

void TestTaskHistoryWidget::recordAddedSelectsWithoutQuerying()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    const QString program = fakeProgram(dir);
    const auto first = task(program, QStringLiteral("first"));
    const auto newest = task(program, QStringLiteral("newest"), 20);
    QVERIFY2(store.append(first), qPrintable(store.error()));
    QVERIFY2(store.append(newest), qPrintable(store.error()));
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);

    QCOMPARE(tasks(widget)->rowCount(), 2);
    QCOMPARE(rowFor(widget, newest.id), 0);
    QCOMPARE(rowFor(widget, first.id), 1);
    QCOMPARE(tasks(widget)->item(0, 4)->text(), QStringLiteral("Not checked"));
    QVERIFY(status(widget)->toPlainText().contains(QStringLiteral("Remaining: Not checked")));
    QCOMPARE(command(widget)->toPlainText(), newest.command);

    const auto middle = task(program, QStringLiteral("middle"), 10);
    QVERIFY2(store.append(middle), qPrintable(store.error()));
    widget.recordAdded(middle.id);
    QCOMPARE(tasks(widget)->rowCount(), 3);
    QCOMPARE(tasks(widget)->currentRow(), 1);
    QCOMPARE(command(widget)->toPlainText(), middle.command);
    QVERIFY(status(widget)->toPlainText().contains(middle.snapshotNote));
    QVERIFY(command(widget)->isReadOnly());
    QVERIFY(status(widget)->isReadOnly());
    QVERIFY(!command(widget)->acceptRichText());
    QVERIFY(requests.isEmpty());
    QVERIFY(refresh(widget)->isEnabled());
    QVERIFY(!cancel(widget)->isEnabled());
}

void TestTaskHistoryWidget::refreshUsesTheCapturedContext()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    auto entry = task(fakeProgram(dir), QStringLiteral("captured"));
    entry.hashInput = QStringLiteral("original-relative.hash");
    entry.queryHashInput = dir.filePath(QStringLiteral("snapshot.hash"));
    entry.hashInputIsFile = true;
    QVERIFY(TestEnvironment::writeFile(entry.queryHashInput));
    entry.parse.hashType = AppConstants::Hashcat::RecipeHashType;
    entry.parse.hashRecipe = QStringLiteral("md5($pass)");
    entry.parse.hexSalt = true;
    entry.parse.username = true;
    entry.potfilePath = dir.filePath(QStringLiteral("captured.potfile"));
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    SettingsManager::instance().setKey(AppConstants::SettingsKeys::HashcatPath,
                                       QStringLiteral("changed-program.exe"));
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    refresh(widget)->click();

    QCOMPARE(requests.size(), 1);
    QCOMPARE(requests.front().program, entry.hashcatPath);
    const QStringList &args = requests.front().args;
    QVERIFY(args.contains(QStringLiteral("--show")));
    QVERIFY(args.contains(QStringLiteral("--json")));
    QCOMPARE(args.value(args.indexOf(QStringLiteral("-m")) + 1), QStringLiteral("4000"));
    QCOMPARE(args.value(args.indexOf(QStringLiteral("--hash-recipe")) + 1), entry.parse.hashRecipe);
    QVERIFY(args.contains(QStringLiteral("--hex-salt")));
    QVERIFY(args.contains(QStringLiteral("--username")));
    QCOMPARE(args.value(args.indexOf(QStringLiteral("--potfile-path")) + 1), entry.potfilePath);
    QCOMPARE(args.last(), entry.queryHashInput);
    QVERIFY(!args.contains(entry.hashInput));
    QVERIFY(!refresh(widget)->isEnabled());
    QVERIFY(cancel(widget)->isEnabled());

    reply(requests.front(),
          normalResult(showLine(QByteArrayLiteral("hash"), QByteArrayLiteral("<password>"),
                                QStringLiteral("<user>"))));
    QTRY_COMPARE_WITH_TIMEOUT(requests.size(), 2, 5000);
    QCOMPARE(requests.at(1).program, entry.hashcatPath);
    QVERIFY(requests.at(1).args.contains(QStringLiteral("--left")));
    QCOMPARE(requests.at(1).args.last(), entry.queryHashInput);
    QVERIFY(requests.at(1).args.contains(entry.potfilePath));
    reply(requests.at(1), normalResult(leftLine()));
    QTRY_VERIFY_WITH_TIMEOUT(refresh(widget)->isEnabled(), 5000);

    QCOMPARE(tasks(widget)->item(0, 4)->text(), QStringLiteral("1"));
    QCOMPARE(recovered(widget)->rowCount(), 1);
    QCOMPARE(recovered(widget)->item(0, 1)->text(), QStringLiteral("<password>"));
    QCOMPARE(recovered(widget)->item(0, 2)->text(), QStringLiteral("<user>"));
    const auto saved = savedTask(directory, entry.id);
    QCOMPARE(saved.cracked, 1);
    QCOMPARE(saved.left, 1);
    QVERIFY(saved.checkedAt.isValid());
    QCOMPARE(saved.recovered.front().plain, QStringLiteral("<password>"));
}

void TestTaskHistoryWidget::selectionChangeIgnoresAnOldReply()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    const QString program = fakeProgram(dir);
    const auto old = task(program, QStringLiteral("old"));
    const auto current = task(program, QStringLiteral("current"), 20);
    QVERIFY2(store.append(old), qPrintable(store.error()));
    QVERIFY2(store.append(current), qPrintable(store.error()));
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    select(widget, old.id);
    refresh(widget)->click();
    QCOMPARE(requests.size(), 1);
    QSignalSpy oldFinished(widget.findChild<PotfileCheck *>(), &PotfileCheck::finished);
    reply(requests.front(),
          normalResult(showLine(QByteArrayLiteral("old-hash"), QByteArrayLiteral("old-password"))));
    QTRY_COMPARE_WITH_TIMEOUT(requests.size(), 2, 5000);

    select(widget, current.id);
    QVERIFY(requests.at(1).cancel->load());
    refresh(widget)->click();
    QCOMPARE(requests.size(), 3);
    reply(requests.at(2), normalResult(showLine(QByteArrayLiteral("current-hash"),
                                                QByteArrayLiteral("current-password"))));
    QTRY_COMPARE_WITH_TIMEOUT(requests.size(), 4, 5000);
    reply(requests.at(3), normalResult());
    QTRY_VERIFY_WITH_TIMEOUT(refresh(widget)->isEnabled(), 5000);
    QCOMPARE(recovered(widget)->item(0, 1)->text(), QStringLiteral("current-password"));

    // The old worker ignores its cancellation token and still answers successfully.
    reply(requests.at(1), normalResult());
    QTRY_COMPARE_WITH_TIMEOUT(oldFinished.count(), 1, 5000);
    QCOMPARE(command(widget)->toPlainText(), current.command);
    QCOMPARE(recovered(widget)->item(0, 1)->text(), QStringLiteral("current-password"));
    QCOMPARE(savedTask(directory, old.id).cracked, -1);
    QCOMPARE(savedTask(directory, current.id).cracked, 1);
}

void TestTaskHistoryWidget::cancelKeepsThePreviousRecovery()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    const auto entry = task(fakeProgram(dir), QStringLiteral("cancel"));
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    const PotfileShowParser::Entries cached{{QStringLiteral("cached-hash"),
                                             QStringLiteral("cached-password"),
                                             {},
                                             false,
                                             false,
                                             false}};
    QVERIFY2(store.updateRecovery(entry.id, okCheckResult(cached, 7)), qPrintable(store.error()));
    const QDateTime checkedAt = store.entries().front().checkedAt;
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    refresh(widget)->click();
    QCOMPARE(requests.size(), 1);
    QSignalSpy canceledFinished(widget.findChild<PotfileCheck *>(), &PotfileCheck::finished);
    cancel(widget)->click();

    QVERIFY(requests.front().cancel->load());
    QVERIFY(refresh(widget)->isEnabled());
    QVERIFY(!cancel(widget)->isEnabled());
    QVERIFY(status(widget)->toPlainText().contains(QStringLiteral("canceled")));
    reply(requests.front(), normalResult(showLine()));
    QTRY_COMPARE_WITH_TIMEOUT(canceledFinished.count(), 1, 5000);
    QCOMPARE(recovered(widget)->item(0, 1)->text(), QStringLiteral("cached-password"));
    QCOMPARE(requests.size(), 1);
    const auto saved = savedTask(directory, entry.id);
    QCOMPARE(saved.cracked, 1);
    QCOMPARE(saved.left, 7);
    QCOMPARE(saved.checkedAt, checkedAt);
}

void TestTaskHistoryWidget::failureKeepsThePreviousRecovery()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    const auto entry = task(fakeProgram(dir), QStringLiteral("failure"));
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    const PotfileShowParser::Entries cached{{QStringLiteral("cached-hash"),
                                             QStringLiteral("cached-password"),
                                             {},
                                             false,
                                             false,
                                             false}};
    QVERIFY2(store.updateRecovery(entry.id, okCheckResult(cached, 4)), qPrintable(store.error()));
    const QDateTime checkedAt = store.entries().front().checkedAt;
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    QSignalSpy warning(&widget, &TaskHistoryWidget::warningRequested);
    refresh(widget)->click();
    QCOMPARE(requests.size(), 1);
    reply(requests.front(), failedResult(1, QString(), QStringLiteral("<query failed>")));
    QTRY_COMPARE_WITH_TIMEOUT(warning.count(), 1, 5000);

    QCOMPARE(status(widget)->toPlainText().contains(QStringLiteral("<query failed>")), true);
    QCOMPARE(tasks(widget)->item(0, 4)->text(), QStringLiteral("1"));
    QCOMPARE(recovered(widget)->item(0, 1)->text(), QStringLiteral("cached-password"));
    QVERIFY(refresh(widget)->isEnabled());
    const auto saved = savedTask(directory, entry.id);
    QCOMPARE(saved.cracked, 1);
    QCOMPARE(saved.left, 4);
    QCOMPARE(saved.checkedAt, checkedAt);
    QCOMPARE(saved.recovered.front().plain, QStringLiteral("cached-password"));
}

void TestTaskHistoryWidget::cachedRecoverySurvivesRestart()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    const auto entry = task(fakeProgram(dir), QStringLiteral("restart"));
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    const PotfileShowParser::Entries cached{
        {QStringLiteral("hash-empty"), {}, {}, true, false, false},
        {QStringLiteral("hash-encrypted"), QStringLiteral("$HCENC$secret"),
         QStringLiteral("encrypted-user"), false, true, false},
        {QStringLiteral("<file.hc22000>"), QStringLiteral("<plain-password>"),
         QStringLiteral("<plain-user>"), false, false, true}};
    auto result = okCheckResult(cached, 2);
    result.diagnostic = QStringLiteral("<saved recovery diagnostic>");
    result.malformedCount = 2;
    QVERIFY2(store.updateRecovery(entry.id, result), qPrintable(store.error()));
    QList<QueryRequest> requests;
    {
        TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
        QCOMPARE(recovered(widget)->rowCount(), 3);
        QVERIFY(status(widget)->toPlainText().contains(result.diagnostic));
        widget.reload();
        QVERIFY(status(widget)->toPlainText().contains(result.diagnostic));
    }
    TaskHistoryWidget reopened(nullptr, recordQueries(requests), directory);
    QCOMPARE(recovered(reopened)->rowCount(), 3);
    QCOMPARE(recovered(reopened)->item(0, 1)->text(), QString());
    QCOMPARE(recovered(reopened)->item(0, 3)->text(), QStringLiteral("Empty password"));
    QCOMPARE(recovered(reopened)->item(1, 1)->text(), QStringLiteral("$HCENC$secret"));
    QCOMPARE(recovered(reopened)->item(1, 3)->text(), QStringLiteral("Encrypted password"));
    QCOMPARE(recovered(reopened)->item(2, 0)->text(), QStringLiteral("<file.hc22000>"));
    QCOMPARE(recovered(reopened)->item(2, 1)->text(), QStringLiteral("<plain-password>"));
    QCOMPARE(recovered(reopened)->item(2, 2)->text(), QStringLiteral("<plain-user>"));
    QCOMPARE(recovered(reopened)->item(2, 3)->text(), QStringLiteral("Hash file"));
    QVERIFY(status(reopened)->toPlainText().contains(QStringLiteral("Cracked: 3 · Remaining: 2")));
    QCOMPARE(status(reopened)->toPlainText().count(result.diagnostic), 1);
    QCOMPARE(status(reopened)->toPlainText().count(
                 QStringLiteral("Some result lines could not be parsed (2).")),
             1);
    QVERIFY(requests.isEmpty());
}

void TestTaskHistoryWidget::disabledPotfileAndAutoDetectStartNoQuery()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    auto disabled = task(fakeProgram(dir), QStringLiteral("disabled"));
    disabled.potfileEnabled = false;
    auto autodetect = task(disabled.hashcatPath, QStringLiteral("autodetect"), 10);
    autodetect.parse.hashType = AppConstants::Hashcat::AutoDetectHashType;
    QVERIFY2(store.append(disabled), qPrintable(store.error()));
    QVERIFY2(store.append(autodetect), qPrintable(store.error()));
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    QSignalSpy warning(&widget, &TaskHistoryWidget::warningRequested);
    select(widget, disabled.id);
    refresh(widget)->click();
    QCOMPARE(warning.count(), 1);
    QVERIFY(status(widget)->toPlainText().contains(QStringLiteral("disabled")));
    select(widget, autodetect.id);
    refresh(widget)->click();
    QCOMPARE(warning.count(), 2);
    QVERIFY(status(widget)->toPlainText().contains(QStringLiteral("before submitting a task")));
    QVERIFY(requests.isEmpty());
    QCOMPARE(savedTask(directory, disabled.id).cracked, -1);
    QCOMPARE(savedTask(directory, autodetect.id).cracked, -1);
}

void TestTaskHistoryWidget::missingCapturedFileIsNotQueriedAsALiteral()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    const QString program = fakeProgram(dir);
    auto missing = task(program, QStringLiteral("missing"));
    missing.hashInput = dir.filePath(QStringLiteral("original.hash"));
    missing.queryHashInput = missing.hashInput;
    missing.hashInputIsFile = true;
    auto folder = task(program, QStringLiteral("folder"), 10);
    folder.queryHashInput = dir.path();
    folder.hashInputIsFile = true;
    auto literal = task(program, QStringLiteral("literal"), 20);
    literal.hashInput = QStringLiteral("$2a$05$some/hash/with/slashes");
    literal.queryHashInput = literal.hashInput;
    QVERIFY2(store.append(missing), qPrintable(store.error()));
    QVERIFY2(store.append(folder), qPrintable(store.error()));
    QVERIFY2(store.append(literal), qPrintable(store.error()));
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    QSignalSpy warning(&widget, &TaskHistoryWidget::warningRequested);
    select(widget, missing.id);
    refresh(widget)->click();
    QCOMPARE(warning.count(), 1);
    QVERIFY(status(widget)->toPlainText().contains(missing.queryHashInput));
    select(widget, folder.id);
    refresh(widget)->click();
    QCOMPARE(warning.count(), 2);
    QVERIFY(requests.isEmpty());

    select(widget, literal.id);
    refresh(widget)->click();
    QCOMPARE(requests.size(), 1);
    QCOMPARE(requests.front().args.last(), literal.hashInput);
    reply(requests.front(), normalResult());
    QTRY_COMPARE_WITH_TIMEOUT(requests.size(), 2, 5000);
    reply(requests.at(1), normalResult(leftLine()));
    QTRY_VERIFY_WITH_TIMEOUT(refresh(widget)->isEnabled(), 5000);
    QCOMPARE(savedTask(directory, literal.id).cracked, 0);
    QCOMPARE(savedTask(directory, missing.id).cracked, -1);
}

void TestTaskHistoryWidget::leftFailureLeavesTheRemainingCountUnknown()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    const auto entry = task(fakeProgram(dir), QStringLiteral("left-failure"));
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    QSignalSpy warning(&widget, &TaskHistoryWidget::warningRequested);
    refresh(widget)->click();
    QCOMPARE(requests.size(), 1);
    reply(requests.front(), normalResult(showLine()));
    QTRY_COMPARE_WITH_TIMEOUT(requests.size(), 2, 5000);
    reply(requests.at(1), failedResult(1, QString(), QStringLiteral("left failed")));
    QTRY_COMPARE_WITH_TIMEOUT(warning.count(), 1, 5000);

    QCOMPARE(tasks(widget)->item(0, 4)->text(), QStringLiteral("1"));
    QVERIFY(status(widget)->toPlainText().contains(QStringLiteral("Remaining: Unknown")));
    QCOMPARE(recovered(widget)->rowCount(), 1);
    const auto saved = savedTask(directory, entry.id);
    QCOMPARE(saved.cracked, 1);
    QCOMPARE(saved.left, -1);
    QVERIFY(saved.checkedAt.isValid());
}

void TestTaskHistoryWidget::successfulQueryIsVisibleWhenCacheWriteFails()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    const auto entry = task(fakeProgram(dir), QStringLiteral("save-failure"));
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    QSignalSpy warning(&widget, &TaskHistoryWidget::warningRequested);
    refresh(widget)->click();
    QCOMPARE(requests.size(), 1);
    reply(requests.front(),
          normalResult(showLine(QByteArrayLiteral("new-hash"), QByteArrayLiteral("new-password"))
                       + QStringLiteral("\nnot-json\n")));
    QTRY_COMPARE_WITH_TIMEOUT(requests.size(), 2, 5000);
    const QString filePath = QDir(directory).filePath(QString(AppConstants::TaskHistory::FileName));
    const QByteArray corrupted = QByteArrayLiteral("{broken history");
    QVERIFY(TestEnvironment::writeFile(filePath, corrupted));
    reply(requests.at(1), normalResult());
    QTRY_COMPARE_WITH_TIMEOUT(warning.count(), 1, 5000);

    QCOMPARE(tasks(widget)->item(0, 4)->text(), QStringLiteral("1"));
    QCOMPARE(recovered(widget)->rowCount(), 1);
    QCOMPARE(recovered(widget)->item(0, 1)->text(), QStringLiteral("new-password"));
    QVERIFY(status(widget)->toPlainText().contains(QStringLiteral("not valid JSON")));
    QVERIFY(status(widget)->toPlainText().contains(
        QStringLiteral("Some result lines could not be parsed (1).")));
    QVERIFY(status(widget)->toPlainText().contains(QStringLiteral("Remaining: 0")));
    QVERIFY(refresh(widget)->isEnabled());
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(file.readAll(), corrupted);
}

void TestTaskHistoryWidget::deleteSelectedUpdatesTheListAndButtons()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    QVERIFY(!removeButton(widget)->isEnabled());
    QVERIFY(!clearButton(widget)->isEnabled());

    const QString program = fakeProgram(dir);
    const auto first = task(program, QStringLiteral("first"), 20);
    const auto second = task(program, QStringLiteral("second"));
    QVERIFY2(store.append(first), qPrintable(store.error()));
    QVERIFY2(store.append(second), qPrintable(store.error()));
    const PotfileShowParser::Entries cached{
        {QStringLiteral("first-hash"), QStringLiteral("first-password"), {}, false, false, false}};
    QVERIFY2(store.updateRecovery(first.id, okCheckResult(cached)), qPrintable(store.error()));
    widget.recordAdded(first.id);
    QVERIFY(removeButton(widget)->isEnabled());
    QVERIFY(clearButton(widget)->isEnabled());
    QCOMPARE(recovered(widget)->rowCount(), 1);

    tasks(widget)->clearSelection();
    QVERIFY(!removeButton(widget)->isEnabled());
    QVERIFY(clearButton(widget)->isEnabled());
    QCOMPARE(command(widget)->toPlainText(), QString());
    select(widget, first.id);
    removeButton(widget)->click();
    QCOMPARE(tasks(widget)->rowCount(), 1);
    QCOMPARE(rowFor(widget, first.id), -1);
    QCOMPARE(rowFor(widget, second.id), 0);
    QCOMPARE(command(widget)->toPlainText(), second.command);
    QCOMPARE(recovered(widget)->rowCount(), 0);
    QCOMPARE(TaskHistoryStore(directory).entries().size(), 1);

    removeButton(widget)->click();
    QCOMPARE(tasks(widget)->rowCount(), 0);
    QCOMPARE(command(widget)->toPlainText(), QString());
    QCOMPARE(recovered(widget)->rowCount(), 0);
    QCOMPARE(status(widget)->toPlainText(), QStringLiteral("No task history."));
    QVERIFY(!removeButton(widget)->isEnabled());
    QVERIFY(!clearButton(widget)->isEnabled());
    QVERIFY(!refresh(widget)->isEnabled());
    QVERIFY(TaskHistoryStore(directory).entries().isEmpty());
    QVERIFY(requests.isEmpty());
}

void TestTaskHistoryWidget::clearRequiresConfirmationAndClearsDetails()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    const QString program = fakeProgram(dir);
    const auto first = task(program, QStringLiteral("first"), 20);
    const auto second = task(program, QStringLiteral("second"));
    QVERIFY2(store.append(first), qPrintable(store.error()));
    QVERIFY2(store.append(second), qPrintable(store.error()));
    const PotfileShowParser::Entries cached{
        {QStringLiteral("first-hash"), QStringLiteral("first-password"), {}, false, false, false}};
    QVERIFY2(store.updateRecovery(first.id, okCheckResult(cached)), qPrintable(store.error()));
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);

    const auto rejected = clearWithAnswer(widget, QMessageBox::No);
    QVERIFY(rejected.seen);
    QVERIFY(rejected.defaultNo);
    QCOMPARE(rejected.textFormat, Qt::PlainText);
    QCOMPARE(tasks(widget)->rowCount(), 2);
    QCOMPARE(command(widget)->toPlainText(), first.command);
    QCOMPARE(recovered(widget)->rowCount(), 1);
    QCOMPARE(TaskHistoryStore(directory).entries().size(), 2);

    const auto accepted = clearWithAnswer(widget, QMessageBox::Yes);
    QVERIFY(accepted.seen);
    QVERIFY(accepted.defaultNo);
    QCOMPARE(tasks(widget)->rowCount(), 0);
    QCOMPARE(command(widget)->toPlainText(), QString());
    QCOMPARE(recovered(widget)->rowCount(), 0);
    QCOMPARE(status(widget)->toPlainText(), QStringLiteral("No task history."));
    QVERIFY(!removeButton(widget)->isEnabled());
    QVERIFY(!clearButton(widget)->isEnabled());
    QVERIFY(TaskHistoryStore(directory).entries().isEmpty());
    QVERIFY(requests.isEmpty());
}

void TestTaskHistoryWidget::deletionInvalidatesLateReplies_data()
{
    QTest::addColumn<bool>("all");
    QTest::newRow("selected") << false;
    QTest::newRow("all") << true;
}

void TestTaskHistoryWidget::deletionInvalidatesLateReplies()
{
    QFETCH(bool, all);
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    const QString program = fakeProgram(dir);
    const auto first = task(program, QStringLiteral("first"), 20);
    const auto second = task(program, QStringLiteral("second"));
    QVERIFY2(store.append(first), qPrintable(store.error()));
    QVERIFY2(store.append(second), qPrintable(store.error()));
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    refresh(widget)->click();
    QCOMPARE(requests.size(), 1);
    QSignalSpy oldFinished(widget.findChild<PotfileCheck *>(), &PotfileCheck::finished);
    reply(requests.front(), normalResult(showLine()));
    QTRY_COMPARE_WITH_TIMEOUT(requests.size(), 2, 5000);
    if (all) {
        QVERIFY(clearWithAnswer(widget, QMessageBox::Yes).seen);
    } else {
        removeButton(widget)->click();
    }
    QVERIFY(requests.at(1).cancel->load());
    QVERIFY(!cancel(widget)->isEnabled());
    reply(requests.at(1), normalResult());
    QTRY_COMPARE_WITH_TIMEOUT(oldFinished.count(), 1, 5000);

    QCOMPARE(tasks(widget)->rowCount(), all ? 0 : 1);
    QCOMPARE(rowFor(widget, first.id), -1);
    QCOMPARE(recovered(widget)->rowCount(), 0);
    QCOMPARE(TaskHistoryStore(directory).entries().size(), all ? 0 : 1);
    QCOMPARE(requests.size(), 2);
}

void TestTaskHistoryWidget::failedDeletionKeepsTheListAndDiagnostic_data()
{
    QTest::addColumn<bool>("all");
    QTest::newRow("selected") << false;
    QTest::newRow("all") << true;
}

void TestTaskHistoryWidget::failedDeletionKeepsTheListAndDiagnostic()
{
    QFETCH(bool, all);
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore store(directory);
    const QString program = fakeProgram(dir);
    const auto first = task(program, QStringLiteral("first"), 20);
    const auto second = task(program, QStringLiteral("second"));
    QVERIFY2(store.append(first), qPrintable(store.error()));
    QVERIFY2(store.append(second), qPrintable(store.error()));
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    QSignalSpy warning(&widget, &TaskHistoryWidget::warningRequested);
    refresh(widget)->click();
    QCOMPARE(requests.size(), 1);
    QSignalSpy oldFinished(widget.findChild<PotfileCheck *>(), &PotfileCheck::finished);
    const QString path = QDir(directory).filePath(QString(AppConstants::TaskHistory::FileName));
    const QByteArray corrupted = QByteArrayLiteral("{broken history");
    QVERIFY(TestEnvironment::writeFile(path, corrupted));
    if (all) {
        QVERIFY(clearWithAnswer(widget, QMessageBox::Yes).seen);
    } else {
        removeButton(widget)->click();
    }
    QCOMPARE(warning.count(), 1);
    QVERIFY(requests.front().cancel->load());
    QCOMPARE(tasks(widget)->rowCount(), 2);
    QCOMPARE(command(widget)->toPlainText(), first.command);
    QVERIFY(status(widget)->toPlainText().contains(QStringLiteral("not valid JSON")));
    QVERIFY(removeButton(widget)->isEnabled());
    QVERIFY(clearButton(widget)->isEnabled());
    QVERIFY(refresh(widget)->isEnabled());
    reply(requests.front(), normalResult(showLine()));
    QTRY_COMPARE_WITH_TIMEOUT(oldFinished.count(), 1, 5000);
    QCOMPARE(tasks(widget)->rowCount(), 2);
    QFile file(path);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(file.readAll(), corrupted);
}

void TestTaskHistoryWidget::deletionInAnotherWindowDoesNotRestoreTheRecord()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore otherWindow(directory);
    const QString program = fakeProgram(dir);
    const auto first = task(program, QStringLiteral("first"), 20);
    const auto second = task(program, QStringLiteral("second"));
    QVERIFY2(otherWindow.append(first), qPrintable(otherWindow.error()));
    QVERIFY2(otherWindow.append(second), qPrintable(otherWindow.error()));
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    QSignalSpy warning(&widget, &TaskHistoryWidget::warningRequested);
    refresh(widget)->click();
    QCOMPARE(requests.size(), 1);
    reply(requests.front(), normalResult(showLine()));
    QTRY_COMPARE_WITH_TIMEOUT(requests.size(), 2, 5000);
    QVERIFY2(otherWindow.remove(first.id), qPrintable(otherWindow.error()));
    reply(requests.at(1), normalResult());
    QTRY_COMPARE_WITH_TIMEOUT(warning.count(), 1, 5000);

    QCOMPARE(tasks(widget)->rowCount(), 1);
    QCOMPARE(rowFor(widget, first.id), -1);
    QCOMPARE(command(widget)->toPlainText(), second.command);
    QCOMPARE(recovered(widget)->rowCount(), 0);
    QVERIFY(status(widget)->toPlainText().contains(QStringLiteral("not found")));
    QCOMPARE(TaskHistoryStore(directory).entries().size(), 1);
}

void TestTaskHistoryWidget::deletingAnAlreadyRemovedRecordUpdatesTheList()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString directory = dir.filePath(QStringLiteral("history"));
    TaskHistoryStore otherWindow(directory);
    const QString program = fakeProgram(dir);
    const auto first = task(program, QStringLiteral("first"), 20);
    const auto second = task(program, QStringLiteral("second"));
    QVERIFY2(otherWindow.append(first), qPrintable(otherWindow.error()));
    QVERIFY2(otherWindow.append(second), qPrintable(otherWindow.error()));
    QList<QueryRequest> requests;
    TaskHistoryWidget widget(nullptr, recordQueries(requests), directory);
    QSignalSpy warning(&widget, &TaskHistoryWidget::warningRequested);
    QVERIFY2(otherWindow.remove(first.id), qPrintable(otherWindow.error()));
    removeButton(widget)->click();

    QCOMPARE(warning.count(), 1);
    QCOMPARE(tasks(widget)->rowCount(), 1);
    QCOMPARE(rowFor(widget, first.id), -1);
    QCOMPARE(command(widget)->toPlainText(), second.command);
    QCOMPARE(recovered(widget)->rowCount(), 0);
    QVERIFY(status(widget)->toPlainText().contains(QStringLiteral("not found")));
    QVERIFY(removeButton(widget)->isEnabled());
    QVERIFY(clearButton(widget)->isEnabled());
    QCOMPARE(TaskHistoryStore(directory).entries().size(), 1);
    QVERIFY(requests.isEmpty());
}

int main(int argc, char *argv[])
{
    TestTaskHistoryWidget test;
    return TestEnvironment::run(&test, argc, argv, /*needsGui=*/true);
}

#include "tst_taskhistorywidget.moc"
