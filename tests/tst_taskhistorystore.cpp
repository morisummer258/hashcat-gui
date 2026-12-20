/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "taskhistorystore.h"
#include "testenvironment.h"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLockFile>
#include <QTemporaryDir>
#include <QUuid>

namespace
{
namespace History = AppConstants::TaskHistory;

QString historyPath(const QTemporaryDir &directory)
{
    return directory.filePath(QString(History::FileName));
}

QByteArray contents(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }
    return file.readAll();
}

HashcatOptions literalOptions()
{
    HashcatOptions options;
    options.hashFile = QStringLiteral("$6$盐/完整哈希值");
    options.hashType = 4000;
    options.hashRecipe = QStringLiteral("自定义配方");
    options.hexSalt = true;
    options.ignoreUsername = true;
    options.session = QStringLiteral("任务会话");
    options.potfilePath = QStringLiteral("缓存/已恢复.potfile");
    return options;
}

TaskHistoryEntry prepareLiteral(TaskHistoryStore &store, const QTemporaryDir &directory)
{
    return store.prepare(literalOptions(), directory.filePath(QStringLiteral("hashcat.exe")),
                         QStringLiteral("自定义模式"),
                         QStringLiteral("hashcat --username 完整命令"));
}

PotfileCheckResult recoveredResult()
{
    PotfileCheckResult result;
    result.status = PotfileCheckResult::Status::Ok;
    result.cracked = 2;
    result.left = 3;
    result.entries = {{QStringLiteral("哈希一"), QStringLiteral("密碼🔑"), QStringLiteral("用户"),
                       false, false, false},
                      {QStringLiteral("binary.hash"), QString(), QString(), true, true, true}};
    return result;
}

QJsonObject documentObject(const QTemporaryDir &directory)
{
    return QJsonDocument::fromJson(contents(historyPath(directory))).object();
}
} // namespace

class TestTaskHistoryStore : public QObject
{
    Q_OBJECT

private slots:
    void roundTripsLiteralAndUnicode();
    void snapshotsFileBeforeTheOriginalIsRemoved();
    void snapshotFailureFallsBackWithoutBlockingPreparation();
    void unusableFilesArePreserved_data();
    void unusableFilesArePreserved();
    void successfulChecksUpdateCacheAndFailuresKeepIt();
    void separateInstancesMergeTasksAndRecovery();
    void discardOnlyRemovesUncommittedOwnedSnapshots();
    void capacityAndResultLimitsPreserveHistory();
    void oversizedHistoryIsNotLoadedOrRewritten();
    void anotherWriterDoesNotLoseHistory();
    void removesSelectedTaskAndItsOwnedSnapshot();
    void clearReloadsLatestHistoryAndPreservesOriginalFiles();
    void sharedAndUncommittedSnapshotsArePreserved();
    void unsafeSnapshotTargetsArePreserved();
    void deletionFailuresPreserveSnapshots();
};

void TestTaskHistoryStore::roundTripsLiteralAndUnicode()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    TaskHistoryStore store(directory.path());
    QVERIFY(store.error().isEmpty());
    TaskHistoryEntry entry = prepareLiteral(store, directory);
    QVERIFY(!entry.hashInputIsFile);
    QCOMPARE(entry.hashInput, literalOptions().hashFile);
    QCOMPARE(entry.queryHashInput, entry.hashInput);
    QCOMPARE(entry.potfilePath, directory.filePath(literalOptions().potfilePath));
    QVERIFY(entry.snapshotNote.isEmpty());
    QVERIFY2(store.append(entry), qPrintable(store.error()));

    TaskHistoryStore reloaded(directory.path());
    QVERIFY2(reloaded.error().isEmpty(), qPrintable(reloaded.error()));
    QCOMPARE(reloaded.entries().size(), 1);
    const TaskHistoryEntry saved = reloaded.entries().constFirst();
    QCOMPARE(saved.id, entry.id);
    QCOMPARE(saved.submittedAt, entry.submittedAt);
    QCOMPARE(saved.hashInput, entry.hashInput);
    QCOMPARE(saved.queryHashInput, entry.queryHashInput);
    QVERIFY(!saved.hashInputIsFile);
    QCOMPARE(saved.hashcatPath, entry.hashcatPath);
    QCOMPARE(saved.hashModeName, entry.hashModeName);
    QCOMPARE(saved.command, entry.command);
    QCOMPARE(saved.session, entry.session);
    QCOMPARE(saved.parse.hashType, 4000);
    QCOMPARE(saved.parse.hashRecipe, literalOptions().hashRecipe);
    QVERIFY(saved.parse.hexSalt);
    QVERIFY(saved.parse.username);
    QVERIFY(saved.potfileEnabled);
    QCOMPARE(saved.potfilePath, entry.potfilePath);
    QCOMPARE(saved.cracked, -1);
    QCOMPARE(saved.left, -1);
    QVERIFY(!saved.checkedAt.isValid());
    QCOMPARE(documentObject(directory).value("version").toInt(), 1);

    HashcatOptions defaults = literalOptions();
    defaults.potfilePath.clear();
    QCOMPARE(store.prepare(defaults, entry.hashcatPath, QString(), QString()).potfilePath,
             QString());
    defaults.potfileDisable = true;
    QVERIFY(!store.prepare(defaults, entry.hashcatPath, QString(), QString()).potfileEnabled);
    defaults.potfileDisable = false;
    defaults.attackMode = AttackMode::Association;
    QVERIFY(!store.prepare(defaults, entry.hashcatPath, QString(), QString()).potfileEnabled);
}

void TestTaskHistoryStore::snapshotsFileBeforeTheOriginalIsRemoved()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString original = directory.filePath(QStringLiteral("原始哈希.hash"));
    const QByteArray originalContents = QByteArrayLiteral("hash-one\r\nhash-two\n\0binary");
    QVERIFY(TestEnvironment::writeFile(original, originalContents));
    HashcatOptions options;
    options.hashFile = QStringLiteral("原始哈希.hash");
    options.hashType = 0;
    options.remove = true;
    TaskHistoryStore store(directory.filePath(QStringLiteral("history")));
    const TaskHistoryEntry entry =
        store.prepare(options, directory.filePath(QStringLiteral("hashcat")), QStringLiteral("MD5"),
                      QStringLiteral("hashcat --remove"));
    QVERIFY(entry.hashInputIsFile);
    QCOMPARE(entry.hashInput, options.hashFile);
    QVERIFY(QDir::isAbsolutePath(entry.queryHashInput));
    QVERIFY(entry.queryHashInput != original);
    QCOMPARE(contents(entry.queryHashInput), originalContents);
    QVERIFY(entry.snapshotNote.isEmpty());
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    QVERIFY(QFile::remove(original));

    TaskHistoryStore reloaded(directory.filePath(QStringLiteral("history")));
    QVERIFY2(reloaded.error().isEmpty(), qPrintable(reloaded.error()));
    QCOMPARE(reloaded.entries().size(), 1);
    const TaskHistoryEntry saved = reloaded.entries().constFirst();
    QVERIFY(saved.hashInputIsFile);
    QCOMPARE(saved.queryHashInput, entry.queryHashInput);
    QCOMPARE(contents(saved.queryHashInput), originalContents);
    QVERIFY(!QFile::exists(original));
}

void TestTaskHistoryStore::snapshotFailureFallsBackWithoutBlockingPreparation()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString largePath = directory.filePath(QStringLiteral("large.hash"));
    QFile large(largePath);
    QVERIFY(large.open(QIODevice::WriteOnly));
    QVERIFY(large.resize(History::MaxInputBytes + 1));
    large.close();
    HashcatOptions options;
    options.hashFile = largePath;
    TaskHistoryStore store(directory.filePath(QStringLiteral("history")));
    const auto entry =
        store.prepare(options, directory.filePath(QStringLiteral("hashcat")), QString(), QString());
    QVERIFY(entry.hashInputIsFile);
    QCOMPARE(entry.queryHashInput, largePath);
    QVERIFY(!entry.snapshotNote.isEmpty());
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    store.discardPrepared(entry);
    QVERIFY(QFile::exists(largePath));

    const QString blocked = directory.filePath(QStringLiteral("blocked"));
    QVERIFY(TestEnvironment::writeFile(blocked));
    const QString original = directory.filePath(QStringLiteral("small.hash"));
    QVERIFY(TestEnvironment::writeFile(original));
    options.hashFile = original;
    TaskHistoryStore unavailable(blocked);
    const auto fallback = unavailable.prepare(
        options, directory.filePath(QStringLiteral("hashcat")), QString(), QString());
    QVERIFY(fallback.hashInputIsFile);
    QCOMPARE(fallback.queryHashInput, original);
    QVERIFY(!fallback.snapshotNote.isEmpty());
    unavailable.discardPrepared(fallback);
    QVERIFY(QFile::exists(original));
}

void TestTaskHistoryStore::unusableFilesArePreserved_data()
{
    QTest::addColumn<int>("kind");
    QTest::newRow("not-json") << 0;
    QTest::newRow("newer-version") << 1;
    QTest::newRow("fractional-version") << 2;
    QTest::newRow("wrong-boolean-type") << 3;
    QTest::newRow("missing-field") << 4;
    QTest::newRow("duplicate-id") << 5;
    QTest::newRow("invalid-date") << 6;
}

void TestTaskHistoryStore::unusableFilesArePreserved()
{
    QFETCH(int, kind);
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    TaskHistoryStore store(directory.path());
    const auto entry = prepareLiteral(store, directory);
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    QJsonObject root = documentObject(directory);
    QJsonArray entries = root.value("entries").toArray();
    QJsonObject item = entries.at(0).toObject();
    QByteArray invalid;
    switch (kind) {
    case 0:
        invalid = "{ broken";
        break;
    case 1:
        root.insert("version", 2);
        break;
    case 2:
        root.insert("version", 1.5);
        break;
    case 3:
        item.insert("hashInputIsFile", QStringLiteral("false"));
        break;
    case 4:
        item.remove("command");
        break;
    case 5:
        entries.append(item);
        break;
    case 6:
        item.insert("submittedAt", QStringLiteral("yesterday"));
        break;
    }
    entries.replace(0, item);
    root.insert("entries", entries);
    if (invalid.isEmpty()) {
        invalid = QJsonDocument(root).toJson(QJsonDocument::Compact);
    }
    QVERIFY(TestEnvironment::writeFile(historyPath(directory), invalid));
    QVERIFY(!store.reload());
    QVERIFY(!store.error().isEmpty());
    QCOMPARE(store.entries().size(), 1);
    QVERIFY(!store.append(prepareLiteral(store, directory)));
    QVERIFY(!store.updateRecovery(entry.id, recoveredResult()));
    QVERIFY(!store.remove(entry.id));
    QVERIFY(!store.clear());
    QCOMPARE(contents(historyPath(directory)), invalid);
    TaskHistoryStore reloaded(directory.path());
    QVERIFY(!reloaded.error().isEmpty());
    QVERIFY(reloaded.entries().isEmpty());
}

void TestTaskHistoryStore::successfulChecksUpdateCacheAndFailuresKeepIt()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    TaskHistoryStore store(directory.path());
    const auto entry = prepareLiteral(store, directory);
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    auto result = recoveredResult();
    result.diagnostic = QStringLiteral("部分结果提示");
    result.malformedCount = 1;
    QVERIFY2(store.updateRecovery(entry.id, result), qPrintable(store.error()));
    TaskHistoryStore reloaded(directory.path());
    QVERIFY(reloaded.error().isEmpty());
    const auto cached = reloaded.entries().constFirst();
    QCOMPARE(cached.cracked, 2);
    QCOMPARE(cached.left, 3);
    QVERIFY(cached.checkedAt.isValid());
    QVERIFY(cached.recoveryNote.contains(result.diagnostic));
    QVERIFY(
        cached.recoveryNote.contains(QStringLiteral("Some result lines could not be parsed (1).")));
    QCOMPARE(cached.recovered.size(), 2);
    QCOMPARE(cached.recovered.at(0).plain, QStringLiteral("密碼🔑"));
    QCOMPARE(cached.recovered.at(0).username, QStringLiteral("用户"));
    QVERIFY(cached.recovered.at(1).emptyPlain);
    QVERIFY(cached.recovered.at(1).encrypted);
    QVERIFY(cached.recovered.at(1).hashIsFile);
    const QByteArray saved = contents(historyPath(directory));
    for (const auto status :
         {PotfileCheckResult::Status::Canceled, PotfileCheckResult::Status::ShowFailed}) {
        result.status = status;
        result.entries.clear();
        result.cracked = 0;
        QVERIFY(!store.updateRecovery(entry.id, result));
        QCOMPARE(contents(historyPath(directory)), saved);
        QCOMPARE(store.entries().constFirst().recovered.size(), 2);
        QCOMPARE(store.entries().constFirst().recoveryNote, cached.recoveryNote);
    }
    result = recoveredResult();
    result.status = PotfileCheckResult::Status::LeftUnknown;
    result.cracked = 4;
    result.left = 99;
    QVERIFY2(store.updateRecovery(entry.id, result), qPrintable(store.error()));
    QCOMPARE(store.entries().constFirst().cracked, 4);
    QCOMPARE(store.entries().constFirst().left, -1);
    QVERIFY(!store.updateRecovery(QUuid::createUuid().toString(QUuid::WithoutBraces), result));
    QCOMPARE(store.entries().constFirst().cracked, 4);
}

void TestTaskHistoryStore::separateInstancesMergeTasksAndRecovery()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    TaskHistoryStore first(directory.path());
    TaskHistoryStore second(directory.path());
    const auto entryA = prepareLiteral(first, directory);
    const auto entryB = prepareLiteral(second, directory);
    QVERIFY2(first.append(entryA), qPrintable(first.error()));
    QJsonObject root = documentObject(directory);
    root.insert("futureMetadata", QStringLiteral("preserve"));
    QJsonArray entries = root.value("entries").toArray();
    QJsonObject item = entries.at(0).toObject();
    item.insert("futureField", QStringLiteral("keep this task"));
    QJsonObject parse = item.value("parse").toObject();
    parse.insert("futureParseOption", true);
    item.insert("parse", parse);
    entries.replace(0, item);
    root.insert("entries", entries);
    QVERIFY(TestEnvironment::writeFile(historyPath(directory), QJsonDocument(root).toJson()));
    QVERIFY2(second.append(entryB), qPrintable(second.error()));
    QCOMPARE(second.entries().size(), 2);
    QVERIFY2(first.updateRecovery(entryA.id, recoveredResult()), qPrintable(first.error()));
    QCOMPARE(first.entries().size(), 2);
    TaskHistoryStore reloaded(directory.path());
    QCOMPARE(reloaded.entries().size(), 2);
    QCOMPARE(reloaded.entries().at(0).id, entryA.id);
    QCOMPARE(reloaded.entries().at(1).id, entryB.id);
    QCOMPARE(reloaded.entries().at(0).cracked, 2);
    QCOMPARE(reloaded.entries().at(1).cracked, -1);
    const QJsonObject merged = documentObject(directory);
    QCOMPARE(merged.value("futureMetadata").toString(), QStringLiteral("preserve"));
    QCOMPARE(merged.value("entries").toArray().at(0).toObject().value("futureField").toString(),
             QStringLiteral("keep this task"));
    QVERIFY(merged.value("entries")
                .toArray()
                .at(0)
                .toObject()
                .value("parse")
                .toObject()
                .value("futureParseOption")
                .toBool());
}

void TestTaskHistoryStore::discardOnlyRemovesUncommittedOwnedSnapshots()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString original = directory.filePath(QStringLiteral("original.hash"));
    QVERIFY(TestEnvironment::writeFile(original));
    TaskHistoryStore store(directory.filePath(QStringLiteral("history")));
    HashcatOptions options;
    options.hashFile = original;
    const auto entry =
        store.prepare(options, directory.filePath(QStringLiteral("hashcat")), QString(), QString());
    QVERIFY(QFile::exists(entry.queryHashInput));
    auto forged = entry;
    forged.queryHashInput = original;
    store.discardPrepared(forged);
    QVERIFY(QFile::exists(original));
    QVERIFY(QFile::exists(entry.queryHashInput));
    forged = entry;
    forged.id = QStringLiteral("../original");
    store.discardPrepared(forged);
    QVERIFY(QFile::exists(entry.queryHashInput));
    TaskHistoryStore other(directory.filePath(QStringLiteral("history")));
    other.discardPrepared(entry);
    QVERIFY(QFile::exists(entry.queryHashInput));
    store.discardPrepared(entry);
    QVERIFY(!QFile::exists(entry.queryHashInput));
    QVERIFY(QFile::exists(original));
    QVERIFY(!QFile::exists(directory.filePath(QStringLiteral("history/history.json"))));

    const auto submitted =
        store.prepare(options, directory.filePath(QStringLiteral("hashcat")), QString(), QString());
    QVERIFY2(store.append(submitted), qPrintable(store.error()));
    store.discardPrepared(submitted);
    QVERIFY(QFile::exists(submitted.queryHashInput));
    QVERIFY(QFile::exists(original));
}

void TestTaskHistoryStore::capacityAndResultLimitsPreserveHistory()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    TaskHistoryStore store(directory.path());
    const auto entry = prepareLiteral(store, directory);
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    auto result = recoveredResult();
    result.entries.resize(History::MaxRecoveredEntries + 1);
    const QByteArray unchanged = contents(historyPath(directory));
    QVERIFY(!store.updateRecovery(entry.id, result));
    QCOMPARE(contents(historyPath(directory)), unchanged);
    QJsonObject root = documentObject(directory);
    QJsonArray entries;
    const QJsonObject templateEntry = root.value("entries").toArray().at(0).toObject();
    for (int index = 0; index < History::MaxEntries; ++index) {
        QJsonObject item = templateEntry;
        item.insert("id", QUuid::createUuid().toString(QUuid::WithoutBraces));
        entries.append(item);
    }
    root.insert("entries", entries);
    const QByteArray full = QJsonDocument(root).toJson(QJsonDocument::Compact);
    QVERIFY(TestEnvironment::writeFile(historyPath(directory), full));
    QVERIFY(!store.append(prepareLiteral(store, directory)));
    QVERIFY(!store.error().isEmpty());
    QCOMPARE(contents(historyPath(directory)), full);
    QCOMPARE(store.entries().size(), History::MaxEntries);
}

void TestTaskHistoryStore::oversizedHistoryIsNotLoadedOrRewritten()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    TaskHistoryStore store(directory.path());
    const auto entry = prepareLiteral(store, directory);
    QFile file(historyPath(directory));
    QVERIFY(file.open(QIODevice::WriteOnly));
    QVERIFY(file.write("preserve", 8) == 8);
    QVERIFY(file.resize(History::MaxFileBytes + 1));
    file.close();
    QVERIFY(!store.reload());
    QVERIFY(!store.error().isEmpty());
    QVERIFY(store.entries().isEmpty());
    QVERIFY(!store.append(entry));
    QVERIFY(!store.updateRecovery(entry.id, recoveredResult()));
    QCOMPARE(QFileInfo(historyPath(directory)).size(), History::MaxFileBytes + 1);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(file.read(8), QByteArray("preserve"));
}

void TestTaskHistoryStore::anotherWriterDoesNotLoseHistory()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    TaskHistoryStore store(directory.path());
    const auto entry = prepareLiteral(store, directory);
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    const QByteArray saved = contents(historyPath(directory));
    QLockFile lock(directory.filePath(QString(History::LockFileName)));
    QVERIFY(lock.tryLock());
    QVERIFY(!store.append(prepareLiteral(store, directory)));
    QVERIFY(!store.updateRecovery(entry.id, recoveredResult()));
    QVERIFY(!store.remove(entry.id));
    QVERIFY(!store.clear());
    QCOMPARE(contents(historyPath(directory)), saved);
    lock.unlock();
    QVERIFY2(store.append(prepareLiteral(store, directory)), qPrintable(store.error()));
    QCOMPARE(store.entries().size(), 2);
}

void TestTaskHistoryStore::removesSelectedTaskAndItsOwnedSnapshot()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString original = directory.filePath(QStringLiteral("original.hash"));
    QVERIFY(TestEnvironment::writeFile(original));
    TaskHistoryStore store(directory.path());
    HashcatOptions options;
    options.hashFile = original;
    const auto first =
        store.prepare(options, directory.filePath(QStringLiteral("hashcat")), QString(), QString());
    const auto second =
        store.prepare(options, directory.filePath(QStringLiteral("hashcat")), QString(), QString());
    QVERIFY2(store.append(first), qPrintable(store.error()));
    QVERIFY2(store.append(second), qPrintable(store.error()));
    QVERIFY2(store.updateRecovery(second.id, recoveredResult()), qPrintable(store.error()));
    QVERIFY2(store.remove(first.id), qPrintable(store.error()));
    QVERIFY(!QFile::exists(first.queryHashInput));
    QVERIFY(QFile::exists(second.queryHashInput));
    QVERIFY(QFile::exists(original));
    TaskHistoryStore reloaded(directory.path());
    QCOMPARE(reloaded.entries().size(), 1);
    QCOMPARE(reloaded.entries().constFirst().id, second.id);
    QCOMPARE(reloaded.entries().constFirst().cracked, 2);
    QCOMPARE(reloaded.entries().constFirst().recovered.size(), 2);
    QVERIFY(!store.remove(first.id));
    QVERIFY(!store.remove(QStringLiteral("../original")));
    QVERIFY(QFile::exists(second.queryHashInput));
    QCOMPARE(store.entries().size(), 1);
}

void TestTaskHistoryStore::clearReloadsLatestHistoryAndPreservesOriginalFiles()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString original = directory.filePath(QStringLiteral("original.hash"));
    const QString potfile = directory.filePath(QStringLiteral("hashcat.potfile"));
    const QString output = directory.filePath(QStringLiteral("output.txt"));
    for (const QString &path : {original, potfile, output}) {
        QVERIFY(TestEnvironment::writeFile(path));
    }
    TaskHistoryStore writer(directory.path());
    TaskHistoryStore stale(directory.path());
    HashcatOptions options;
    options.hashFile = original;
    options.potfilePath = potfile;
    const auto first = writer.prepare(options, directory.filePath(QStringLiteral("hashcat")),
                                      QString(), QStringLiteral("hashcat --outfile output.txt"));
    QVERIFY2(writer.append(first), qPrintable(writer.error()));
    QVERIFY2(writer.append(prepareLiteral(writer, directory)), qPrintable(writer.error()));
    const auto pending = writer.prepare(options, directory.filePath(QStringLiteral("hashcat")),
                                        QString(), QString());
    QVERIFY(QFile::exists(pending.queryHashInput));
    QVERIFY2(stale.clear(), qPrintable(stale.error()));
    QVERIFY(stale.entries().isEmpty());
    QVERIFY(!QFile::exists(first.queryHashInput));
    QVERIFY(QFile::exists(pending.queryHashInput));
    for (const QString &path : {original, potfile, output}) {
        QCOMPARE(contents(path), QByteArray("password\n"));
    }
    TaskHistoryStore reloaded(directory.path());
    QVERIFY(reloaded.entries().isEmpty());
    QCOMPARE(documentObject(directory).value("entries").toArray().size(), 0);
    QVERIFY2(stale.clear(), qPrintable(stale.error()));
    writer.discardPrepared(pending);
    QVERIFY(!QFile::exists(pending.queryHashInput));
}

void TestTaskHistoryStore::sharedAndUncommittedSnapshotsArePreserved()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString original = directory.filePath(QStringLiteral("original.hash"));
    QVERIFY(TestEnvironment::writeFile(original));
    TaskHistoryStore store(directory.path());
    HashcatOptions options;
    options.hashFile = original;
    const auto owner =
        store.prepare(options, directory.filePath(QStringLiteral("hashcat")), QString(), QString());
    QVERIFY2(store.append(owner), qPrintable(store.error()));
    auto borrower = prepareLiteral(store, directory);
    borrower.hashInput = original;
    borrower.hashInputIsFile = true;
    borrower.queryHashInput = owner.queryHashInput;
    QVERIFY2(store.append(borrower), qPrintable(store.error()));
    QVERIFY2(store.remove(owner.id), qPrintable(store.error()));
    QVERIFY(QFile::exists(owner.queryHashInput));
    QVERIFY2(store.remove(borrower.id), qPrintable(store.error()));
    QVERIFY(QFile::exists(owner.queryHashInput));

    TaskHistoryStore preparing(directory.path());
    const auto pending = preparing.prepare(options, directory.filePath(QStringLiteral("hashcat")),
                                           QString(), QString());
    borrower = prepareLiteral(store, directory);
    borrower.hashInput = original;
    borrower.hashInputIsFile = true;
    borrower.queryHashInput = pending.queryHashInput;
    QVERIFY2(store.append(borrower), qPrintable(store.error()));
    QVERIFY2(store.clear(), qPrintable(store.error()));
    QVERIFY(QFile::exists(pending.queryHashInput));
    QVERIFY(QFile::exists(owner.queryHashInput));
    preparing.discardPrepared(pending);
    QVERIFY(!QFile::exists(pending.queryHashInput));
    QVERIFY(QFile::exists(original));
}

void TestTaskHistoryStore::unsafeSnapshotTargetsArePreserved()
{
    QStringList kinds{QStringLiteral("outside"), QStringLiteral("original"),
                      QStringLiteral("potfile"), QStringLiteral("non-uuid")};
#ifndef Q_OS_WIN
    kinds.append(QStringLiteral("symlink"));
#endif
    for (const QString &kind : kinds) {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        TaskHistoryStore store(directory.path());
        auto entry = prepareLiteral(store, directory);
        entry.hashInputIsFile = true;
        const QString original = directory.filePath(QStringLiteral("original.hash"));
        QVERIFY(TestEnvironment::writeFile(original));
        entry.hashInput = original;
        const QString inputs = directory.filePath(QString(History::InputsDirectory));
        QVERIFY(QDir().mkpath(inputs));
        const QString target = kind == QStringLiteral("outside")
                                   ? directory.filePath(entry.id + History::InputSuffix)
                                   : QDir(inputs).filePath(kind == QStringLiteral("non-uuid")
                                                               ? QStringLiteral("other.hash")
                                                               : entry.id + History::InputSuffix);
        entry.queryHashInput = target;
        if (kind == QStringLiteral("original")) {
            entry.hashInput = target;
        } else if (kind == QStringLiteral("potfile")) {
            entry.potfilePath = target;
        }
        if (kind == QStringLiteral("symlink")) {
            const QString external = directory.filePath(QStringLiteral("external.txt"));
            QVERIFY(TestEnvironment::writeFile(external));
            QVERIFY(QFile::link(external, target));
            QVERIFY(QFileInfo(target).isSymLink());
        } else {
            QVERIFY(TestEnvironment::writeFile(target));
        }
        QVERIFY2(store.append(entry), qPrintable(store.error()));
        QVERIFY2(store.remove(entry.id), qPrintable(store.error()));
        QVERIFY2(QFile::exists(target), qPrintable(kind));
        QCOMPARE(contents(target), QByteArray("password\n"));
        QVERIFY(QFile::exists(original));
        QVERIFY(store.entries().isEmpty());
    }
}

void TestTaskHistoryStore::deletionFailuresPreserveSnapshots()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString original = directory.filePath(QStringLiteral("original.hash"));
    QVERIFY(TestEnvironment::writeFile(original));
    TaskHistoryStore store(directory.path());
    HashcatOptions options;
    options.hashFile = original;
    const auto entry =
        store.prepare(options, directory.filePath(QStringLiteral("hashcat")), QString(), QString());
    QVERIFY2(store.append(entry), qPrintable(store.error()));
    const QByteArray saved = contents(historyPath(directory));
    QLockFile lock(directory.filePath(QString(History::LockFileName)));
    QVERIFY(lock.tryLock());
    QVERIFY(!store.remove(entry.id));
    QVERIFY(!store.clear());
    QCOMPARE(contents(historyPath(directory)), saved);
    QVERIFY(QFile::exists(entry.queryHashInput));
    lock.unlock();
    for (const QByteArray &invalid :
         {QByteArray("not JSON"), QByteArray("{\"version\":2,\"entries\":[]}")}) {
        QVERIFY(TestEnvironment::writeFile(historyPath(directory), invalid));
        QVERIFY(!store.remove(entry.id));
        QVERIFY(!store.clear());
        QCOMPARE(contents(historyPath(directory)), invalid);
        QVERIFY(QFile::exists(entry.queryHashInput));
        QVERIFY(QFile::exists(original));
    }
    QVERIFY(TestEnvironment::writeFile(historyPath(directory), saved));
    QVERIFY2(store.remove(entry.id), qPrintable(store.error()));
    QVERIFY(!QFile::exists(entry.queryHashInput));
    QVERIFY(QFile::exists(original));
}

int main(int argc, char *argv[])
{
    TestTaskHistoryStore test;
    return TestEnvironment::run(&test, argc, argv, /*needsGui=*/false);
}

#include "tst_taskhistorystore.moc"
