/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "archiveimporttask.h"
#include "settingsmanager.h"
#include "testenvironment.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <cstdio>
#include <optional>

namespace
{
const QByteArray SevenZipHash = "$7z$0$14$0$$11$33363437353138333138300000000000$2365089182$16$12$"
                                "d00321533b483f54a523f624a5f63269";
const QByteArray WinZipHash = "$zip2$*0*1*0*0675369741458183*5dc5*0**36b85538918416712640*$/zip2$";

QString archive(QTemporaryDir &directory, const QString &name)
{
    const QString path = directory.filePath(name);
    const QByteArray header = name.endsWith(QStringLiteral("7z"), Qt::CaseInsensitive)
                                  ? QByteArray::fromHex("377abcaf271c")
                                  : QByteArray::fromHex("504b0304");
    return TestEnvironment::writeFile(path, header + QByteArray(32, '\0')) ? path : QString();
}

ArchiveImportTask::Tools echoTool()
{
    return {QCoreApplication::applicationFilePath(), QString()};
}

int extractorProbe(const QStringList &arguments)
{
    if (arguments.size() != 2 || !QFileInfo(arguments.at(1)).isAbsolute()) {
        return 64;
    }
    const QString name = QFileInfo(arguments.at(1)).fileName();
    if (name.contains(QStringLiteral("slow"))) {
        QThread::msleep(1500);
    }
    if (name.contains(QStringLiteral("flood"))) {
        const QByteArray flood(65536, 'x');
        std::fwrite(flood.constData(), 1, static_cast<size_t>(flood.size()), stdout);
        return 0;
    }
    if (name.contains(QStringLiteral("warning"))) {
        std::fputs("<b>extractor warning</b>\n", stderr);
    }
    if (name.contains(QStringLiteral("plain"))) {
        std::fputs("Archive is not encrypted\n", stderr);
        return 0;
    }
    const QByteArray hash =
        name.endsWith(QStringLiteral("7z"), Qt::CaseInsensitive) ? SevenZipHash : WinZipHash;
    std::fwrite(hash.constData(), 1, static_cast<size_t>(hash.size()), stdout);
    std::fputc('\n', stdout);
    return name.contains(QStringLiteral("nonzero")) ? 3 : 0;
}

int interpreterProbe(const QStringList &arguments)
{
    if (arguments.size() != 3 || !QFileInfo(arguments.at(1)).isAbsolute()
        || !QFileInfo(arguments.at(2)).isAbsolute()) {
        return 64;
    }
    const QJsonObject used{{QStringLiteral("program"), QCoreApplication::applicationFilePath()},
                           {QStringLiteral("script"), arguments.at(1)},
                           {QStringLiteral("archive"), arguments.at(2)},
                           {QStringLiteral("path"), qEnvironmentVariable("PATH")}};
    if (!TestEnvironment::writeFile(arguments.at(1) + QStringLiteral(".probe.json"),
                                    QJsonDocument(used).toJson(QJsonDocument::Compact))) {
        return 65;
    }
    std::fwrite(SevenZipHash.constData(), 1, static_cast<size_t>(SevenZipHash.size()), stdout);
    std::fputc('\n', stdout);
    return 0;
}

#ifdef Q_OS_WIN
QString copyInterpreterProbe(const QString &directory)
{
    if (!QDir().mkpath(directory)) {
        return {};
    }
    const QString program = QDir(directory).filePath(QStringLiteral("perl.exe"));
    return QFile::copy(QCoreApplication::applicationFilePath(), program) ? program : QString();
}

QJsonObject interpreterRecord(const QString &script)
{
    QFile file(script + QStringLiteral(".probe.json"));
    return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object()
                                          : QJsonObject();
}
#endif
} // namespace

class TestArchiveImportTask : public QObject
{
    Q_OBJECT

private slots:
    void init();
    void detectsMagicWithoutRelyingOnExtension();
    void runsExtractorWithLiteralArchivePath();
    void warningsDoNotDiscardValidHashes();
    void nonzeroExitRejectsValidOutput();
    void unencryptedArchiveIsExplained();
    void outputLimitStopsExtractor();
    void timeoutStopsExtractor();
    void cancelStopsExtractor();
    void missingScriptInterpreterIsExplained();
    void invalidArchiveDoesNotStartExtractor();
    void savesPersistentNormalizedHashes();
    void settingsKeepSeparateArchiveTools();
#ifdef Q_OS_WIN
    void portablePerlWinsOverSystemPathAndSetsDllDirectories();
    void explicitInterpreterOverridesPortablePerl();
#endif
    void realExtractors_data();
    void realExtractors();
};

void TestArchiveImportTask::init()
{
    TestEnvironment::resetSettings();
}

void TestArchiveImportTask::detectsMagicWithoutRelyingOnExtension()
{
    QTemporaryDir directory;
    const QString zip = archive(directory, QStringLiteral("archive.bin"));
    const QString sevenZip = archive(directory, QStringLiteral("archive.7z"));
    QCOMPARE(ArchiveImportTask::detectFormat(zip), ArchiveHashParser::Format::Zip);
    QCOMPARE(ArchiveImportTask::detectFormat(sevenZip), ArchiveHashParser::Format::SevenZip);
    const QString invalid = directory.filePath(QStringLiteral("fake.zip"));
    QVERIFY(TestEnvironment::writeFile(invalid, QByteArrayLiteral("not a ZIP archive")));
    QCOMPARE(ArchiveImportTask::detectFormat(invalid), ArchiveHashParser::Format::Unknown);
}

void TestArchiveImportTask::runsExtractorWithLiteralArchivePath()
{
    QTemporaryDir directory;
    const QString path = archive(directory, QStringLiteral("space 'quote' $value 中文.ZIP"));
    QVERIFY(!path.isEmpty());
    ArchiveImportTask task;
    ArchiveHashParser::Result result;
    bool finished = false;
    connect(&task, &ArchiveImportTask::finished, this, [&](const auto &answer) {
        result = answer;
        finished = true;
    });
    task.start(path, echoTool());
    QTRY_VERIFY(finished);
    QVERIFY2(result.isValid(), qPrintable(result.error));
    QCOMPARE(result.hashType, 13600);
    QCOMPARE(result.hashes, QStringList{QString::fromLatin1(WinZipHash)});
    QVERIFY(!task.isRunning());
}

void TestArchiveImportTask::warningsDoNotDiscardValidHashes()
{
    QTemporaryDir directory;
    ArchiveImportTask task;
    ArchiveHashParser::Result result;
    bool finished = false;
    connect(&task, &ArchiveImportTask::finished, this, [&](const auto &answer) {
        result = answer;
        finished = true;
    });
    task.start(archive(directory, QStringLiteral("warning.7z")), echoTool());
    QTRY_VERIFY(finished);
    QVERIFY2(result.isValid(), qPrintable(result.error));
    QCOMPARE(result.hashType, 11600);
}

void TestArchiveImportTask::nonzeroExitRejectsValidOutput()
{
    QTemporaryDir directory;
    ArchiveImportTask task;
    ArchiveHashParser::Result result;
    bool finished = false;
    connect(&task, &ArchiveImportTask::finished, this, [&](const auto &answer) {
        result = answer;
        finished = true;
    });
    task.start(archive(directory, QStringLiteral("nonzero.zip")), echoTool());
    QTRY_VERIFY(finished);
    QVERIFY(!result.isValid());
    QVERIFY(result.hashes.isEmpty());
    QVERIFY(result.error.contains(QStringLiteral("exit code 3")));
}

void TestArchiveImportTask::unencryptedArchiveIsExplained()
{
    QTemporaryDir directory;
    ArchiveImportTask task;
    ArchiveHashParser::Result result;
    bool finished = false;
    connect(&task, &ArchiveImportTask::finished, this, [&](const auto &answer) {
        result = answer;
        finished = true;
    });
    task.start(archive(directory, QStringLiteral("plain.zip")), echoTool());
    QTRY_VERIFY(finished);
    QVERIFY(!result.isValid());
    QVERIFY(result.error.contains(QStringLiteral("Archive is not encrypted")));
}

void TestArchiveImportTask::outputLimitStopsExtractor()
{
    QTemporaryDir directory;
    ArchiveImportTask task(nullptr, 3000, 128);
    QString error;
    connect(&task, &ArchiveImportTask::finished, this,
            [&](const auto &result) { error = result.error; });
    task.start(archive(directory, QStringLiteral("flood.zip")), echoTool());
    QTRY_VERIFY(!task.isRunning());
    QVERIFY(error.contains(QStringLiteral("exceeded")));
}

void TestArchiveImportTask::timeoutStopsExtractor()
{
    QTemporaryDir directory;
    ArchiveImportTask task(nullptr, 150);
    QString error;
    connect(&task, &ArchiveImportTask::finished, this,
            [&](const auto &result) { error = result.error; });
    task.start(archive(directory, QStringLiteral("slow.zip")), echoTool());
    QTRY_VERIFY(!task.isRunning());
    QVERIFY2(error.contains(QStringLiteral("timed out")), qPrintable(error));
}

void TestArchiveImportTask::cancelStopsExtractor()
{
    QTemporaryDir directory;
    ArchiveImportTask task;
    QString error;
    connect(&task, &ArchiveImportTask::finished, this,
            [&](const auto &result) { error = result.error; });
    task.start(archive(directory, QStringLiteral("slow.zip")), echoTool());
    QTimer::singleShot(100, &task, &ArchiveImportTask::cancel);
    QTRY_VERIFY(!task.isRunning());
    QVERIFY2(error.contains(QStringLiteral("canceled")), qPrintable(error));
}

void TestArchiveImportTask::missingScriptInterpreterIsExplained()
{
    QTemporaryDir directory;
    const QString script = directory.filePath(QStringLiteral("extract.py"));
    QVERIFY(TestEnvironment::writeFile(script, QByteArrayLiteral("print('test')\n")));
    ArchiveImportTask task;
    QString error;
    connect(&task, &ArchiveImportTask::finished, this,
            [&](const auto &result) { error = result.error; });
    task.start(archive(directory, QStringLiteral("test.zip")),
               {script, directory.filePath(QStringLiteral("missing-python"))});
    QVERIFY(!task.isRunning());
    QVERIFY(error.contains(QStringLiteral("interpreter was not found")));
}

void TestArchiveImportTask::invalidArchiveDoesNotStartExtractor()
{
    QTemporaryDir directory;
    const QString path = directory.filePath(QStringLiteral("test.7z"));
    QVERIFY(TestEnvironment::writeFile(path, QByteArrayLiteral("invalid")));
    ArchiveImportTask task;
    QString error;
    connect(&task, &ArchiveImportTask::finished, this,
            [&](const auto &result) { error = result.error; });
    task.start(path, echoTool());
    QVERIFY(!task.isRunning());
    QVERIFY(error.contains(QStringLiteral("not a supported")));
}

void TestArchiveImportTask::savesPersistentNormalizedHashes()
{
    QString error;
    const QString hash = QString::fromLatin1(WinZipHash);
    const QString first = ArchiveImportTask::saveHashes({hash, hash}, &error);
    QVERIFY2(!first.isEmpty(), qPrintable(error));
    const QString second = ArchiveImportTask::saveHashes({hash}, &error);
    QVERIFY2(!second.isEmpty(), qPrintable(error));
    QVERIFY(first != second);
    QVERIFY(QFileInfo(first).isAbsolute());
    QFile file(first);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(file.readAll(), WinZipHash + '\n');
    file.close();
    QVERIFY(ArchiveImportTask::saveHashes({QStringLiteral("invalid")}, &error).isEmpty());
    QVERIFY(!error.isEmpty());
    QVERIFY(QFile::remove(first));
    QVERIFY(QFile::remove(second));
}

void TestArchiveImportTask::settingsKeepSeparateArchiveTools()
{
    const ArchiveImportTask::Tools zip{QStringLiteral("zip-tool"), QStringLiteral("python-tool")};
    const ArchiveImportTask::Tools sevenZip{QStringLiteral("7z-tool"), QStringLiteral("perl-tool")};
    ArchiveImportTask::saveTools(ArchiveHashParser::Format::Zip, zip);
    ArchiveImportTask::saveTools(ArchiveHashParser::Format::SevenZip, sevenZip);
    const auto actualZip = ArchiveImportTask::configuredTools(ArchiveHashParser::Format::Zip);
    const auto actualSevenZip =
        ArchiveImportTask::configuredTools(ArchiveHashParser::Format::SevenZip);
    QCOMPARE(actualZip.extractor, zip.extractor);
    QCOMPARE(actualZip.interpreter, zip.interpreter);
    QCOMPARE(actualSevenZip.extractor, sevenZip.extractor);
    QCOMPARE(actualSevenZip.interpreter, sevenZip.interpreter);
}

#ifdef Q_OS_WIN
void TestArchiveImportTask::portablePerlWinsOverSystemPathAndSetsDllDirectories()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString john = directory.filePath(QStringLiteral("tools/john"));
    QVERIFY(QDir().mkpath(john));
    const QString script = QDir(john).filePath(QStringLiteral("7z2john.pl"));
    QVERIFY(TestEnvironment::writeFile(script, QByteArrayLiteral("# interpreter probe\n")));
    const QString perlBin = directory.filePath(QStringLiteral("tools/perl/perl/bin"));
    const QString compilerBin = directory.filePath(QStringLiteral("tools/perl/c/bin"));
    const QString siteBin = directory.filePath(QStringLiteral("tools/perl/perl/site/bin"));
    const QString portablePerl = copyInterpreterProbe(perlBin);
    QVERIFY(!portablePerl.isEmpty());
    QVERIFY(QDir().mkpath(compilerBin));
    QVERIFY(QDir().mkpath(siteBin));
    const QString systemBin = directory.filePath(QStringLiteral("system/bin"));
    QVERIFY(!copyInterpreterProbe(systemBin).isEmpty());
    const TestEnvironment::PathGuard pathGuard(
        QFile::encodeName(systemBin) + QDir::listSeparator().toLatin1() + qgetenv("PATH"));

    ArchiveImportTask::saveTools(ArchiveHashParser::Format::SevenZip, {script, QString()});
    const auto configured = ArchiveImportTask::configuredTools(ArchiveHashParser::Format::SevenZip);
    QCOMPARE(configured.extractor, script);
    QCOMPARE(QFileInfo(configured.interpreter).canonicalFilePath(),
             QFileInfo(portablePerl).canonicalFilePath());

    ArchiveImportTask task;
    ArchiveHashParser::Result result;
    bool finished = false;
    connect(&task, &ArchiveImportTask::finished, this, [&](const auto &answer) {
        result = answer;
        finished = true;
    });
    const QString input = archive(directory, QStringLiteral("portable.7z"));
    QVERIFY(!input.isEmpty());
    task.start(input, {script, QString()});
    QTRY_VERIFY(finished);
    QVERIFY2(result.isValid(), qPrintable(result.error));
    QCOMPARE(result.hashType, 11600);
    const QJsonObject used = interpreterRecord(script);
    QCOMPARE(QFileInfo(used.value(QStringLiteral("program")).toString()).canonicalFilePath(),
             QFileInfo(portablePerl).canonicalFilePath());
    QCOMPARE(used.value(QStringLiteral("script")).toString(), script);
    QCOMPARE(used.value(QStringLiteral("archive")).toString(), input);
    QStringList paths = used.value(QStringLiteral("path")).toString().split(QDir::listSeparator());
    for (QString &path : paths) {
        path = QDir::cleanPath(QDir::fromNativeSeparators(path));
    }
    const qsizetype systemIndex = paths.indexOf(QDir::cleanPath(systemBin));
    QVERIFY(systemIndex >= 0);
    for (const QString &required : {perlBin, compilerBin, siteBin}) {
        const qsizetype index = paths.indexOf(QDir::cleanPath(required));
        QVERIFY2(index >= 0 && index < systemIndex,
                 qPrintable(QStringLiteral("portable directory %1 not ahead of system Perl: %2")
                                .arg(required, paths.join(QDir::listSeparator()))));
    }
}

void TestArchiveImportTask::explicitInterpreterOverridesPortablePerl()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QString john = directory.filePath(QStringLiteral("tools/john"));
    QVERIFY(QDir().mkpath(john));
    const QString script = QDir(john).filePath(QStringLiteral("7z2john.pl"));
    QVERIFY(TestEnvironment::writeFile(script, QByteArrayLiteral("# interpreter probe\n")));
    QVERIFY(
        !copyInterpreterProbe(directory.filePath(QStringLiteral("tools/perl/perl/bin"))).isEmpty());
    const QString selected =
        copyInterpreterProbe(directory.filePath(QStringLiteral("selected/perl/bin")));
    QVERIFY(!selected.isEmpty());
    const QString systemBin = directory.filePath(QStringLiteral("system/bin"));
    QVERIFY(!copyInterpreterProbe(systemBin).isEmpty());
    const TestEnvironment::PathGuard pathGuard(
        QFile::encodeName(systemBin) + QDir::listSeparator().toLatin1() + qgetenv("PATH"));
    ArchiveImportTask task;
    ArchiveHashParser::Result result;
    bool finished = false;
    connect(&task, &ArchiveImportTask::finished, this, [&](const auto &answer) {
        result = answer;
        finished = true;
    });
    task.start(archive(directory, QStringLiteral("explicit.7z")), {script, selected});
    QTRY_VERIFY(finished);
    QVERIFY2(result.isValid(), qPrintable(result.error));
    const QJsonObject used = interpreterRecord(script);
    QCOMPARE(QFileInfo(used.value(QStringLiteral("program")).toString()).canonicalFilePath(),
             QFileInfo(selected).canonicalFilePath());
}
#endif

void TestArchiveImportTask::realExtractors_data()
{
    QTest::addColumn<QString>("fixture");
    QTest::addColumn<QString>("toolVariable");
    QTest::addColumn<int>("mode");
    QTest::addColumn<QString>("archiveName");
    QTest::newRow("7z-encrypted-header")
        << QStringLiteral("encrypted.7z") << QStringLiteral("HASHCAT_GUI_TEST_7Z_EXTRACTOR")
        << 11600 << QString();
    QTest::newRow("zip-aes") << QStringLiteral("zip-aes.zip")
                             << QStringLiteral("HASHCAT_GUI_TEST_ZIP_EXTRACTOR") << 13600
                             << QString();
    QTest::newRow("zipcrypto") << QStringLiteral("zipcrypto.zip")
                               << QStringLiteral("HASHCAT_GUI_TEST_ZIP_EXTRACTOR") << 17200
                               << QString();
    QTest::newRow("zip-aes-unicode-path")
        << QStringLiteral("zip-aes.zip") << QStringLiteral("HASHCAT_GUI_TEST_ZIP_EXTRACTOR")
        << 13600 << QStringLiteral("测试 压缩包.zip");
    QTest::newRow("zipcrypto-unicode-path")
        << QStringLiteral("zipcrypto.zip") << QStringLiteral("HASHCAT_GUI_TEST_ZIP_EXTRACTOR")
        << 17200 << QStringLiteral("测试 压缩包.zip");
    QTest::newRow("unencrypted") << QStringLiteral("plain.zip")
                                 << QStringLiteral("HASHCAT_GUI_TEST_ZIP_EXTRACTOR") << -1
                                 << QString();
}

void TestArchiveImportTask::realExtractors()
{
    QFETCH(QString, fixture);
    QFETCH(QString, toolVariable);
    QFETCH(int, mode);
    QFETCH(QString, archiveName);
    const QString extractor = qEnvironmentVariable(toolVariable.toUtf8().constData());
    if (extractor.isEmpty()) {
        QSKIP("Set HASHCAT_GUI_TEST_ZIP_EXTRACTOR/HASHCAT_GUI_TEST_7Z_EXTRACTOR for real converter "
              "tests");
    }
#ifdef Q_OS_WIN
    std::optional<TestEnvironment::PathGuard> cleanPath;
    if (QFileInfo(extractor).suffix().compare(QStringLiteral("pl"), Qt::CaseInsensitive) == 0) {
        const QString windows = qEnvironmentVariable("SystemRoot", QStringLiteral("C:/Windows"));
        QStringList paths{QDir(windows).filePath(QStringLiteral("System32")), windows};
        const QString rtools = QStringLiteral("C:/rtools42/usr/bin");
        if (QFileInfo::exists(QDir(rtools).filePath(QStringLiteral("perl.exe")))) {
            paths.prepend(rtools);
        }
        cleanPath.emplace(QFile::encodeName(paths.join(QDir::listSeparator())));
    }
#endif
    QString path = QFINDTESTDATA(QStringLiteral("data/archives/") + fixture);
    QVERIFY(!path.isEmpty());
    QTemporaryDir directory;
    if (!archiveName.isEmpty()) {
        QVERIFY(directory.isValid());
        const QString archiveDirectory = directory.filePath(QStringLiteral("中文 目录"));
        QVERIFY(QDir().mkpath(archiveDirectory));
        const QString copiedPath = QDir(archiveDirectory).filePath(archiveName);
        QVERIFY(QFile::copy(path, copiedPath));
        path = copiedPath;
    }
    ArchiveImportTask task;
    ArchiveHashParser::Result result;
    bool finished = false;
    connect(&task, &ArchiveImportTask::finished, this, [&](const auto &answer) {
        result = answer;
        finished = true;
    });
    task.start(path, {extractor, QString()});
    QTRY_VERIFY_WITH_TIMEOUT(finished, 10000);
    if (mode < 0) {
        QVERIFY(!result.isValid());
        QVERIFY(!result.error.isEmpty());
    } else {
        QVERIFY2(result.isValid(), qPrintable(result.error));
        QCOMPARE(result.hashType, mode);
        QVERIFY(!result.hashes.isEmpty());
    }
}

int main(int argc, char *argv[])
{
    if (argc >= 2) {
        const QString suffix = QFileInfo(QString::fromLocal8Bit(argv[1])).suffix().toLower();
        if (suffix == QStringLiteral("zip") || suffix == QStringLiteral("7z")) {
            QCoreApplication app(argc, argv);
            return extractorProbe(app.arguments());
        }
        if (suffix == QStringLiteral("pl")) {
            QCoreApplication app(argc, argv);
            return interpreterProbe(app.arguments());
        }
    }
    TestArchiveImportTask test;
    return TestEnvironment::run(&test, argc, argv, /*needsGui=*/false);
}

#include "tst_archiveimporttask.moc"
