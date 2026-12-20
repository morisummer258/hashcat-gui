/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: Rainer Größlinger
 */

#include "archiveimportdialog.h"
#include "mainwindow.h"
#include "mainwindowtestaccess.h"
#include "settingsmanager.h"
#include "testenvironment.h"
#include "ui_mainwindow.h"

#include <QApplication>
#include <QComboBox>
#include <QFile>
#include <QFileInfo>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>

struct ArchiveImportDialogTestAccess {
    static void extracted(ArchiveImportDialog &dialog, const ArchiveHashParser::Result &result)
    {
        dialog.m_importTools = {QStringLiteral("chosen-extractor"),
                                QStringLiteral("chosen-runtime")};
        dialog.extractionFinished(result);
    }

    static QString pendingFile(const ArchiveImportDialog &dialog)
    {
        return dialog.m_pendingHashFile;
    }
};

namespace
{
QString archive(QTemporaryDir &dir,
                ArchiveHashParser::Format format = ArchiveHashParser::Format::SevenZip)
{
    const QString path =
        dir.filePath(format == ArchiveHashParser::Format::Zip ? QStringLiteral("test.zip")
                                                              : QStringLiteral("test.7z"));
    const QByteArray magic = format == ArchiveHashParser::Format::Zip
                                 ? QByteArray::fromHex("504b0304")
                                 : QByteArray::fromHex("377abcaf271c");
    return TestEnvironment::writeFile(path, magic + QByteArray(32, '\0')) ? path : QString();
}

ArchiveHashParser::Result sevenZipHashes()
{
    ArchiveHashParser::Result result;
    result.hashes = {
        QStringLiteral("$7z$0$14$0$$11$33363437353138333138300000000000$2365089182$16$12$"
                       "d00321533b483f54a523f624a5f63269")};
    result.hashType = 11600;
    return result;
}

ArchiveHashParser::Result pkzipHashes()
{
    ArchiveHashParser::Result result;
    result.hashes = {QStringLiteral("$pkzip2$1*1*2*0*c*0*00000000*0*0*8*c*1234*5678*"
                                    "000102030405060708090a0b*$/pkzip2$")};
    return result;
}

QLabel *status(ArchiveImportDialog &dialog)
{
    return dialog.findChild<QLabel *>(QStringLiteral("label_status"));
}

void prepareWindow(MainWindow &window)
{
    auto *ui = MainWindowTestAccess::ui(window);
    ui->comboBox_hash_type->clear();
    ui->comboBox_hash_type->addItem(QStringLiteral("Auto-detect"), -2);
    ui->comboBox_hash_type->addItem(QStringLiteral("0 | MD5"), 0);
    ui->comboBox_hash_type->setCurrentIndex(1);
    ui->lineEdit_hashfile->setText(QStringLiteral("original.hash"));
}
} // namespace

class TestArchiveImportDialog : public QObject
{
    Q_OBJECT

private slots:
    void init();
    void unsupportedArchiveIsExplained();
    void missingExtractorDoesNotSaveSettings();
    void knownModeSavesHashesAndApplies();
    void extractorFailureIsPlainText();
    void unknownModeLeavesNoCandidate();
    void knownPkzipModeIsApplied();
    void cancellationIgnoresLateExtraction();
    void rejectedApplyDoesNotPersistToolsOrHashes();
    void mainWindowCancellationKeepsInputAndMode();
    void mainWindowImportAppliesHashFileAndMode();
    void mainWindowUnsupportedModeKeepsInputAndMode();
};

void TestArchiveImportDialog::init()
{
    TestEnvironment::resetSettings();
    TestEnvironment::useMissingHashcatPath();
}

void TestArchiveImportDialog::unsupportedArchiveIsExplained()
{
    QTemporaryDir dir;
    const QString path = dir.filePath(QStringLiteral("broken.zip"));
    QVERIFY(TestEnvironment::writeFile(path, QByteArrayLiteral("not an archive")));
    ArchiveImportDialog dialog(path);
    auto *source = dialog.findChild<QLineEdit *>(QStringLiteral("lineEdit_archive"));
    QVERIFY(source->isReadOnly());
    QCOMPARE(source->text(), QDir::toNativeSeparators(path));
    QVERIFY(status(dialog)->text().contains(QStringLiteral("not a supported ZIP or 7z")));
    QVERIFY(!dialog.findChild<QPushButton *>(QStringLiteral("pushButton_import"))->isEnabled());
}

void TestArchiveImportDialog::missingExtractorDoesNotSaveSettings()
{
    QTemporaryDir dir;
    ArchiveImportDialog dialog(archive(dir));
    const auto before = ArchiveImportTask::configuredTools(ArchiveHashParser::Format::SevenZip);
    dialog.findChild<QLineEdit *>(QStringLiteral("lineEdit_extractor"))->clear();
    dialog.findChild<QPushButton *>(QStringLiteral("pushButton_import"))->click();
    QVERIFY(status(dialog)->text().contains(QStringLiteral("Choose zip2john")));
    QCOMPARE(dialog.hashFile(), QString());
    QCOMPARE(ArchiveImportTask::configuredTools(ArchiveHashParser::Format::SevenZip).extractor,
             before.extractor);
}

void TestArchiveImportDialog::knownModeSavesHashesAndApplies()
{
    QTemporaryDir dir;
    ArchiveImportDialog dialog(archive(dir));
    int appliedMode = -1;
    QString appliedFile;
    dialog.setApplyHandler([&](int mode, const QString &file) {
        appliedMode = mode;
        appliedFile = file;
        return true;
    });
    ArchiveImportDialogTestAccess::extracted(dialog, sevenZipHashes());
    QCOMPARE(dialog.result(), int(QDialog::Accepted));
    QCOMPARE(appliedMode, 11600);
    QCOMPARE(dialog.hashType(), 11600);
    QCOMPARE(dialog.hashFile(), appliedFile);
    QVERIFY(QFileInfo(appliedFile).isAbsolute());
    QFile file(appliedFile);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(file.readAll(), sevenZipHashes().hashes.join(QLatin1Char('\n')).toUtf8() + '\n');
    file.close();
    QCOMPARE(ArchiveImportTask::configuredTools(ArchiveHashParser::Format::SevenZip).extractor,
             QStringLiteral("chosen-extractor"));
    QVERIFY(QFile::remove(appliedFile));
}

void TestArchiveImportDialog::extractorFailureIsPlainText()
{
    QTemporaryDir dir;
    ArchiveImportDialog dialog(archive(dir));
    const auto before = ArchiveImportTask::configuredTools(ArchiveHashParser::Format::SevenZip);
    ArchiveHashParser::Result result;
    result.error = QStringLiteral("<b>Unencrypted archive</b>");
    ArchiveImportDialogTestAccess::extracted(dialog, result);
    QCOMPARE(status(dialog)->textFormat(), Qt::PlainText);
    QCOMPARE(status(dialog)->text(), result.error);
    QCOMPARE(dialog.hashFile(), QString());
    QCOMPARE(dialog.hashType(), -1);
    QCOMPARE(ArchiveImportTask::configuredTools(ArchiveHashParser::Format::SevenZip).extractor,
             before.extractor);
}

void TestArchiveImportDialog::unknownModeLeavesNoCandidate()
{
    QTemporaryDir dir;
    ArchiveImportDialog dialog(archive(dir, ArchiveHashParser::Format::Zip));
    const auto before = ArchiveImportTask::configuredTools(ArchiveHashParser::Format::Zip);
    int applied = 0;
    dialog.setApplyHandler([&](int, const QString &) {
        ++applied;
        return true;
    });
    ArchiveImportDialogTestAccess::extracted(dialog, pkzipHashes());
    QVERIFY(status(dialog)->text().contains(QStringLiteral("mode is unsupported")));
    QCOMPARE(ArchiveImportDialogTestAccess::pendingFile(dialog), QString());
    QCOMPARE(dialog.hashFile(), QString());
    QCOMPARE(dialog.hashType(), -1);
    QCOMPARE(applied, 0);
    QCOMPARE(ArchiveImportTask::configuredTools(ArchiveHashParser::Format::Zip).extractor,
             before.extractor);
}

void TestArchiveImportDialog::knownPkzipModeIsApplied()
{
    QTemporaryDir dir;
    ArchiveImportDialog dialog(archive(dir, ArchiveHashParser::Format::Zip));
    int appliedMode = -1;
    dialog.setApplyHandler([&](int mode, const QString &) {
        appliedMode = mode;
        return true;
    });
    auto result = pkzipHashes();
    result.hashType = 17200;
    ArchiveImportDialogTestAccess::extracted(dialog, result);
    QCOMPARE(dialog.result(), int(QDialog::Accepted));
    QCOMPARE(appliedMode, 17200);
    QCOMPARE(dialog.hashType(), 17200);
    QVERIFY(QFileInfo::exists(dialog.hashFile()));
    QVERIFY(QFile::remove(dialog.hashFile()));
}

void TestArchiveImportDialog::cancellationIgnoresLateExtraction()
{
    QTemporaryDir dir;
    ArchiveImportDialog dialog(archive(dir));
    const auto before = ArchiveImportTask::configuredTools(ArchiveHashParser::Format::SevenZip);
    int applied = 0;
    dialog.setApplyHandler([&](int, const QString &) {
        ++applied;
        return true;
    });
    dialog.reject();
    ArchiveImportDialogTestAccess::extracted(dialog, sevenZipHashes());
    QCOMPARE(applied, 0);
    QCOMPARE(dialog.result(), int(QDialog::Rejected));
    QCOMPARE(dialog.hashFile(), QString());
    QCOMPARE(dialog.hashType(), -1);
    QCOMPARE(ArchiveImportDialogTestAccess::pendingFile(dialog), QString());
    QCOMPARE(ArchiveImportTask::configuredTools(ArchiveHashParser::Format::SevenZip).extractor,
             before.extractor);
}
void TestArchiveImportDialog::rejectedApplyDoesNotPersistToolsOrHashes()
{
    QTemporaryDir dir;
    ArchiveImportDialog dialog(archive(dir));
    const auto before = ArchiveImportTask::configuredTools(ArchiveHashParser::Format::SevenZip);
    QString attemptedFile;
    dialog.setApplyHandler([&](int, const QString &file) {
        attemptedFile = file;
        return false;
    });
    ArchiveImportDialogTestAccess::extracted(dialog, sevenZipHashes());
    QVERIFY(!attemptedFile.isEmpty());
    QVERIFY(!QFileInfo::exists(attemptedFile));
    QCOMPARE(dialog.hashFile(), QString());
    QCOMPARE(dialog.hashType(), -1);
    QVERIFY(status(dialog)->text().contains(QStringLiteral("could not be applied")));
    QCOMPARE(ArchiveImportTask::configuredTools(ArchiveHashParser::Format::SevenZip).extractor,
             before.extractor);
}

void TestArchiveImportDialog::mainWindowCancellationKeepsInputAndMode()
{
    QTemporaryDir dir;
    MainWindow window;
    prepareWindow(window);
    QTimer driver;
    connect(&driver, &QTimer::timeout, &window, [] {
        if (auto *dialog = qobject_cast<ArchiveImportDialog *>(QApplication::activeModalWidget())) {
            dialog->reject();
        }
    });
    driver.start(10);
    QVERIFY(!MainWindowTestAccess::importArchive(window, archive(dir)));
    QCOMPARE(MainWindowTestAccess::ui(window)->lineEdit_hashfile->text(),
             QStringLiteral("original.hash"));
    QCOMPARE(MainWindowTestAccess::ui(window)->comboBox_hash_type->currentData().toInt(), 0);
}

void TestArchiveImportDialog::mainWindowImportAppliesHashFileAndMode()
{
    QTemporaryDir dir;
    MainWindow window;
    prepareWindow(window);
    auto *ui = MainWindowTestAccess::ui(window);
    ui->comboBox_hash_type->addItem(QStringLiteral("11600 | 7-Zip"), 11600);
    bool delivered = false;
    QTimer driver;
    connect(&driver, &QTimer::timeout, &window, [&] {
        if (auto *dialog = qobject_cast<ArchiveImportDialog *>(QApplication::activeModalWidget());
            dialog && !delivered) {
            delivered = true;
            QTimer::singleShot(0, dialog, [dialog] {
                ArchiveImportDialogTestAccess::extracted(*dialog, sevenZipHashes());
            });
        }
    });
    driver.start(10);
    const QString archivePath = archive(dir);
    QVERIFY(MainWindowTestAccess::importArchive(window, archivePath));
    QCOMPARE(ui->comboBox_hash_type->currentData().toInt(), 11600);
    const QString hashFile = ui->lineEdit_hashfile->text();
    QVERIFY(hashFile != archivePath);
    QVERIFY(hashFile != QStringLiteral("original.hash"));
    QVERIFY(QFileInfo::exists(hashFile));
    QVERIFY(QFile::remove(hashFile));
}

void TestArchiveImportDialog::mainWindowUnsupportedModeKeepsInputAndMode()
{
    QTemporaryDir dir;
    MainWindow window;
    prepareWindow(window);
    bool delivered = false;
    QString warning;
    QTimer driver;
    connect(&driver, &QTimer::timeout, &window, [&] {
        QWidget *modal = QApplication::activeModalWidget();
        if (auto *box = qobject_cast<QMessageBox *>(modal)) {
            warning = box->text();
            box->accept();
        } else if (auto *dialog = qobject_cast<ArchiveImportDialog *>(modal)) {
            if (!delivered) {
                delivered = true;
                QTimer::singleShot(0, dialog, [dialog] {
                    ArchiveImportDialogTestAccess::extracted(*dialog, sevenZipHashes());
                });
            } else {
                dialog->reject();
            }
        }
    });
    driver.start(10);
    QVERIFY(!MainWindowTestAccess::importArchive(window, archive(dir)));
    QVERIFY(warning.contains(QStringLiteral("11600")));
    QCOMPARE(MainWindowTestAccess::ui(window)->lineEdit_hashfile->text(),
             QStringLiteral("original.hash"));
    QCOMPARE(MainWindowTestAccess::ui(window)->comboBox_hash_type->currentData().toInt(), 0);
}

int main(int argc, char *argv[])
{
    TestArchiveImportDialog test;
    return TestEnvironment::run(&test, argc, argv, /*needsGui=*/true);
}

#include "tst_archiveimportdialog.moc"
