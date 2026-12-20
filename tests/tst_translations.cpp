/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: Rainer Größlinger
 */

#include "appconstants.h"
#include "testenvironment.h"

#include <QDir>
#include <QFile>
#include <QLocale>
#include <QTranslator>

// What main() loads from and what the settings dialog offers have to be the
// same thing: the catalogs are inside the binary - not files sitting next to
// it that only a developer's build tree has - and neither list may know more
// than the other.
class TestTranslations : public QObject
{
    Q_OBJECT

private slots:
    void everyOfferedLanguageIsEmbedded();
    void everyEmbeddedCatalogIsOffered();
    void chineseCatalogsLoadByLocaleAndTranslateNewFeatures_data();
    void chineseCatalogsLoadByLocaleAndTranslateNewFeatures();
};

// Every language the settings dialog offers must really arrive - a code
// without a catalog would be a combo entry whose selection changes nothing.
void TestTranslations::everyOfferedLanguageIsEmbedded()
{
#ifndef HASHCAT_GUI_QM_EMBEDDED
    QSKIP("built without Qt6 LinguistTools - there are no catalogs to embed");
#endif
    for (const auto &language : AppConstants::Languages::Available) {
        const QString code = QString::fromUtf8(language.code);
        // English is the source language and deliberately has no catalog:
        // nothing answers for an English locale, so main() stays on the
        // source strings - which are English.
        if (code == QStringLiteral("en")) {
            continue;
        }
        QVERIFY2(
            QFile::exists(QStringLiteral(":/i18n/hashcat-gui_%1.qm").arg(code)),
            qPrintable(QStringLiteral("the offered language \"%1\" has no catalog").arg(code)));
    }
}

// ... and the other way round: a catalog that the settings dialog does not
// offer is dead weight the dialog forgot about.
void TestTranslations::everyEmbeddedCatalogIsOffered()
{
#ifndef HASHCAT_GUI_QM_EMBEDDED
    QSKIP("built without Qt6 LinguistTools - there are no catalogs to embed");
#endif
    const QString prefix = QStringLiteral("hashcat-gui_");
    const QStringList catalogs =
        QDir(QStringLiteral(":/i18n")).entryList({prefix + QStringLiteral("*.qm")});
    QVERIFY2(!catalogs.isEmpty(), "no catalogs are embedded at all");

    for (const QString &catalog : catalogs) {
        QString code = catalog.mid(prefix.size());
        code.chop(3); // ".qm"

        bool offered = false;
        for (const auto &language : AppConstants::Languages::Available) {
            if (code == QString::fromUtf8(language.code)) {
                offered = true;
                break;
            }
        }
        QVERIFY2(offered, qPrintable(QStringLiteral("the catalog \"%1\" is not offered by the "
                                                    "settings dialog")
                                         .arg(catalog)));
    }
}

void TestTranslations::chineseCatalogsLoadByLocaleAndTranslateNewFeatures_data()
{
    QTest::addColumn<QString>("code");
    QTest::newRow("simplified-chinese") << QStringLiteral("zh_CN");
    QTest::newRow("traditional-chinese") << QStringLiteral("zh_TW");
}

void TestTranslations::chineseCatalogsLoadByLocaleAndTranslateNewFeatures()
{
#ifndef HASHCAT_GUI_QM_EMBEDDED
    QSKIP("built without Qt6 LinguistTools - there are no catalogs to load");
#endif
    QFETCH(QString, code);
    QVERIFY(QFile::exists(QStringLiteral(":/i18n/hashcat-gui_%1.qm").arg(code)));
    QTranslator translator;
    QVERIFY2(translator.load(QLocale(code), QStringLiteral("hashcat-gui"), QStringLiteral("_"),
                             QStringLiteral(":/i18n"), QStringLiteral(".qm")),
             qPrintable(code));
    QCOMPARE(translator.language(), code);
    const QLocale loadedLocale(translator.language());
    QCOMPARE(loadedLocale.language(), QLocale::Chinese);
    QCOMPARE(loadedLocale.script(), code == QStringLiteral("zh_CN")
                                        ? QLocale::SimplifiedHanScript
                                        : QLocale::TraditionalHanScript);

    struct Message {
        const char *context;
        const char *source;
    };
    const Message messages[]{
        {"ArchiveImportDialog", "Import archive hashes"},
        {"ArchiveImportDialog", "I&mport"},
        {"MainWindow", "Task history"},
        {"TaskHistoryWidget", "Reload history"},
        {"TaskHistoryWidget", "Refresh recovery"},
        {"TaskHistoryWidget", "Delete selected record"},
        {"TaskHistoryWidget", "Delete all records"},
        {"TaskHistoryWidget",
         "Delete all task history records? This does not stop running tasks."}};
    for (const Message &message : messages) {
        const QString translated = translator.translate(message.context, message.source);
        QVERIFY2(!translated.isEmpty() && translated != QString::fromUtf8(message.source),
                 qPrintable(QStringLiteral("%1: %2/%3 has no translation")
                                .arg(code, QString::fromUtf8(message.context),
                                     QString::fromUtf8(message.source))));
    }
}

int main(int argc, char *argv[])
{
    TestTranslations test;
    return TestEnvironment::run(&test, argc, argv, /*needsGui=*/false);
}

#include "tst_translations.moc"
