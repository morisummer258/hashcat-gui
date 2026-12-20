/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "archivehashparser.h"
#include "testenvironment.h"

namespace
{
// hashcat modules 11600 and 13600 self-test hashes.
const QByteArray SevenZipHash = "$7z$0$14$0$$11$33363437353138333138300000000000$2365089182$16$12$"
                                "d00321533b483f54a523f624a5f63269";
const QByteArray WinZipHash = "$zip2$*0*1*0*0675369741458183*5dc5*0**36b85538918416712640*$/zip2$";

// Extracted from self-created archives with password ArchiveTest42.
const QByteArray RealSevenZipHash =
    "$7z$0$19$0$$16$7487326c1861d17d0fa6347c7fe3bd25$1124152558$128$114$"
    "70ad7fa0953fad5df015e651b4147a96962ec6a8a5cdf732e774165e312e2d99a0afb1dbabf1c54936e0f84d7c362d"
    "7e475"
    "c0818e56c4c17882f4debc6c2bba423a54df206c9567b18942021115d559b49c463c9a260ee0739ab73af2c7889178"
    "079ec"
    "8caea1ce46df00c5cf6378f7d294d16b450b21713cd32c1696d1511513";
const QByteArray RealWinZipHash =
    "$zip2$*0*3*0*d9ab440dcad023f0b459c12733620861*68f5*76*"
    "897b173240e81dffcce806e3319d0c530a7d7df19ae34073787a85297484977dbbd614489293035af723bfc64f6550"
    "96f5ef"
    "23fc99120910ec8f3acd3d2c5480306cf2dc7f0d4462ba4342e5591dbc858da74c94e3e57d5f60243e8c7e2e0e39bf"
    "5ea6"
    "8c00e82c5494aa9da07f140e66270ea3d5e93e*7a6b1aba424b606c3289*$/zip2$";
const QByteArray RealPkzipHash =
    "$pkzip2$1*1*2*0*82*1f6*c2031ac3*0*28*8*82*c203*630a*"
    "62d0214be3926726249334e25a452de53c8321db3b8bfec056ccfb95bebe49efdc51db285eb6bcb7d04d5ed266b829"
    "bd714"
    "bd77f8b65f544800cf722daa4e6d9980cc64c5fdf788a9d8e3fcb1b8ad78ae3cc8f2f09005cbd11153336797e34a40"
    "064f2"
    "deda39c7acdfe692612df422027c16b590537c707beefa4e298e300660304e*$/pkzip2$";

QByteArray pkZipHash(const QList<int> &compressionTypes, bool fullData = true,
                     bool versionTwo = false)
{
    const QByteArray start = versionTwo ? "$pkzip2$" : "$pkzip$";
    const QByteArray stop = versionTwo ? "$/pkzip2$" : "$/pkzip$";
    QByteArray hash = start + QByteArray::number(compressionTypes.size()) + "*1*";
    for (qsizetype i = 0; i < compressionTypes.size(); ++i) {
        const bool full = fullData && i == compressionTypes.size() - 1;
        hash += full ? "2*0*c*0*00000000*0*0*" : "1*0*";
        hash += QByteArray::number(compressionTypes.at(i)) + "*c*1234*";
        if (versionTwo) {
            hash += "5678*";
        }
        hash += "000102030405060708090a0b*";
    }
    return hash + stop;
}
} // namespace

class TestArchiveHashParser : public QObject
{
    Q_OBJECT

private slots:
    void importsSevenZipWithJohnPrefix();
    void importsWinZipWithJohnFields();
    void importsWinZipWithHashMarkersInFilename();
    void importsRealExtractorOutput_data();
    void importsRealExtractorOutput();
    void pkZipModes_data();
    void pkZipModes();
    void importsCompressedSevenZip_data();
    void importsCompressedSevenZip();
    void deduplicatesHashes();
    void rejectsWrongFormat();
    void rejectsMixedModesWithoutPartialResults();
    void malformedOutput_data();
    void malformedOutput();
    void rejectsOutputLimit();
    void rejectsTooManyHashes();
};

void TestArchiveHashParser::importsSevenZipWithJohnPrefix()
{
    const auto result = ArchiveHashParser::parse("folder:sample.7z:" + SevenZipHash + "\r\n",
                                                 ArchiveHashParser::Format::SevenZip);
    QVERIFY2(result.isValid(), qPrintable(result.error));
    QCOMPARE(result.hashType, 11600);
    QCOMPARE(result.hashes, QStringList{QString::fromLatin1(SevenZipHash)});
}

void TestArchiveHashParser::importsWinZipWithJohnFields()
{
    const auto result = ArchiveHashParser::parse("file.zip/entry.txt:" + WinZipHash
                                                     + ":entry.txt:file.zip:C:\\file.zip\n",
                                                 ArchiveHashParser::Format::Zip);
    QVERIFY2(result.isValid(), qPrintable(result.error));
    QCOMPARE(result.hashType, 13600);
    QCOMPARE(result.hashes, QStringList{QString::fromLatin1(WinZipHash)});
}

void TestArchiveHashParser::importsWinZipWithHashMarkersInFilename()
{
    for (const QByteArray &marker : {QByteArray("$7z$"), QByteArray("$zip2$"),
                                     QByteArray("$pkzip$"), QByteArray("$pkzip2$")}) {
        for (const QByteArray &name : {marker + "name.zip", "literal" + marker + "name.zip"}) {
            const auto result = ArchiveHashParser::parse(name + "/sample.txt:" + RealWinZipHash
                                                             + ":sample.txt:" + name + '\n',
                                                         ArchiveHashParser::Format::Zip);
            QVERIFY2(result.isValid(), qPrintable(result.error));
            QCOMPARE(result.hashType, 13600);
            QCOMPARE(result.hashes, QStringList{QString::fromLatin1(RealWinZipHash)});
        }
    }
}

void TestArchiveHashParser::importsRealExtractorOutput_data()
{
    QTest::addColumn<QByteArray>("output");
    QTest::addColumn<QByteArray>("hash");
    QTest::addColumn<int>("format");
    QTest::addColumn<int>("mode");
    QTest::newRow("7z2hashcat-encrypted-header")
        << RealSevenZipHash + "\n"
        << RealSevenZipHash << int(ArchiveHashParser::Format::SevenZip) << 11600;
    QTest::newRow("zip2john-aes256")
        << "zip-aes.zip/sample.txt:" + RealWinZipHash + ":sample.txt:zip-aes.zip:zip-aes.zip\n"
        << RealWinZipHash << int(ArchiveHashParser::Format::Zip) << 13600;
    QTest::newRow("zip2john-zipcrypto")
        << "zipcrypto.zip/sample.txt:" + RealPkzipHash
               + ":sample.txt:zipcrypto.zip::zipcrypto.zip\n"
        << RealPkzipHash << int(ArchiveHashParser::Format::Zip) << 17200;
}

void TestArchiveHashParser::importsRealExtractorOutput()
{
    QFETCH(QByteArray, output);
    QFETCH(QByteArray, hash);
    QFETCH(int, format);
    QFETCH(int, mode);
    const auto result =
        ArchiveHashParser::parse(output, static_cast<ArchiveHashParser::Format>(format));
    QVERIFY2(result.isValid(), qPrintable(result.error));
    QCOMPARE(result.hashType, mode);
    QCOMPARE(result.hashes, QStringList{QString::fromLatin1(hash)});
}

void TestArchiveHashParser::pkZipModes_data()
{
    QTest::addColumn<QByteArray>("hash");
    QTest::addColumn<int>("mode");
    QTest::newRow("single-deflate") << pkZipHash({8}) << 17200;
    QTest::newRow("single-stored") << pkZipHash({0}) << 17210;
    QTest::newRow("multi-deflate") << pkZipHash({8, 8}) << 17220;
    QTest::newRow("multi-mixed") << pkZipHash({8, 0}) << 17225;
    QTest::newRow("checksum-only") << pkZipHash({8, 0, 8}, false) << 17230;
    QTest::newRow("pkzip2") << pkZipHash({8}, true, true) << 17200;
}

void TestArchiveHashParser::pkZipModes()
{
    QFETCH(QByteArray, hash);
    QFETCH(int, mode);
    const auto result = ArchiveHashParser::parse("file.zip:" + hash + ":metadata\n",
                                                 ArchiveHashParser::Format::Zip);
    QVERIFY2(result.isValid(), qPrintable(result.error));
    QCOMPARE(result.hashType, mode);
    QCOMPARE(result.hashes, QStringList{QString::fromLatin1(hash)});
}

void TestArchiveHashParser::importsCompressedSevenZip_data()
{
    QTest::addColumn<QByteArray>("hash");
    QTest::newRow("lzma1") << QByteArray(SevenZipHash).replace("$7z$0$", "$7z$1$")
                                  + "$12$5d00001000";
    QTest::newRow("lzma2") << QByteArray(SevenZipHash).replace("$7z$0$", "$7z$2$") + "$12$10";
    QTest::newRow("lzma1-bcj") << QByteArray(SevenZipHash).replace("$7z$0$", "$7z$17$")
                                      + "$12$5d00001000$00000000";
    QTest::newRow("lzma1-delta") << QByteArray(SevenZipHash).replace("$7z$0$", "$7z$145$")
                                        + "$12$5d00001000$00";
}

void TestArchiveHashParser::importsCompressedSevenZip()
{
    QFETCH(QByteArray, hash);
    const auto result = ArchiveHashParser::parse(hash, ArchiveHashParser::Format::SevenZip);
    QVERIFY2(result.isValid(), qPrintable(result.error));
    QCOMPARE(result.hashType, 11600);
    QCOMPARE(result.hashes, QStringList{QString::fromLatin1(hash)});
}

void TestArchiveHashParser::deduplicatesHashes()
{
    const auto result = ArchiveHashParser::parse("diagnostic preamble\n" + WinZipHash
                                                     + "\nentry:" + WinZipHash + ":metadata\n",
                                                 ArchiveHashParser::Format::Zip);
    QVERIFY2(result.isValid(), qPrintable(result.error));
    QCOMPARE(result.hashes.size(), 1);
}

void TestArchiveHashParser::rejectsWrongFormat()
{
    QVERIFY(!ArchiveHashParser::parse(SevenZipHash, ArchiveHashParser::Format::Zip).isValid());
    QVERIFY(!ArchiveHashParser::parse(WinZipHash, ArchiveHashParser::Format::SevenZip).isValid());
}

void TestArchiveHashParser::rejectsMixedModesWithoutPartialResults()
{
    for (const QByteArray &second : {SevenZipHash, pkZipHash({8}), pkZipHash({0})}) {
        const auto result = ArchiveHashParser::parse(WinZipHash + "\n" + second,
                                                     ArchiveHashParser::Format::Unknown);
        QVERIFY(!result.isValid());
        QVERIFY(result.hashes.isEmpty());
        QVERIFY(!result.error.isEmpty());
    }
    const auto result = ArchiveHashParser::parse(pkZipHash({8}) + "\n" + pkZipHash({0}),
                                                 ArchiveHashParser::Format::Zip);
    QVERIFY(!result.isValid());
    QVERIFY(result.hashes.isEmpty());
}

void TestArchiveHashParser::malformedOutput_data()
{
    QTest::addColumn<QByteArray>("output");
    QTest::newRow("empty") << QByteArray();
    QTest::newRow("diagnostics-only") << QByteArray("No encrypted data was found\n");
    QTest::newRow("missing-terminator") << WinZipHash.left(WinZipHash.size() - 7);
    QTest::newRow("bad-suffix") << WinZipHash + "unexpected";
    QTest::newRow("zfile") << QByteArray(
        "$zip2$*0*1*0*0675369741458183*5dc5*100*ZFILE*file.zip*0*0*"
        "36b85538918416712640*$/zip2$");
    QTest::newRow("bad-sevenzip-length") << QByteArray(SevenZipHash).replace("$16$12$", "$17$12$");
    QTest::newRow("salted-sevenzip") << QByteArray(SevenZipHash).replace("$0$$11$", "$1$00$11$");
    QTest::newRow("truncated-sevenzip") << QByteArray(SevenZipHash).replace("$7z$0$", "$7z$128$");
    QTest::newRow("unsupported-bcj2-filter")
        << QByteArray(SevenZipHash).replace("$7z$0$", "$7z$33$") + "$12$5d00001000$";
    QTest::newRow("filter-with-deflate")
        << QByteArray(SevenZipHash).replace("$7z$0$", "$7z$23$") + "$12$$";
    QTest::newRow("missing-delta-attributes")
        << QByteArray(SevenZipHash).replace("$7z$0$", "$7z$145$") + "$12$5d00001000$";
    QTest::newRow("filter-attributes-without-filter")
        << QByteArray(SevenZipHash).replace("$7z$0$", "$7z$1$") + "$12$5d00001000$00";
    QTest::newRow("short-zip-salt") << QByteArray(WinZipHash).replace("0675369741458183", "00");
    QTest::newRow("bad-zip-length") << QByteArray(WinZipHash).replace("*0**", "*1**");
    QTest::newRow("external-pkzip-data")
        << pkZipHash({8}).replace("$pkzip$1*1*2*", "$pkzip$1*1*3*");
    QTest::newRow("short-pkzip-data") << pkZipHash({8}).replace("000102030405060708090a0b", "00");
    QTest::newRow("wrong-full-pkzip-length") << pkZipHash({8}).replace("*2*0*c*", "*2*0*d*");
    QTest::newRow("checksum-too-few-entries") << pkZipHash({8}, false);
    QTest::newRow("securezip") << QByteArray("archive:$zip3$*0*1*128*0*00*00*0*0*0*entry");
    QTest::newRow("shell-prefix") << "status " + SevenZipHash;
}

void TestArchiveHashParser::malformedOutput()
{
    QFETCH(QByteArray, output);
    const auto result = ArchiveHashParser::parse(output, ArchiveHashParser::Format::Unknown);
    QVERIFY(!result.isValid());
    QVERIFY(result.hashes.isEmpty());
    QCOMPARE(result.hashType, -1);
    QVERIFY(!result.error.isEmpty());
}

void TestArchiveHashParser::rejectsOutputLimit()
{
    const auto result = ArchiveHashParser::parse(QByteArray(32 * 1024 * 1024 + 1, 'x'),
                                                 ArchiveHashParser::Format::Zip);
    QVERIFY(!result.isValid());
    QVERIFY(!result.error.isEmpty());
}

void TestArchiveHashParser::rejectsTooManyHashes()
{
    QByteArray output;
    for (int i = 0; i < 257; ++i) {
        QByteArray hash = WinZipHash;
        hash.replace("*5dc5*", "*" + QByteArray::number(i, 16) + "*");
        output += hash + '\n';
    }
    const auto result = ArchiveHashParser::parse(output, ArchiveHashParser::Format::Zip);
    QVERIFY(!result.isValid());
    QVERIFY(result.hashes.isEmpty());
    QVERIFY(!result.error.isEmpty());
}

int main(int argc, char *argv[])
{
    TestArchiveHashParser test;
    return TestEnvironment::run(&test, argc, argv, /*needsGui=*/false);
}

#include "tst_archivehashparser.moc"
