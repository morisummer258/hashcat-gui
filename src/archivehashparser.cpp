/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "archivehashparser.h"

#include "appconstants.h"

#include <QSet>
#include <algorithm>
#include <limits>

namespace
{
namespace Import = AppConstants::ArchiveImport;

bool isHex(const QString &value)
{
    return std::ranges::all_of(value, [](QChar character) {
        const ushort code = character.unicode();
        return (code >= '0' && code <= '9') || (code >= 'a' && code <= 'f')
               || (code >= 'A' && code <= 'F');
    });
}

bool number(const QString &value, int base, quint64 maximum, quint64 &result)
{
    if (value.isEmpty() || !isHex(value)) {
        return false;
    }
    if (base == 10 && !std::ranges::all_of(value, [](QChar character) {
            return character >= QLatin1Char('0') && character <= QLatin1Char('9');
        })) {
        return false;
    }
    bool ok = false;
    result = value.toULongLong(&ok, base);
    return ok && result <= maximum;
}

bool boundedNumber(const QString &value, int base, quint64 maximum)
{
    quint64 parsed = 0;
    return number(value, base, maximum, parsed);
}

bool hasHashHead(const QString &line, qsizetype start, QLatin1StringView marker)
{
    const qsizetype payload = start + marker.size();
    if (marker == Import::WinZipMarker) {
        return payload < line.size() && line.at(payload) == QLatin1Char('*');
    }
    const bool isSevenZip = marker == Import::SevenZipMarker;
    const qsizetype stop = line.indexOf(isSevenZip ? QLatin1Char('$') : QLatin1Char('*'), payload);
    return stop > payload
           && boundedNumber(line.mid(payload, stop - payload), isSevenZip ? 10 : 16,
                            isSevenZip ? 255 : 8);
}

bool sevenZip(const QString &hash)
{
    const QStringList fields = hash.split(QLatin1Char('$'), Qt::KeepEmptyParts);
    if (fields.size() != 12 && fields.size() != 14 && fields.size() != 15) {
        return false;
    }
    quint64 type = 0;
    quint64 saltLength = 0;
    quint64 ivLength = 0;
    quint64 dataLength = 0;
    quint64 unpackLength = 0;
    if (!fields.at(0).isEmpty() || fields.at(1) != QLatin1StringView("7z")
        || !number(fields.at(2), 10, 255, type) || !boundedNumber(fields.at(3), 10, 31)
        || !number(fields.at(4), 10, 16, saltLength)
        || fields.at(5).size() != static_cast<qsizetype>(saltLength * 2) || !isHex(fields.at(5))
        || !number(fields.at(6), 10, 16, ivLength) || fields.at(7).size() != 32
        || !isHex(fields.at(7))
        || !boundedNumber(fields.at(8), 10, std::numeric_limits<quint32>::max())
        || !number(fields.at(9), 10, Import::MaxArchiveDataBytes, dataLength) || dataLength == 0
        || !number(fields.at(10), 10, dataLength, unpackLength)
        || fields.at(11).size() != static_cast<qsizetype>(dataLength * 2)
        || !isHex(fields.at(11))) {
        return false;
    }
    // hashcat's 7-Zip module does not accept salt or the padding-only format.
    if (saltLength != 0 || type == 128) {
        return false;
    }
    if (type == 0) {
        return fields.size() == 12;
    }
    const quint64 coder = type & 15;
    if ((coder != 1 && coder != 2 && coder != 7 && coder != 8) || fields.size() < 14
        || !boundedNumber(fields.at(12), 10, 9999999) || !isHex(fields.at(13))
        || fields.at(13).size() > 10 || fields.at(13).size() % 2 != 0) {
        return false;
    }
    if ((coder == 1 && fields.at(13).size() != 10) || (coder == 2 && fields.at(13).size() != 2)) {
        return false;
    }
    const quint64 filter = type >> 4;
    if (filter == 0) {
        return fields.size() == 14;
    }
    if ((coder != 1 && coder != 2)
        || (filter != 1 && filter != 3 && filter != 4 && filter != 5 && filter != 6 && filter != 7
            && filter != 9)) {
        return false;
    }
    const QString attributes = fields.size() == 15 ? fields.at(14) : QString();
    if (!isHex(attributes)) {
        return false;
    }
    return filter == 9 ? attributes.size() == 2 : (attributes.isEmpty() || attributes.size() == 8);
}

bool winZip(const QString &hash)
{
    const QStringList fields = hash.split(QLatin1Char('*'), Qt::KeepEmptyParts);
    if (fields.size() != 10 || fields.at(0) != Import::WinZipMarker
        || fields.at(9) != Import::WinZipTerminator || fields.at(1) != QLatin1StringView("0")
        || fields.at(3) != QLatin1StringView("0")) {
        return false;
    }
    quint64 strength = 0;
    quint64 dataLength = 0;
    if (!number(fields.at(2), 10, 3, strength) || strength == 0
        || fields.at(4).size() != static_cast<qsizetype>((4 + 4 * strength) * 2)
        || !isHex(fields.at(4)) || !boundedNumber(fields.at(5), 16, 0xffff)
        || !number(fields.at(6), 16, Import::MaxArchiveDataBytes - 1, dataLength)
        || fields.at(7).size() != static_cast<qsizetype>(dataLength * 2) || !isHex(fields.at(7))
        || fields.at(8).size() != 20 || !isHex(fields.at(8))) {
        return false;
    }
    return true;
}

int pkZip(const QString &hash, bool versionTwo)
{
    const QString start(versionTwo ? Import::PkzipTwoMarker : Import::PkzipMarker);
    const QString stop(versionTwo ? Import::PkzipTwoTerminator : Import::PkzipTerminator);
    const QStringList fields = hash.split(QLatin1Char('*'), Qt::KeepEmptyParts);
    if (fields.size() < 3 || fields.constLast() != stop || !fields.at(0).startsWith(start)) {
        return -1;
    }
    quint64 count = 0;
    quint64 checksumBytes = 0;
    if (!number(fields.at(0).mid(start.size()), 16, 8, count) || count == 0
        || !number(fields.at(1), 16, 2, checksumBytes) || checksumBytes == 0) {
        return -1;
    }
    qsizetype position = 2;
    bool hasFullData = false;
    bool hasStoredData = false;
    for (quint64 entry = 0; entry < count; ++entry) {
        quint64 dataType = 0;
        quint64 compressedLength = 0;
        if (position + 2 >= fields.size() || !number(fields.at(position++), 16, 2, dataType)
            || dataType == 0 || !boundedNumber(fields.at(position++), 16, 255)) {
            // Data type 3 references an external archive instead of inline data.
            return -1;
        }
        if (dataType == 2) {
            hasFullData = true;
            if (position + 5 >= fields.size()
                || !number(fields.at(position), 16, Import::MaxPkzipDataBytes, compressedLength)) {
                return -1;
            }
            ++position;
            for (int field = 0; field < 4; ++field) {
                if (!boundedNumber(fields.at(position++), 16,
                                   std::numeric_limits<quint32>::max())) {
                    return -1;
                }
            }
        }
        quint64 compression = 0;
        quint64 dataLength = 0;
        const qsizetype remainingFields = versionTwo ? 5 : 4;
        if (position + remainingFields >= fields.size()
            || !number(fields.at(position++), 16, 8, compression)
            || (compression != 0 && compression != 8)
            || !number(fields.at(position++), 16, Import::MaxPkzipDataBytes, dataLength)
            || dataLength < 12 || !boundedNumber(fields.at(position++), 16, 0xffff)) {
            return -1;
        }
        if (versionTwo && !boundedNumber(fields.at(position++), 16, 0xffff)) {
            return -1;
        }
        if (!isHex(fields.at(position))
            || fields.at(position).size() != static_cast<qsizetype>(dataLength * 2)
            || (dataType == 2 && compressedLength != dataLength)) {
            return -1;
        }
        ++position;
        hasStoredData = hasStoredData || compression == 0;
    }
    if (position != fields.size() - 1) {
        return -1;
    }
    if (!hasFullData) {
        return count >= 3 ? Import::PkzipChecksumHashType : -1;
    }
    if (count == 1) {
        return hasStoredData ? Import::PkzipStoredHashType : Import::PkzipCompressedHashType;
    }
    return hasStoredData ? Import::PkzipMixedMultiHashType : Import::PkzipCompressedMultiHashType;
}
} // namespace

ArchiveHashParser::Result ArchiveHashParser::parse(const QByteArray &output, Format expected)
{
    Result result;
    const auto fail = [&result](const QString &message) {
        result.hashes.clear();
        result.hashType = -1;
        result.error = message;
        return result;
    };
    if (output.size() > Import::MaxOutputBytes) {
        return fail(tr("The extractor output is too large to import."));
    }
    QSet<QString> uniqueHashes;
    int family = -1;
    for (const QByteArray &rawLine : output.split('\n')) {
        if (rawLine.size() > Import::MaxLineBytes) {
            return fail(tr("An extracted hash is too large to import."));
        }
        const QString line = QString::fromUtf8(rawLine).trimmed();
        QString marker;
        QString terminator;
        qsizetype start = -1;
        int lineFamily = -1;
        bool sawMarker = false;
        for (const QLatin1StringView candidate : {Import::SevenZipMarker, Import::WinZipMarker,
                                                  Import::PkzipMarker, Import::PkzipTwoMarker}) {
            qsizetype found = line.indexOf(candidate);
            sawMarker = sawMarker || found >= 0;
            while (found >= 0
                   && ((found > 0 && line.at(found - 1) != QLatin1Char(':'))
                       || !hasHashHead(line, found, candidate))) {
                found = line.indexOf(candidate, found + candidate.size());
            }
            if (found >= 0 && (start < 0 || found < start)) {
                marker = QString(candidate);
                start = found;
            }
        }
        if (start < 0) {
            if (sawMarker) {
                return fail(tr("The extractor returned an invalid hash prefix."));
            }
            if (line.contains(Import::SecureZipMarker)) {
                return fail(tr("SecureZIP encryption is not supported by archive import."));
            }
            continue;
        }
        QString hash;
        int hashType = -1;
        if (marker == Import::SevenZipMarker) {
            lineFamily = 0;
            if (expected == Format::Zip) {
                return fail(tr("The extractor returned a 7-Zip hash for a ZIP archive."));
            }
            hash = line.mid(start).section(QLatin1Char(':'), 0, 0);
            if (!sevenZip(hash)) {
                return fail(tr("The extractor returned a malformed or unsupported 7-Zip hash."));
            }
            hashType = Import::SevenZipHashType;
        } else {
            if (expected == Format::SevenZip) {
                return fail(tr("The extractor returned a ZIP hash for a 7-Zip archive."));
            }
            const bool isWinZip = marker == Import::WinZipMarker;
            const bool versionTwo = marker == Import::PkzipTwoMarker;
            lineFamily = isWinZip ? 1 : 2;
            terminator = QString(
                isWinZip ? Import::WinZipTerminator
                         : (versionTwo ? Import::PkzipTwoTerminator : Import::PkzipTerminator));
            const qsizetype stop = line.indexOf(terminator, start + marker.size());
            if (stop < 0) {
                return fail(tr("The extractor returned an incomplete ZIP hash."));
            }
            const qsizetype after = stop + terminator.size();
            if (after < line.size() && line.at(after) != QLatin1Char(':')) {
                return fail(tr("The extractor returned invalid data after the ZIP hash."));
            }
            hash = line.mid(start, after - start);
            if (hash.contains(Import::ExternalZipDataMarker)) {
                return fail(tr("The ZIP hash references archive data instead of including it. "
                               "Choose a smaller encrypted entry or another extractor."));
            }
            hashType =
                isWinZip ? (winZip(hash) ? Import::WinZipHashType : -1) : pkZip(hash, versionTwo);
            if (hashType < 0) {
                return fail(tr("The extractor returned a malformed or unsupported ZIP hash."));
            }
        }
        if ((family >= 0 && family != lineFamily)
            || (result.hashType >= 0 && result.hashType != hashType)) {
            return fail(tr("The archive contains hashes requiring different modes. "
                           "Extract one encrypted entry at a time."));
        }
        family = lineFamily;
        result.hashType = hashType;
        if (!uniqueHashes.contains(hash)) {
            if (result.hashes.size() >= Import::MaxHashes) {
                return fail(tr("The extractor returned too many hashes to import."));
            }
            uniqueHashes.insert(hash);
            result.hashes.append(hash);
        }
    }
    if (result.hashes.isEmpty()) {
        return fail(tr("No supported encrypted archive hashes were found. "
                       "The archive may be unencrypted or use unsupported encryption."));
    }
    return result;
}
