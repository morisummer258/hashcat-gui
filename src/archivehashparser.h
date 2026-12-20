/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef ARCHIVEHASHPARSER_H
#define ARCHIVEHASHPARSER_H

#include <QByteArray>
#include <QCoreApplication>
#include <QString>
#include <QStringList>

class ArchiveHashParser
{
    Q_DECLARE_TR_FUNCTIONS(ArchiveHashParser)

public:
    enum class Format { Unknown, Zip, SevenZip };

    struct Result {
        QStringList hashes;
        int hashType = -1;
        QString error;

        [[nodiscard]] bool isValid() const
        {
            return !hashes.isEmpty() && error.isEmpty();
        }
    };

    static Result parse(const QByteArray &output, Format expected);
};

#endif // ARCHIVEHASHPARSER_H
