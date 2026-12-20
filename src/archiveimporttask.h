/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef ARCHIVEIMPORTTASK_H
#define ARCHIVEIMPORTTASK_H

#include "appconstants.h"
#include "archivehashparser.h"

#include <QObject>
#include <QProcess>
#include <QTimer>

class ArchiveImportTask : public QObject
{
    Q_OBJECT

public:
    using Format = ArchiveHashParser::Format;
    struct Tools {
        QString extractor;
        QString interpreter;
    };

    explicit ArchiveImportTask(QObject *parent = nullptr,
                               int timeoutMs = AppConstants::ArchiveImport::TimeoutMs,
                               qsizetype outputLimit = AppConstants::ArchiveImport::MaxOutputBytes);
    ~ArchiveImportTask() override;

    static Format detectFormat(const QString &path);
    static Tools configuredTools(Format format);
    static void saveTools(Format format, const Tools &tools);
    static QString saveHashes(const QStringList &hashes, QString *error = nullptr);

    void start(const QString &archivePath, const Tools &tools);
    void cancel();
    [[nodiscard]] bool isRunning() const;

signals:
    void finished(const ArchiveHashParser::Result &result);

private:
    QProcess m_process;
    QTimer m_timer;
    QByteArray m_output;
    QByteArray m_errors;
    QString m_failure;
    Format m_format = Format::Unknown;
    int m_timeoutMs;
    qsizetype m_outputLimit;
    bool m_running = false;

    void readOutput();
    void complete();
    void fail(const QString &error);
};

#endif // ARCHIVEIMPORTTASK_H
