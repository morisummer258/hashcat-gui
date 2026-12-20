/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef TASKHISTORYSTORE_H
#define TASKHISTORYSTORE_H

#include "hashcatoptions.h"
#include "hashcatparseoptions.h"
#include "potfile/potfilecheck.h"
#include "potfile/potfileshowparser.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QSet>
#include <QString>

struct TaskHistoryEntry {
    QString id;
    QDateTime submittedAt;
    QString hashcatPath;
    QString hashInput;
    QString queryHashInput;
    bool hashInputIsFile = false;
    QString hashModeName;
    QString command;
    QString session;
    QString snapshotNote;
    QString recoveryNote;
    HashcatParseOptions parse;
    bool potfileEnabled = true;
    QString potfilePath;
    PotfileShowParser::Entries recovered;
    int cracked = -1;
    int left = -1;
    QDateTime checkedAt;
};

class TaskHistoryStore
{
    Q_DECLARE_TR_FUNCTIONS(TaskHistoryStore)

public:
    explicit TaskHistoryStore(QString directory = {});

    static QString defaultDirectory();
    QList<TaskHistoryEntry> entries() const;
    QString error() const;
    TaskHistoryEntry prepare(const HashcatOptions &options, const QString &resolvedHashcatPath,
                             const QString &modeName, const QString &command) const;
    bool append(const TaskHistoryEntry &entry);
    bool updateRecovery(const QString &id, const PotfileCheckResult &result);
    bool remove(const QString &id);
    bool clear();
    void discardPrepared(const TaskHistoryEntry &entry) const;
    bool reload();

private:
    bool write(const QList<TaskHistoryEntry> &entries, const QHash<QString, QJsonObject> &objects);
    bool createDirectory();
    QString inputDirectory() const;
    bool inputDirectoryIsManaged() const;
    void cleanupSnapshots(const QList<TaskHistoryEntry> &removed);

    QString m_directory;
    QString m_error;
    QList<TaskHistoryEntry> m_entries;
    QJsonObject m_document;
    QHash<QString, QJsonObject> m_objects;
    mutable QSet<QString> m_preparedSnapshots;
};

#endif // TASKHISTORYSTORE_H
