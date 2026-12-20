/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: Rainer Größlinger
 */

#ifndef TASKHISTORYWIDGET_H
#define TASKHISTORYWIDGET_H

#include "hashcatrunner.h"
#include "taskhistorystore.h"

#include <QList>
#include <QPointer>
#include <QString>
#include <QWidget>

class PotfileCheck;
class QPushButton;
class QTableWidget;
class QTextEdit;

class TaskHistoryWidget : public QWidget
{
    Q_OBJECT

public:
    explicit TaskHistoryWidget(QWidget *parent = nullptr,
                               HashcatRunner::Query query = HashcatRunner::execute,
                               QString directory = {});
    ~TaskHistoryWidget() override;

    void reload();
    void recordAdded(const QString &id);

signals:
    void warningRequested(QString message);

private:
    TaskHistoryStore m_store;
    HashcatRunner::Query m_query;
    QList<TaskHistoryEntry> m_entries;
    QTableWidget *m_tasks = nullptr;
    QTableWidget *m_recovered = nullptr;
    QTextEdit *m_command = nullptr;
    QTextEdit *m_status = nullptr;
    QPushButton *m_refresh = nullptr;
    QPushButton *m_cancel = nullptr;
    QPushButton *m_remove = nullptr;
    QPushButton *m_clear = nullptr;
    QPointer<PotfileCheck> m_check;
    QString m_selectedId;
    QString m_message;
    quint64 m_generation = 0;

    [[nodiscard]] const TaskHistoryEntry *selectedEntry() const;
    void rebuildTasks();
    void selectionChanged();
    void showSelected();
    void refreshRecovery();
    void removeSelected();
    void clearRecords();
    void recordsRemoved();
    void cancelCheck();
    void showWarning(const QString &message);
};

#endif // TASKHISTORYWIDGET_H
