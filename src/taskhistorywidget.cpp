/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: Rainer Größlinger
 */

#include "taskhistorywidget.h"

#include "appconstants.h"
#include "potfile/potfilecheck.h"

#include <QAbstractItemView>
#include <QFile>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLocale>
#include <QMessageBox>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStringList>
#include <QTableWidget>
#include <QTextEdit>
#include <QVBoxLayout>

#include <algorithm>
#include <utility>

namespace
{
void configureTable(QTableWidget *table)
{
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setWordWrap(false);
    table->setMinimumSize(0, 0);
    table->verticalHeader()->setVisible(false);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    table->horizontalHeader()->setStretchLastSection(true);
}

void configureText(QTextEdit *text)
{
    text->setReadOnly(true);
    text->setAcceptRichText(false);
    text->setMinimumSize(0, 0);
    text->setMaximumHeight(110);
}

QString localTime(const QDateTime &time)
{
    return QLocale().toString(time.toLocalTime(), QLocale::ShortFormat);
}
} // namespace

TaskHistoryWidget::TaskHistoryWidget(QWidget *parent, HashcatRunner::Query query, QString directory)
    : QWidget(parent), m_store(std::move(directory)), m_query(std::move(query))
{
    auto *layout = new QVBoxLayout(this);
    auto *buttons = new QHBoxLayout;
    auto *reloadButton = new QPushButton(tr("Reload history"), this);
    reloadButton->setObjectName(QString(AppConstants::TaskHistory::ReloadObjectName));
    m_refresh = new QPushButton(tr("Refresh recovery"), this);
    m_refresh->setObjectName(QString(AppConstants::TaskHistory::RefreshObjectName));
    m_cancel = new QPushButton(tr("Cancel"), this);
    m_cancel->setObjectName(QString(AppConstants::TaskHistory::CancelObjectName));
    buttons->addWidget(reloadButton);
    buttons->addWidget(m_refresh);
    buttons->addWidget(m_cancel);
    buttons->addStretch();
    layout->addLayout(buttons);

    auto *deleteButtons = new QHBoxLayout;
    m_remove = new QPushButton(tr("Delete selected record"), this);
    m_remove->setObjectName(QString(AppConstants::TaskHistory::RemoveObjectName));
    m_clear = new QPushButton(tr("Delete all records"), this);
    m_clear->setObjectName(QString(AppConstants::TaskHistory::ClearObjectName));
    deleteButtons->addWidget(m_remove);
    deleteButtons->addWidget(m_clear);
    deleteButtons->addStretch();
    layout->addLayout(deleteButtons);

    m_tasks = new QTableWidget(this);
    m_tasks->setObjectName(QString(AppConstants::TaskHistory::TasksObjectName));
    m_tasks->setColumnCount(5);
    m_tasks->setHorizontalHeaderLabels(
        {tr("Submitted"), tr("Input"), tr("Hash type"), tr("Session"), tr("Cracked")});
    configureTable(m_tasks);
    m_tasks->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    layout->addWidget(m_tasks, 2);

    auto *commandLabel = new QLabel(tr("Saved command"), this);
    commandLabel->setTextFormat(Qt::PlainText);
    layout->addWidget(commandLabel);
    m_command = new QTextEdit(this);
    m_command->setObjectName(QString(AppConstants::TaskHistory::CommandObjectName));
    configureText(m_command);
    layout->addWidget(m_command, 1);

    m_status = new QTextEdit(this);
    m_status->setObjectName(QString(AppConstants::TaskHistory::StatusObjectName));
    configureText(m_status);
    layout->addWidget(m_status, 1);

    auto *recoveredLabel = new QLabel(tr("Recovered passwords"), this);
    recoveredLabel->setTextFormat(Qt::PlainText);
    layout->addWidget(recoveredLabel);
    m_recovered = new QTableWidget(this);
    m_recovered->setObjectName(QString(AppConstants::TaskHistory::RecoveredObjectName));
    m_recovered->setColumnCount(4);
    m_recovered->setHorizontalHeaderLabels(
        {tr("Hash"), tr("Password"), tr("Username"), tr("Details")});
    configureTable(m_recovered);
    m_recovered->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    layout->addWidget(m_recovered, 2);

    connect(reloadButton, &QPushButton::clicked, this, &TaskHistoryWidget::reload);
    connect(m_refresh, &QPushButton::clicked, this, &TaskHistoryWidget::refreshRecovery);
    connect(m_remove, &QPushButton::clicked, this, &TaskHistoryWidget::removeSelected);
    connect(m_clear, &QPushButton::clicked, this, &TaskHistoryWidget::clearRecords);
    connect(m_cancel, &QPushButton::clicked, this, [this] {
        cancelCheck();
        m_message = tr("Recovery refresh canceled.");
        showSelected();
    });
    connect(m_tasks, &QTableWidget::itemSelectionChanged, this,
            &TaskHistoryWidget::selectionChanged);
    reload();
}

TaskHistoryWidget::~TaskHistoryWidget()
{
    cancelCheck();
}

void TaskHistoryWidget::reload()
{
    cancelCheck();
    m_message.clear();
    const bool loaded = m_store.reload();
    if (loaded) {
        m_entries = m_store.entries();
    }
    rebuildTasks();
    if (!loaded) {
        showWarning(m_store.error());
    }
}

void TaskHistoryWidget::recordAdded(const QString &id)
{
    m_selectedId = id;
    reload();
}

const TaskHistoryEntry *TaskHistoryWidget::selectedEntry() const
{
    const auto found = std::ranges::find(m_entries, m_selectedId, &TaskHistoryEntry::id);
    return found == m_entries.end() ? nullptr : &*found;
}

void TaskHistoryWidget::rebuildTasks()
{
    std::stable_sort(m_entries.begin(), m_entries.end(),
                     [](const TaskHistoryEntry &left, const TaskHistoryEntry &right) {
                         return left.submittedAt > right.submittedAt;
                     });
    const QSignalBlocker blocker(m_tasks);
    m_tasks->clearContents();
    m_tasks->setRowCount(static_cast<int>(m_entries.size()));
    int selectedRow = -1;
    for (int row = 0; row < m_tasks->rowCount(); ++row) {
        const TaskHistoryEntry &entry = m_entries.at(row);
        const QString hashType =
            !entry.hashModeName.isEmpty()
                ? entry.hashModeName
                : (entry.parse.hashType < 0 ? tr("Auto-detect")
                                            : QString::number(entry.parse.hashType));
        const QStringList values{
            localTime(entry.submittedAt), entry.hashInput, hashType, entry.session,
            entry.cracked < 0 ? tr("Not checked") : QString::number(entry.cracked)};
        for (int column = 0; column < values.size(); ++column) {
            auto *item = new QTableWidgetItem(values.at(column));
            item->setData(Qt::UserRole, entry.id);
            m_tasks->setItem(row, column, item);
        }
        if (entry.id == m_selectedId) {
            selectedRow = row;
        }
    }
    if (selectedRow < 0 && !m_entries.isEmpty()) {
        selectedRow = 0;
    }
    m_selectedId = selectedRow < 0 ? QString() : m_entries.at(selectedRow).id;
    if (selectedRow >= 0) {
        m_tasks->setCurrentCell(selectedRow, 0);
        m_tasks->selectRow(selectedRow);
    }
    showSelected();
}

void TaskHistoryWidget::selectionChanged()
{
    const auto rows = m_tasks->selectionModel()->selectedRows();
    const QString id = rows.isEmpty()
                           ? QString()
                           : m_tasks->item(rows.front().row(), 0)->data(Qt::UserRole).toString();
    if (id == m_selectedId) {
        return;
    }
    cancelCheck();
    m_selectedId = id;
    m_message.clear();
    showSelected();
}

void TaskHistoryWidget::showSelected()
{
    const TaskHistoryEntry *entry = selectedEntry();
    m_refresh->setEnabled(entry != nullptr && m_check.isNull());
    m_cancel->setEnabled(!m_check.isNull());
    m_remove->setEnabled(entry != nullptr);
    m_clear->setEnabled(!m_entries.isEmpty());
    m_recovered->clearContents();
    m_recovered->setRowCount(entry ? static_cast<int>(entry->recovered.size()) : 0);
    m_command->setPlainText(entry ? entry->command : QString());
    if (!entry) {
        m_status->setPlainText(m_message.isEmpty() ? tr("No task history.") : m_message);
        return;
    }

    const QString cracked =
        entry->cracked < 0 ? tr("Not checked") : QString::number(entry->cracked);
    const QString left = entry->left < 0
                             ? (entry->checkedAt.isValid() ? tr("Unknown") : tr("Not checked"))
                             : QString::number(entry->left);
    QStringList status{tr("Cracked: %1 · Remaining: %2").arg(cracked, left)};
    if (entry->checkedAt.isValid()) {
        status << tr("Last checked: %1").arg(localTime(entry->checkedAt));
    }
    status << tr("Hashcat: %1").arg(entry->hashcatPath)
           << tr("Query input: %1").arg(entry->queryHashInput)
           << (entry->potfilePath.isEmpty() ? tr("Potfile: Default")
                                            : tr("Potfile: %1").arg(entry->potfilePath));
    if (!entry->snapshotNote.isEmpty()) {
        status << entry->snapshotNote;
    }
    if (!entry->recoveryNote.isEmpty()) {
        status << entry->recoveryNote;
    }
    if (entry->cracked > entry->recovered.size()) {
        status << tr("Showing %1 of %2 recovered entries.")
                      .arg(entry->recovered.size())
                      .arg(entry->cracked);
    }
    if (m_check) {
        status << tr("Refreshing recovery…");
    }
    if (!m_message.isEmpty()) {
        status << m_message;
    }
    m_status->setPlainText(status.join(QLatin1Char('\n')));

    for (int row = 0; row < m_recovered->rowCount(); ++row) {
        const PotfileShowParser::Entry &recovered = entry->recovered.at(row);
        QStringList details;
        if (recovered.emptyPlain) {
            details << tr("Empty password");
        }
        if (recovered.encrypted) {
            details << tr("Encrypted password");
        }
        if (recovered.hashIsFile) {
            details << tr("Hash file");
        }
        const QStringList values{recovered.hash, recovered.plain, recovered.username,
                                 details.join(QStringLiteral(", "))};
        for (int column = 0; column < values.size(); ++column) {
            m_recovered->setItem(row, column, new QTableWidgetItem(values.at(column)));
        }
    }
}

void TaskHistoryWidget::refreshRecovery()
{
    const TaskHistoryEntry *entry = selectedEntry();
    if (!entry || m_check) {
        return;
    }
    m_message.clear();
    if (!entry->potfileEnabled) {
        showWarning(tr("Potfile recovery is disabled for this task."));
        return;
    }
    if (entry->parse.hashType < 0) {
        showWarning(tr("This task was submitted with automatic hash type detection. Choose a "
                       "known hash type before submitting a task to query its recovery history."));
        return;
    }
    if (entry->hashInputIsFile) {
        const QFileInfo input(entry->queryHashInput);
        QFile file(entry->queryHashInput);
        if (!input.isAbsolute() || !input.isFile() || !input.isReadable()
            || !file.open(QIODevice::ReadOnly)) {
            showWarning(tr("The saved hash input file is missing, unreadable, or not a regular "
                           "file:\n%1")
                            .arg(entry->queryHashInput));
            return;
        }
    }

    const QString id = entry->id;
    const quint64 generation = ++m_generation;
    auto *check = new PotfileCheck(this, m_query);
    m_check = check;
    connect(check, &PotfileCheck::finished, this,
            [this, check, id, generation](const PotfileCheckResult &result) {
                if (generation != m_generation || id != m_selectedId || m_check != check) {
                    return;
                }
                m_check.clear();
                if (result.status == PotfileCheckResult::Status::Ok
                    || result.status == PotfileCheckResult::Status::LeftUnknown) {
                    if (!m_store.updateRecovery(id, result)) {
                        const auto storedEntries = m_store.entries();
                        if (std::ranges::find(storedEntries, id, &TaskHistoryEntry::id)
                            == storedEntries.end()) {
                            m_entries = storedEntries;
                            m_message = m_store.error();
                            rebuildTasks();
                            emit warningRequested(m_message);
                            return;
                        }
                        const auto entry = std::ranges::find(m_entries, id, &TaskHistoryEntry::id);
                        if (entry != m_entries.end()) {
                            entry->recovered = result.entries;
                            entry->cracked = result.cracked;
                            entry->left = result.status == PotfileCheckResult::Status::LeftUnknown
                                              ? -1
                                              : result.left;
                            entry->checkedAt = QDateTime::currentDateTimeUtc();
                            entry->recoveryNote = result.diagnostic.trimmed();
                            if (result.malformedCount > 0) {
                                if (!entry->recoveryNote.isEmpty()) {
                                    entry->recoveryNote += QLatin1Char('\n');
                                }
                                entry->recoveryNote +=
                                    tr("Some result lines could not be parsed (%1).")
                                        .arg(result.malformedCount);
                            }
                        }
                        m_message = m_store.error();
                        rebuildTasks();
                        emit warningRequested(m_message);
                        return;
                    }
                    m_entries = m_store.entries();
                    m_message.clear();
                    rebuildTasks();
                    if (!result.diagnostic.isEmpty()) {
                        emit warningRequested(result.diagnostic);
                    }
                } else if (result.status == PotfileCheckResult::Status::Canceled) {
                    m_message = tr("Recovery refresh canceled.");
                    showSelected();
                } else {
                    showWarning(result.diagnostic.isEmpty() ? tr("Recovery refresh failed.")
                                                            : result.diagnostic);
                }
            });
    connect(check, &PotfileCheck::finished, check, &QObject::deleteLater);
    showSelected();
    check->start(entry->hashcatPath,
                 PotfileQueryInput{entry->queryHashInput, entry->parse, entry->potfilePath});
}

void TaskHistoryWidget::removeSelected()
{
    const TaskHistoryEntry *entry = selectedEntry();
    if (!entry) {
        return;
    }
    const QString id = entry->id;
    cancelCheck();
    if (!m_store.remove(id)) {
        const auto storedEntries = m_store.entries();
        if (std::ranges::find(storedEntries, id, &TaskHistoryEntry::id) == storedEntries.end()) {
            recordsRemoved();
        } else {
            showWarning(m_store.error());
        }
        return;
    }
    recordsRemoved();
}

void TaskHistoryWidget::clearRecords()
{
    if (m_entries.isEmpty()) {
        return;
    }
    QMessageBox confirmation(
        QMessageBox::Question, tr("Delete all records"),
        tr("Delete all task history records? This does not stop running tasks."),
        QMessageBox::Yes | QMessageBox::No, this);
    confirmation.setTextFormat(Qt::PlainText);
    confirmation.setDefaultButton(QMessageBox::No);
    confirmation.setEscapeButton(QMessageBox::No);
    if (confirmation.exec() != QMessageBox::Yes) {
        return;
    }
    cancelCheck();
    if (!m_store.clear()) {
        showWarning(m_store.error());
        return;
    }
    recordsRemoved();
}

void TaskHistoryWidget::recordsRemoved()
{
    m_entries = m_store.entries();
    m_selectedId.clear();
    m_message = m_store.error();
    rebuildTasks();
    if (!m_message.isEmpty()) {
        emit warningRequested(m_message);
    }
}

void TaskHistoryWidget::cancelCheck()
{
    ++m_generation;
    if (!m_check) {
        return;
    }
    disconnect(m_check, nullptr, this, nullptr);
    m_check->cancel();
    m_check.clear();
}

void TaskHistoryWidget::showWarning(const QString &message)
{
    m_message = message;
    showSelected();
    emit warningRequested(message);
}
