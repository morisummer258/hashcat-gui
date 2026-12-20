/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: Rainer Größlinger
 */

#ifndef ARCHIVEIMPORTDIALOG_H
#define ARCHIVEIMPORTDIALOG_H

#include "archiveimporttask.h"

#include <QDialog>
#include <QString>
#include <functional>

class QLabel;
class QLineEdit;
class QPushButton;

class ArchiveImportDialog : public QDialog
{
    Q_OBJECT

public:
    using ApplyHandler = std::function<bool(int, const QString &)>;

    explicit ArchiveImportDialog(const QString &archivePath, QWidget *parent = nullptr);
    ~ArchiveImportDialog() override;

    [[nodiscard]] QString hashFile() const;
    [[nodiscard]] int hashType() const;
    void setApplyHandler(ApplyHandler handler);
    void reject() override;

private:
    friend struct ArchiveImportDialogTestAccess;

    ArchiveImportTask m_task;
    ArchiveHashParser::Format m_format;
    QString m_archivePath;
    ArchiveImportTask::Tools m_importTools;
    ApplyHandler m_applyHandler;
    QLineEdit *m_extractor = nullptr;
    QLineEdit *m_interpreter = nullptr;
    QLabel *m_status = nullptr;
    QPushButton *m_browseExtractor = nullptr;
    QPushButton *m_browseInterpreter = nullptr;
    QPushButton *m_import = nullptr;
    QString m_pendingHashFile;
    QString m_hashFile;
    int m_hashType = -1;
    bool m_busy = false;
    bool m_closed = false;

    void importClicked();
    void extractionFinished(const ArchiveHashParser::Result &result);
    void applyHashFile(int hashType);
    void setBusy(bool busy);
    void showError(const QString &message);
    void clearPendingHashFile();
};

#endif // ARCHIVEIMPORTDIALOG_H
