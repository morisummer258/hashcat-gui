/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: Rainer Größlinger
 */

#include "archiveimportdialog.h"

#include "appconstants.h"

#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <utility>

ArchiveImportDialog::ArchiveImportDialog(const QString &archivePath, QWidget *parent)
    : QDialog(parent), m_format(ArchiveImportTask::detectFormat(archivePath)),
      m_archivePath(archivePath)
{
    setWindowTitle(tr("Import archive hashes"));
    setObjectName(QStringLiteral("archiveImportDialog"));
    auto *layout = new QVBoxLayout(this);
    auto *intro = new QLabel(tr("Extract password hashes from a ZIP or 7z archive and use them in "
                                "the current attack."),
                             this);
    intro->setWordWrap(true);
    layout->addWidget(intro);

    auto *form = new QFormLayout;
    auto *source = new QLineEdit(QDir::toNativeSeparators(archivePath), this);
    source->setObjectName(QStringLiteral("lineEdit_archive"));
    source->setReadOnly(true);
    form->addRow(tr("Archive:"), source);

    m_importTools = ArchiveImportTask::configuredTools(m_format);
    m_extractor = new QLineEdit(QDir::toNativeSeparators(m_importTools.extractor), this);
    m_extractor->setObjectName(QStringLiteral("lineEdit_extractor"));
    m_browseExtractor = new QPushButton(tr("&Browse…"), this);
    m_browseExtractor->setObjectName(QStringLiteral("pushButton_browseExtractor"));
    m_browseExtractor->setAutoDefault(false);
    auto *extractorRow = new QHBoxLayout;
    extractorRow->addWidget(m_extractor);
    extractorRow->addWidget(m_browseExtractor);
    auto *extractorLabel = new QLabel(tr("E&xtractor:"), this);
    extractorLabel->setBuddy(m_extractor);
    form->addRow(extractorLabel, extractorRow);

    m_interpreter = new QLineEdit(QDir::toNativeSeparators(m_importTools.interpreter), this);
    m_interpreter->setObjectName(QStringLiteral("lineEdit_interpreter"));
    m_interpreter->setPlaceholderText(tr("Optional for executable tools"));
    m_browseInterpreter = new QPushButton(tr("B&rowse…"), this);
    m_browseInterpreter->setObjectName(QStringLiteral("pushButton_browseInterpreter"));
    m_browseInterpreter->setAutoDefault(false);
    auto *interpreterRow = new QHBoxLayout;
    interpreterRow->addWidget(m_interpreter);
    interpreterRow->addWidget(m_browseInterpreter);
    auto *interpreterLabel = new QLabel(tr("Script &interpreter (optional):"), this);
    interpreterLabel->setBuddy(m_interpreter);
    form->addRow(interpreterLabel, interpreterRow);
    layout->addLayout(form);

    m_status = new QLabel(this);
    m_status->setObjectName(QStringLiteral("label_status"));
    m_status->setTextFormat(Qt::PlainText);
    m_status->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_status->setWordWrap(true);
    layout->addWidget(m_status);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    m_import = buttons->addButton(tr("I&mport"), QDialogButtonBox::AcceptRole);
    m_import->setObjectName(QStringLiteral("pushButton_import"));
    m_import->setDefault(true);
    buttons->button(QDialogButtonBox::Cancel)->setObjectName(QStringLiteral("pushButton_cancel"));
    layout->addWidget(buttons);
    connect(m_import, &QPushButton::clicked, this, &ArchiveImportDialog::importClicked);
    connect(buttons, &QDialogButtonBox::rejected, this, &ArchiveImportDialog::reject);
    connect(m_browseExtractor, &QPushButton::clicked, this, [this] {
        const QString path =
            QFileDialog::getOpenFileName(this, tr("Choose archive hash extractor"));
        if (!path.isEmpty()) {
            m_extractor->setText(QDir::toNativeSeparators(path));
        }
    });
    connect(m_browseInterpreter, &QPushButton::clicked, this, [this] {
        const QString path = QFileDialog::getOpenFileName(this, tr("Choose script interpreter"));
        if (!path.isEmpty()) {
            m_interpreter->setText(QDir::toNativeSeparators(path));
        }
    });
    connect(&m_task, &ArchiveImportTask::finished, this, &ArchiveImportDialog::extractionFinished);

    if (m_format == ArchiveHashParser::Format::Unknown) {
        m_status->setText(tr("This file is not a supported ZIP or 7z archive, or it could not be "
                             "read. Choose a readable ZIP or 7z file."));
    } else {
        const QString tool =
            QFileInfo(QString(m_format == ArchiveHashParser::Format::Zip
                                  ? AppConstants::ArchiveImport::ZipExtractors.front()
                                  : AppConstants::ArchiveImport::SevenZipExtractors.front()))
                .completeBaseName();
        m_status->setText(tr("Use %1 to extract this archive’s hashes. If the tool is not found, "
                             "choose its program or script above. Scripts may also need a Python "
                             "or Perl interpreter.")
                              .arg(tool));
    }
    setBusy(false);
    resize(620, sizeHint().height());
}

ArchiveImportDialog::~ArchiveImportDialog()
{
    m_closed = true;
    m_task.cancel();
    clearPendingHashFile();
}

QString ArchiveImportDialog::hashFile() const
{
    return m_hashFile;
}

int ArchiveImportDialog::hashType() const
{
    return m_hashType;
}

void ArchiveImportDialog::setApplyHandler(ApplyHandler handler)
{
    m_applyHandler = std::move(handler);
}

void ArchiveImportDialog::importClicked()
{
    if (m_closed || m_busy || m_format == ArchiveHashParser::Format::Unknown) {
        return;
    }
    m_importTools = {m_extractor->text().trimmed(), m_interpreter->text().trimmed()};
    if (m_importTools.extractor.isEmpty()) {
        showError(tr("Choose zip2john for ZIP archives or 7z2hashcat for 7z archives first."));
        m_extractor->setFocus();
        return;
    }
    clearPendingHashFile();
    setBusy(true);
    m_status->setText(tr("Extracting archive hashes…"));
    m_task.start(m_archivePath, m_importTools);
}

void ArchiveImportDialog::extractionFinished(const ArchiveHashParser::Result &result)
{
    if (m_closed) {
        return;
    }
    if (!result.isValid()) {
        showError(result.error.isEmpty() ? tr("No usable encrypted archive hashes were found.")
                                         : result.error);
        return;
    }
    if (result.hashType < 0) {
        showError(tr("The archive hash mode is unsupported. No attack settings were changed."));
        return;
    }

    QString error;
    m_pendingHashFile = ArchiveImportTask::saveHashes(result.hashes, &error);
    if (m_pendingHashFile.isEmpty()) {
        showError(error.isEmpty() ? tr("The extracted hashes could not be saved.") : error);
        return;
    }
    applyHashFile(result.hashType);
}

void ArchiveImportDialog::applyHashFile(int hashType)
{
    if (m_applyHandler && !m_applyHandler(hashType, m_pendingHashFile)) {
        showError(tr("Hash mode %1 could not be applied to the current attack.").arg(hashType));
        return;
    }
    m_hashFile = std::exchange(m_pendingHashFile, {});
    m_hashType = hashType;
    ArchiveImportTask::saveTools(m_format, m_importTools);
    m_closed = true;
    setBusy(false);
    accept();
}

void ArchiveImportDialog::reject()
{
    m_closed = true;
    m_task.cancel();
    clearPendingHashFile();
    QDialog::reject();
}

void ArchiveImportDialog::setBusy(bool busy)
{
    m_busy = busy;
    m_extractor->setDisabled(busy);
    m_interpreter->setDisabled(busy);
    m_browseExtractor->setDisabled(busy);
    m_browseInterpreter->setDisabled(busy);
    m_import->setEnabled(!busy && m_format != ArchiveHashParser::Format::Unknown);
}

void ArchiveImportDialog::showError(const QString &message)
{
    clearPendingHashFile();
    setBusy(false);
    m_status->setText(message);
}

void ArchiveImportDialog::clearPendingHashFile()
{
    if (!m_pendingHashFile.isEmpty()) {
        QFile::remove(m_pendingHashFile);
        m_pendingHashFile.clear();
    }
}
