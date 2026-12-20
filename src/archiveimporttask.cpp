/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "archiveimporttask.h"

#include "executable.h"
#include "settingsmanager.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcessEnvironment>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUuid>
#include <algorithm>

namespace
{
using Format = ArchiveHashParser::Format;

QLatin1StringView extractorKey(Format format)
{
    return format == Format::Zip ? AppConstants::SettingsKeys::ZipExtractor
                                 : AppConstants::SettingsKeys::SevenZipExtractor;
}

QLatin1StringView interpreterKey(Format format)
{
    return format == Format::Zip ? AppConstants::SettingsKeys::ZipInterpreter
                                 : AppConstants::SettingsKeys::SevenZipInterpreter;
}

QString findTool(const QString &name)
{
    const QString executable = Executable::resolve(name);
    if (!executable.isEmpty()) {
        return executable;
    }
    const QString appDirectory = QCoreApplication::applicationDirPath();
    QStringList directories{
        QDir(appDirectory).filePath(QString(AppConstants::ArchiveImport::ToolsDirectory)),
        appDirectory};
    directories.append(
        qEnvironmentVariable("PATH").split(QDir::listSeparator(), Qt::SkipEmptyParts));
    for (const QString &directory : directories) {
        const QFileInfo file(QDir(directory).filePath(name));
        if (file.isFile() && file.isReadable()) {
            return file.absoluteFilePath();
        }
    }
    return {};
}

QString automaticInterpreter(const QString &suffix, const QString &scriptPath)
{
    if (suffix == AppConstants::ArchiveImport::PerlExtension) {
#ifdef Q_OS_WIN
        const QString appDirectory = QCoreApplication::applicationDirPath();
        const QStringList directories{
            QFileInfo(scriptPath).absolutePath(),
            QDir(appDirectory).filePath(QString(AppConstants::ArchiveImport::ToolsDirectory)),
            appDirectory};
        for (const QString &directory : directories) {
            for (const auto relativePath : AppConstants::ArchiveImport::PortablePerlPaths) {
                const QString executable =
                    Executable::resolve(QDir(directory).filePath(QString(relativePath)));
                if (!executable.isEmpty()) {
                    return executable;
                }
            }
        }
#else
        Q_UNUSED(scriptPath)
#endif
        return Executable::resolve(QString(AppConstants::ArchiveImport::PerlInterpreter));
    }
    for (const auto name : AppConstants::ArchiveImport::PythonInterpreters) {
        const QString executable = Executable::resolve(QString(name));
        if (!executable.isEmpty()) {
            return executable;
        }
    }
    return {};
}
} // namespace

ArchiveImportTask::ArchiveImportTask(QObject *parent, int timeoutMs, qsizetype outputLimit)
    : QObject(parent), m_timeoutMs(timeoutMs), m_outputLimit(outputLimit)
{
    m_timer.setSingleShot(true);
    connect(&m_timer, &QTimer::timeout, this, [this] {
        m_failure =
            tr("The archive extractor timed out. Try a smaller archive or another extractor.");
        m_process.kill();
    });
    connect(&m_process, &QProcess::readyReadStandardOutput, this, &ArchiveImportTask::readOutput);
    connect(&m_process, &QProcess::readyReadStandardError, this, &ArchiveImportTask::readOutput);
    connect(&m_process, &QProcess::finished, this, [this] { complete(); });
    connect(&m_process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (!m_running) {
            return;
        }
        if (error == QProcess::FailedToStart) {
            fail(tr("Could not start the archive extractor:\n%1").arg(m_process.errorString()));
        }
    });
}

ArchiveImportTask::~ArchiveImportTask()
{
    m_timer.stop();
    disconnect(&m_process, nullptr, this, nullptr);
    if (m_process.state() != QProcess::NotRunning) {
        m_process.kill();
        m_process.waitForFinished(1000);
    }
}

ArchiveImportTask::Format ArchiveImportTask::detectFormat(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return Format::Unknown;
    }
    const QByteArray header = file.read(6);
    if (header.startsWith(QByteArray::fromHex("377abcaf271c"))) {
        return Format::SevenZip;
    }
    if (header.startsWith(QByteArray::fromHex("504b0304"))
        || header.startsWith(QByteArray::fromHex("504b0506"))
        || header.startsWith(QByteArray::fromHex("504b0708"))) {
        return Format::Zip;
    }
    return Format::Unknown;
}

ArchiveImportTask::Tools ArchiveImportTask::configuredTools(Format format)
{
    if (format == Format::Unknown) {
        return {};
    }
    const auto &settings = SettingsManager::instance();
    Tools tools{settings.getKey<QString>(QString(extractorKey(format))),
                settings.getKey<QString>(QString(interpreterKey(format)))};
    const auto discover = [&tools](const auto &names) {
        for (const auto name : names) {
            tools.extractor = findTool(QString(name));
            if (!tools.extractor.isEmpty()) {
                break;
            }
        }
    };
    if (tools.extractor.isEmpty()) {
        if (format == Format::Zip) {
            discover(AppConstants::ArchiveImport::ZipExtractors);
        } else {
            discover(AppConstants::ArchiveImport::SevenZipExtractors);
        }
    }
    const QString suffix = QFileInfo(tools.extractor).suffix().toLower();
    if (tools.interpreter.isEmpty()
        && (suffix == AppConstants::ArchiveImport::PerlExtension
            || suffix == AppConstants::ArchiveImport::PythonExtension)) {
        const QString scriptPath = QFileInfo(tools.extractor).isFile()
                                       ? QFileInfo(tools.extractor).absoluteFilePath()
                                       : findTool(tools.extractor);
        tools.interpreter = automaticInterpreter(suffix, scriptPath);
    }
    return tools;
}

void ArchiveImportTask::saveTools(Format format, const Tools &tools)
{
    if (format == Format::Unknown) {
        return;
    }
    auto &settings = SettingsManager::instance();
    settings.setKey(QString(extractorKey(format)), tools.extractor);
    settings.setKey(QString(interpreterKey(format)), tools.interpreter);
    (void)settings.sync();
}

QString ArchiveImportTask::saveHashes(const QStringList &hashes, QString *error)
{
    const auto failed = [error](const QString &message) {
        if (error) {
            *error = message;
        }
        return QString();
    };
    if (error) {
        error->clear();
    }
    const QByteArray contents = (hashes.join(QLatin1Char('\n')) + QLatin1Char('\n')).toUtf8();
    const auto parsed = ArchiveHashParser::parse(contents, Format::Unknown);
    if (!parsed.isValid()) {
        return failed(parsed.error);
    }
    const QString root = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (root.isEmpty()) {
        return failed(tr("No application data directory is available for the imported hashes."));
    }
    const QString directory =
        QDir(root).filePath(QString(AppConstants::ArchiveImport::HashDirectory));
    if (!QDir().mkpath(directory)) {
        return failed(tr("Could not create the imported hash directory:\n%1").arg(directory));
    }
    const QString path = QDir(directory).filePath(QUuid::createUuid().toString(QUuid::WithoutBraces)
                                                  + AppConstants::ArchiveImport::HashSuffix);
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        return failed(tr("Could not save the imported hashes:\n%1").arg(file.errorString()));
    }
    file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    const QByteArray normalized =
        (parsed.hashes.join(QLatin1Char('\n')) + QLatin1Char('\n')).toUtf8();
    if (file.write(normalized) != normalized.size() || !file.commit()) {
        return failed(tr("Could not save the imported hashes:\n%1").arg(file.errorString()));
    }
    return path;
}

void ArchiveImportTask::start(const QString &archivePath, const Tools &tools)
{
    if (m_running || m_process.state() != QProcess::NotRunning) {
        return;
    }
    m_running = true;
    m_failure.clear();
    m_output.clear();
    m_errors.clear();
    const QFileInfo archive(archivePath);
    if (!archive.isFile() || !archive.isReadable()) {
        fail(tr("The archive is missing or cannot be read:\n%1").arg(archivePath));
        return;
    }
    m_format = detectFormat(archive.absoluteFilePath());
    if (m_format == Format::Unknown) {
        fail(tr("The selected file is not a supported ZIP or 7-Zip archive."));
        return;
    }
    if (tools.extractor.trimmed().isEmpty()) {
        fail(
            tr("Choose zip2john for ZIP archives or 7z2hashcat/7z2john for 7-Zip archives first."));
        return;
    }
    QString program;
    QStringList arguments;
    const QFileInfo extractor(tools.extractor);
    const QString suffix = extractor.suffix().toLower();
    const bool script = suffix == AppConstants::ArchiveImport::PythonExtension
                        || suffix == AppConstants::ArchiveImport::PerlExtension;
    if (script) {
        const QString scriptPath =
            extractor.isFile() ? extractor.absoluteFilePath() : findTool(tools.extractor);
        if (scriptPath.isEmpty() || !QFileInfo(scriptPath).isReadable()) {
            fail(tr("The extractor script is missing or cannot be read:\n%1").arg(tools.extractor));
            return;
        }
        program = tools.interpreter.trimmed().isEmpty() ? automaticInterpreter(suffix, scriptPath)
                                                        : Executable::resolve(tools.interpreter);
        if (program.isEmpty()) {
            fail(tr("The script interpreter was not found. Install Python or Perl as needed, "
                    "or select its executable."));
            return;
        }
        arguments.append(scriptPath);
    } else {
        if (suffix == QLatin1StringView("bat") || suffix == QLatin1StringView("cmd")) {
            fail(tr("Select an extractor executable or a Python/Perl script, not a batch file."));
            return;
        }
        program = Executable::resolve(tools.extractor);
        if (program.isEmpty()) {
            fail(tr("The archive extractor executable was not found:\n%1").arg(tools.extractor));
            return;
        }
    }
    arguments.append(archive.absoluteFilePath());
    m_process.setProgram(program);
    m_process.setArguments(arguments);
    m_process.setWorkingDirectory(archive.absolutePath());
#ifdef Q_OS_WIN
    QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
    if (script && suffix == AppConstants::ArchiveImport::PerlExtension) {
        const QDir interpreterDirectory(QFileInfo(program).absolutePath());
        QStringList runtimePaths{interpreterDirectory.absolutePath()};
        for (const auto relativePath : AppConstants::ArchiveImport::PerlRuntimeDirectories) {
            const QFileInfo directory(interpreterDirectory.filePath(QString(relativePath)));
            if (directory.isDir()) {
                runtimePaths.append(directory.absoluteFilePath());
            }
        }
        const QString pathKey =
            QString(AppConstants::ArchiveImport::ProcessPathEnvironmentVariable);
        const QString inheritedPath = environment.value(pathKey);
        if (!inheritedPath.isEmpty()) {
            runtimePaths.append(inheritedPath);
        }
        environment.insert(pathKey, runtimePaths.join(QDir::listSeparator()));
    }
    if (m_format == Format::Zip) {
        // Cygwin zip2john needs a named UTF-8 locale for Unicode paths.
        environment.insert(QString(AppConstants::ArchiveImport::LocaleEnvironmentVariable),
                           QString(AppConstants::ArchiveImport::WindowsZipLocale));
    }
    m_process.setProcessEnvironment(environment);
#endif
    m_timer.start(m_timeoutMs);
    m_process.start();
}

void ArchiveImportTask::cancel()
{
    if (m_running) {
        m_failure = tr("Archive import canceled.");
        m_process.kill();
    }
}

bool ArchiveImportTask::isRunning() const
{
    return m_running;
}

void ArchiveImportTask::readOutput()
{
    if (!m_running) {
        return;
    }
    const auto append = [this](QByteArray &target, const QByteArray &chunk, qsizetype limit) {
        const qsizetype room = std::max<qsizetype>(0, limit - target.size());
        target.append(chunk.constData(), std::min(room, chunk.size()));
        if (chunk.size() > room) {
            m_failure = tr("The archive extractor output exceeded the import limit.");
            m_process.kill();
        }
    };
    append(m_output, m_process.readAllStandardOutput(), m_outputLimit);
    append(m_errors, m_process.readAllStandardError(), AppConstants::ArchiveImport::MaxErrorBytes);
}

void ArchiveImportTask::complete()
{
    if (!m_running) {
        return;
    }
    readOutput();
    if (!m_failure.isEmpty()) {
        fail(m_failure);
        return;
    }
    if (m_process.exitStatus() != QProcess::NormalExit || m_process.exitCode() != 0) {
        fail(tr("The archive extractor failed (exit code %1):\n%2")
                 .arg(m_process.exitCode())
                 .arg(QString::fromUtf8(m_errors).trimmed()));
        return;
    }
    auto result = ArchiveHashParser::parse(m_output, m_format);
    if (!result.isValid() && !m_errors.isEmpty()) {
        result.error += QLatin1Char('\n') + QString::fromUtf8(m_errors).trimmed();
    }
    m_timer.stop();
    m_running = false;
    emit finished(result);
}

void ArchiveImportTask::fail(const QString &error)
{
    m_timer.stop();
    m_running = false;
    ArchiveHashParser::Result result;
    result.error = error;
    emit finished(result);
}
