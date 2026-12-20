/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "taskhistorystore.h"

#include "appconstants.h"
#include "hashinput.h"
#include "programdirectory.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QLockFile>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUuid>

#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>

namespace
{
namespace History = AppConstants::TaskHistory;

bool validId(const QString &id)
{
    const QUuid uuid(id);
    return !uuid.isNull() && uuid.toString(QUuid::WithoutBraces) == id;
}

QString pathIdentity(const QString &path)
{
    const QFileInfo info(path);
    QString identity = info.canonicalFilePath();
    if (identity.isEmpty()) {
        identity = QDir::cleanPath(info.absoluteFilePath());
    }
#ifdef Q_OS_WIN
    identity = identity.toCaseFolded();
#endif
    return identity;
}

bool readString(const QJsonObject &object, QLatin1StringView key, QString &value)
{
    const QJsonValue stored = object.value(key);
    if (!stored.isString()) {
        return false;
    }
    value = stored.toString();
    return value.size() <= History::MaxStringCharacters;
}

bool readBool(const QJsonObject &object, QLatin1StringView key, bool &value)
{
    const QJsonValue stored = object.value(key);
    if (!stored.isBool()) {
        return false;
    }
    value = stored.toBool();
    return true;
}

bool readInteger(const QJsonObject &object, QLatin1StringView key, int minimum, int &value)
{
    const QJsonValue stored = object.value(key);
    if (!stored.isDouble()) {
        return false;
    }
    const double number = stored.toDouble();
    if (!std::isfinite(number) || std::trunc(number) != number || number < minimum
        || number > std::numeric_limits<int>::max()) {
        return false;
    }
    value = static_cast<int>(number);
    return true;
}

bool readDate(const QJsonObject &object, QLatin1StringView key, bool required, QDateTime &date)
{
    QString value;
    if (!readString(object, key, value)) {
        return false;
    }
    if (value.isEmpty()) {
        date = {};
        return !required;
    }
    date = QDateTime::fromString(value, Qt::ISODateWithMs);
    return date.isValid();
}

bool validEntry(const TaskHistoryEntry &entry)
{
    if (!validId(entry.id) || !entry.submittedAt.isValid()
        || entry.parse.hashType < AppConstants::Hashcat::AutoDetectHashType || entry.cracked < -1
        || entry.left < -1 || entry.recovered.size() > History::MaxRecoveredEntries) {
        return false;
    }
    qint64 characters = 0;
    const auto bounded = [&characters](const QString &value) {
        characters += value.size();
        return value.size() <= History::MaxStringCharacters && characters <= History::MaxFileBytes;
    };
    for (const QString *value :
         {&entry.id, &entry.hashcatPath, &entry.hashInput, &entry.queryHashInput,
          &entry.hashModeName, &entry.command, &entry.session, &entry.snapshotNote,
          &entry.recoveryNote, &entry.parse.hashRecipe, &entry.potfilePath}) {
        if (!bounded(*value)) {
            return false;
        }
    }
    for (const auto &recovered : entry.recovered) {
        if (!bounded(recovered.hash) || !bounded(recovered.plain) || !bounded(recovered.username)) {
            return false;
        }
    }
    return true;
}

QJsonObject entryObject(const TaskHistoryEntry &entry, QJsonObject object = {})
{
    object.insert(QString(History::IdKey), entry.id);
    object.insert(QString(History::SubmittedAtKey),
                  entry.submittedAt.toUTC().toString(Qt::ISODateWithMs));
    object.insert(QString(History::HashcatPathKey), entry.hashcatPath);
    object.insert(QString(History::HashInputKey), entry.hashInput);
    object.insert(QString(History::QueryHashInputKey), entry.queryHashInput);
    object.insert(QString(History::HashInputIsFileKey), entry.hashInputIsFile);
    object.insert(QString(History::HashModeNameKey), entry.hashModeName);
    object.insert(QString(History::CommandKey), entry.command);
    object.insert(QString(History::SessionKey), entry.session);
    object.insert(QString(History::SnapshotNoteKey), entry.snapshotNote);
    object.insert(QString(History::RecoveryNoteKey), entry.recoveryNote);
    QJsonObject parse = object.value(History::ParseKey).toObject();
    parse.insert(QString(History::HashTypeKey), entry.parse.hashType);
    parse.insert(QString(History::HashRecipeKey), entry.parse.hashRecipe);
    parse.insert(QString(History::HexSaltKey), entry.parse.hexSalt);
    parse.insert(QString(History::UsernameKey), entry.parse.username);
    object.insert(QString(History::ParseKey), parse);
    object.insert(QString(History::PotfileEnabledKey), entry.potfileEnabled);
    object.insert(QString(History::PotfilePathKey), entry.potfilePath);
    QJsonArray recovered;
    for (const auto &recovery : entry.recovered) {
        QJsonObject value;
        value.insert(QString(History::HashKey), recovery.hash);
        value.insert(QString(History::PlainKey), recovery.plain);
        value.insert(QString(History::UsernameKey), recovery.username);
        value.insert(QString(History::EmptyPlainKey), recovery.emptyPlain);
        value.insert(QString(History::EncryptedKey), recovery.encrypted);
        value.insert(QString(History::HashIsFileKey), recovery.hashIsFile);
        recovered.append(value);
    }
    object.insert(QString(History::RecoveredKey), recovered);
    object.insert(QString(History::CrackedKey), entry.cracked);
    object.insert(QString(History::LeftKey), entry.left);
    object.insert(QString(History::CheckedAtKey),
                  entry.checkedAt.isValid() ? entry.checkedAt.toUTC().toString(Qt::ISODateWithMs)
                                            : QString());
    return object;
}

bool readEntry(const QJsonObject &object, TaskHistoryEntry &entry)
{
    if (!readString(object, History::IdKey, entry.id)
        || !readDate(object, History::SubmittedAtKey, true, entry.submittedAt)
        || !readString(object, History::HashcatPathKey, entry.hashcatPath)
        || !readString(object, History::HashInputKey, entry.hashInput)
        || !readString(object, History::QueryHashInputKey, entry.queryHashInput)
        || !readBool(object, History::HashInputIsFileKey, entry.hashInputIsFile)
        || !readString(object, History::HashModeNameKey, entry.hashModeName)
        || !readString(object, History::CommandKey, entry.command)
        || !readString(object, History::SessionKey, entry.session)
        || !readString(object, History::SnapshotNoteKey, entry.snapshotNote)
        || !readString(object, History::RecoveryNoteKey, entry.recoveryNote)
        || !readBool(object, History::PotfileEnabledKey, entry.potfileEnabled)
        || !readString(object, History::PotfilePathKey, entry.potfilePath)
        || !readInteger(object, History::CrackedKey, -1, entry.cracked)
        || !readInteger(object, History::LeftKey, -1, entry.left)
        || !readDate(object, History::CheckedAtKey, false, entry.checkedAt)
        || !object.value(History::ParseKey).isObject()
        || !object.value(History::RecoveredKey).isArray()) {
        return false;
    }
    const QJsonObject parse = object.value(History::ParseKey).toObject();
    if (!readInteger(parse, History::HashTypeKey, AppConstants::Hashcat::AutoDetectHashType,
                     entry.parse.hashType)
        || !readString(parse, History::HashRecipeKey, entry.parse.hashRecipe)
        || !readBool(parse, History::HexSaltKey, entry.parse.hexSalt)
        || !readBool(parse, History::UsernameKey, entry.parse.username)) {
        return false;
    }
    const QJsonArray recovered = object.value(History::RecoveredKey).toArray();
    if (recovered.size() > History::MaxRecoveredEntries) {
        return false;
    }
    for (const auto &value : recovered) {
        if (!value.isObject()) {
            return false;
        }
        const QJsonObject item = value.toObject();
        PotfileShowParser::Entry result;
        if (!readString(item, History::HashKey, result.hash)
            || !readString(item, History::PlainKey, result.plain)
            || !readString(item, History::UsernameKey, result.username)
            || !readBool(item, History::EmptyPlainKey, result.emptyPlain)
            || !readBool(item, History::EncryptedKey, result.encrypted)
            || !readBool(item, History::HashIsFileKey, result.hashIsFile)) {
            return false;
        }
        entry.recovered.append(result);
    }
    return validEntry(entry);
}
} // namespace

TaskHistoryStore::TaskHistoryStore(QString directory)
{
    if (directory.isEmpty()) {
        directory = defaultDirectory();
    }
    if (!directory.isEmpty()) {
        const QFileInfo info(directory);
        m_directory = info.canonicalFilePath();
        if (m_directory.isEmpty()) {
            m_directory = QDir::cleanPath(info.absoluteFilePath());
        }
    }
    reload();
}

QString TaskHistoryStore::defaultDirectory()
{
    const QString root = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    return root.isEmpty() ? QString() : QDir(root).filePath(QString(History::Directory));
}

QList<TaskHistoryEntry> TaskHistoryStore::entries() const
{
    return m_entries;
}

QString TaskHistoryStore::error() const
{
    return m_error;
}

QString TaskHistoryStore::inputDirectory() const
{
    return m_directory.isEmpty() ? QString()
                                 : QDir(m_directory).filePath(QString(History::InputsDirectory));
}

bool TaskHistoryStore::inputDirectoryIsManaged() const
{
    const QString root = QFileInfo(m_directory).canonicalFilePath();
    const QFileInfo inputs(inputDirectory());
    return !root.isEmpty() && inputs.isDir() && !inputs.isSymLink()
           && inputs.canonicalFilePath() == QDir(root).filePath(QString(History::InputsDirectory));
}

TaskHistoryEntry TaskHistoryStore::prepare(const HashcatOptions &options,
                                           const QString &resolvedHashcatPath,
                                           const QString &modeName, const QString &command) const
{
    TaskHistoryEntry entry;
    entry.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    entry.submittedAt = QDateTime::currentDateTimeUtc();
    entry.hashcatPath = resolvedHashcatPath;
    entry.hashInput = options.hashFile;
    entry.hashModeName = modeName;
    entry.command = command;
    entry.session = options.session;
    entry.parse = {options.hashType, options.hashRecipe, options.hexSalt, options.ignoreUsername};
    entry.potfileEnabled = !options.potfileDisable && options.attackMode != AttackMode::Association;
    if (entry.potfileEnabled) {
        entry.potfilePath = ProgramPath::forHashcat(options.potfilePath, resolvedHashcatPath);
    }
    const HashInput input = HashInput::resolve(options.hashFile, resolvedHashcatPath);
    entry.hashInputIsFile = input.kind == HashInput::Kind::File;
    entry.queryHashInput = entry.hashInputIsFile ? input.resolved : input.text;
    if (!entry.hashInputIsFile) {
        return entry;
    }
    const auto failed = [&entry](const QString &detail) {
        entry.snapshotNote = tr("The original hash input was not copied for task history: %1. "
                                "Later checks will use its original path.")
                                 .arg(detail);
        return entry;
    };
    QFile original(input.resolved);
    if (!original.open(QIODevice::ReadOnly)) {
        return failed(original.errorString());
    }
    if (original.size() > History::MaxInputBytes) {
        return failed(tr("the file exceeds the %1 MiB snapshot limit")
                          .arg(History::MaxInputBytes / (1024 * 1024)));
    }
    const QByteArray contents = original.read(History::MaxInputBytes + 1);
    if (original.error() != QFileDevice::NoError || contents.size() > History::MaxInputBytes) {
        return failed(tr("the file could not be read within the snapshot limit"));
    }
    const QString directory = inputDirectory();
    if (directory.isEmpty() || !QDir().mkpath(directory) || !inputDirectoryIsManaged()) {
        return failed(tr("the task history input directory is unavailable"));
    }
    const QString path = QDir(directory).filePath(entry.id + History::InputSuffix);
    if (QFileInfo::exists(path)) {
        return failed(tr("the snapshot path already exists"));
    }
    QSaveFile snapshot(path);
    if (!snapshot.open(QIODevice::WriteOnly)) {
        return failed(snapshot.errorString());
    }
    snapshot.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    if (snapshot.write(contents) != contents.size() || !snapshot.commit()) {
        return failed(snapshot.errorString());
    }
    entry.queryHashInput = path;
    m_preparedSnapshots.insert(entry.id);
    return entry;
}

void TaskHistoryStore::discardPrepared(const TaskHistoryEntry &entry) const
{
    if (!m_preparedSnapshots.contains(entry.id) || !validId(entry.id)
        || !inputDirectoryIsManaged()) {
        return;
    }
    const QString expected = QDir(inputDirectory()).filePath(entry.id + History::InputSuffix);
    const QFileInfo candidate(entry.queryHashInput);
    if (QDir::cleanPath(candidate.absoluteFilePath()) != expected || candidate.isSymLink()) {
        return;
    }
    if (candidate.exists()
        && candidate.canonicalFilePath()
               != QDir(QFileInfo(inputDirectory()).canonicalFilePath())
                      .filePath(entry.id + History::InputSuffix)) {
        return;
    }
    if (!candidate.exists() || QFile::remove(expected)) {
        m_preparedSnapshots.remove(entry.id);
    }
}

bool TaskHistoryStore::createDirectory()
{
    if (m_directory.isEmpty() || !QDir().mkpath(m_directory)) {
        m_error = tr("The task history directory is unavailable.");
        return false;
    }
    return true;
}

bool TaskHistoryStore::reload()
{
    if (m_directory.isEmpty()) {
        m_error = tr("No application data directory is available for task history.");
        return false;
    }
    const QString path = QDir(m_directory).filePath(QString(History::FileName));
    const QFileInfo info(path);
    if (!info.exists() && !info.isSymLink()) {
        m_entries.clear();
        m_objects.clear();
        m_document = {};
        m_error.clear();
        return true;
    }
    QFile file(path);
    if (!info.isFile() || !file.open(QIODevice::ReadOnly)) {
        m_error = tr("Could not read task history: %1").arg(file.errorString());
        return false;
    }
    if (file.size() > History::MaxFileBytes) {
        m_error = tr("The task history file exceeds its size limit.");
        return false;
    }
    const QByteArray data = file.read(History::MaxFileBytes + 1);
    if (file.error() != QFileDevice::NoError || data.size() > History::MaxFileBytes) {
        m_error = tr("Could not read task history within its size limit.");
        return false;
    }
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(data, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        m_error = tr("The task history file is not valid JSON.");
        return false;
    }
    const QJsonObject root = document.object();
    int version = -1;
    if (!readInteger(root, History::VersionKey, 0, version)) {
        m_error = tr("The task history file has an invalid version.");
        return false;
    }
    if (version != History::Version) {
        m_error = tr("This task history version is unsupported. The file was preserved.");
        return false;
    }
    if (!root.value(History::EntriesKey).isArray()) {
        m_error = tr("The task history file has invalid entries.");
        return false;
    }
    const QJsonArray values = root.value(History::EntriesKey).toArray();
    if (values.size() > History::MaxEntries) {
        m_error = tr("The task history file contains too many tasks.");
        return false;
    }
    QList<TaskHistoryEntry> entries;
    QHash<QString, QJsonObject> objects;
    for (const QJsonValue &value : values) {
        TaskHistoryEntry entry;
        if (!value.isObject() || !readEntry(value.toObject(), entry)
            || objects.contains(entry.id)) {
            m_error = tr("The task history file has malformed or duplicate tasks.");
            return false;
        }
        objects.insert(entry.id, value.toObject());
        entries.append(std::move(entry));
    }
    m_entries = std::move(entries);
    m_objects = std::move(objects);
    m_document = root;
    m_error.clear();
    return true;
}

bool TaskHistoryStore::write(const QList<TaskHistoryEntry> &entries,
                             const QHash<QString, QJsonObject> &objects)
{
    QJsonArray values;
    for (const auto &entry : entries) {
        values.append(objects.value(entry.id));
    }
    QJsonObject root = m_document;
    root.insert(QString(History::VersionKey), History::Version);
    root.insert(QString(History::EntriesKey), values);
    const QByteArray data = QJsonDocument(root).toJson(QJsonDocument::Compact);
    if (data.size() > History::MaxFileBytes) {
        m_error = tr("The updated task history exceeds its size limit.");
        return false;
    }
    QSaveFile file(QDir(m_directory).filePath(QString(History::FileName)));
    if (!file.open(QIODevice::WriteOnly)) {
        m_error = tr("Could not save task history: %1").arg(file.errorString());
        return false;
    }
    file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    if (file.write(data) != data.size() || !file.commit()) {
        m_error = tr("Could not save task history: %1").arg(file.errorString());
        return false;
    }
    m_entries = entries;
    m_objects = objects;
    m_document = root;
    m_error.clear();
    return true;
}

bool TaskHistoryStore::append(const TaskHistoryEntry &entry)
{
    if (!createDirectory()) {
        return false;
    }
    QLockFile lock(QDir(m_directory).filePath(QString(History::LockFileName)));
    if (!lock.tryLock()) {
        m_error = tr("Task history is being updated by another window. Try again.");
        return false;
    }
    if (!reload()) {
        return false;
    }
    if (!validEntry(entry) || m_objects.contains(entry.id)) {
        m_error = tr("The submitted task history entry is invalid or already exists.");
        return false;
    }
    if (m_entries.size() >= History::MaxEntries) {
        m_error = tr("Task history is full (%1 tasks). The existing history was preserved.")
                      .arg(History::MaxEntries);
        return false;
    }
    QList<TaskHistoryEntry> entries = m_entries;
    auto objects = m_objects;
    entries.append(entry);
    objects.insert(entry.id, entryObject(entry));
    if (!write(entries, objects)) {
        return false;
    }
    m_preparedSnapshots.remove(entry.id);
    return true;
}

bool TaskHistoryStore::updateRecovery(const QString &id, const PotfileCheckResult &result)
{
    if (result.status != PotfileCheckResult::Status::Ok
        && result.status != PotfileCheckResult::Status::LeftUnknown) {
        m_error = result.diagnostic.isEmpty()
                      ? tr("The recovery check did not return usable results.")
                      : result.diagnostic;
        return false;
    }
    if (result.cracked < 0 || (result.status == PotfileCheckResult::Status::Ok && result.left < 0)
        || result.entries.size() > History::MaxRecoveredEntries) {
        m_error = tr("The recovery check returned invalid or oversized results.");
        return false;
    }
    if (!createDirectory()) {
        return false;
    }
    QLockFile lock(QDir(m_directory).filePath(QString(History::LockFileName)));
    if (!lock.tryLock()) {
        m_error = tr("Task history is being updated by another window. Try again.");
        return false;
    }
    if (!reload()) {
        return false;
    }
    auto entries = m_entries;
    const auto found = std::find_if(entries.begin(), entries.end(),
                                    [&id](const auto &entry) { return entry.id == id; });
    if (found == entries.end()) {
        m_error = tr("The task was not found in task history.");
        return false;
    }
    found->recovered = result.entries;
    found->cracked = result.cracked;
    found->left = result.status == PotfileCheckResult::Status::LeftUnknown ? -1 : result.left;
    found->checkedAt = QDateTime::currentDateTimeUtc();
    found->recoveryNote = result.diagnostic.trimmed();
    if (result.malformedCount > 0) {
        if (!found->recoveryNote.isEmpty()) {
            found->recoveryNote += QLatin1Char('\n');
        }
        found->recoveryNote +=
            tr("Some result lines could not be parsed (%1).").arg(result.malformedCount);
    }
    if (!validEntry(*found)) {
        m_error = tr("The recovery check returned invalid or oversized results.");
        return false;
    }
    auto objects = m_objects;
    objects.insert(id, entryObject(*found, objects.value(id)));
    return write(entries, objects);
}

void TaskHistoryStore::cleanupSnapshots(const QList<TaskHistoryEntry> &removed)
{
    if (!inputDirectoryIsManaged()) {
        return;
    }
    QSet<QString> protectedPaths;
    QSet<QString> committedIds;
    const auto protectOriginals = [&protectedPaths](const TaskHistoryEntry &entry) {
        if (entry.hashInputIsFile && !entry.hashInput.isEmpty()) {
            protectedPaths.insert(
                pathIdentity(ProgramPath::forHashcat(entry.hashInput, entry.hashcatPath)));
        }
        if (!entry.potfilePath.isEmpty()) {
            protectedPaths.insert(
                pathIdentity(ProgramPath::forHashcat(entry.potfilePath, entry.hashcatPath)));
        }
    };
    for (const auto &entry : m_entries) {
        committedIds.insert(entry.id);
        if (!entry.queryHashInput.isEmpty()) {
            protectedPaths.insert(pathIdentity(entry.queryHashInput));
        }
        protectOriginals(entry);
    }
    for (const auto &entry : removed) {
        committedIds.insert(entry.id);
        protectOriginals(entry);
    }
    const QString canonicalDirectory = QFileInfo(inputDirectory()).canonicalFilePath();
    QHash<QString, QString> candidates;
    for (const auto &entry : removed) {
        if (!entry.hashInputIsFile || !validId(entry.id)
            || !QDir::isAbsolutePath(entry.queryHashInput)
            || entry.queryHashInput.contains(QLatin1Char('\0'))) {
            continue;
        }
        const QFileInfo input(entry.queryHashInput);
        const QString filename = input.fileName();
        if (!filename.endsWith(History::InputSuffix)) {
            continue;
        }
        const QString ownerId = filename.chopped(History::InputSuffix.size());
        if (!validId(ownerId) || !committedIds.contains(ownerId) || !input.isFile()
            || input.isSymLink()) {
            continue;
        }
        const QString expected = QDir(inputDirectory()).filePath(filename);
        if (QDir::cleanPath(input.absoluteFilePath()) != expected
            || input.canonicalFilePath() != QDir(canonicalDirectory).filePath(filename)) {
            continue;
        }
        const QString identity = pathIdentity(expected);
        if (!protectedPaths.contains(identity)) {
            candidates.insert(identity, expected);
        }
    }
    int failed = 0;
    for (const QString &path : candidates) {
        const QFileInfo input(path);
        if (!input.exists()) {
            continue;
        }
        if (input.isSymLink() || !input.isFile()
            || input.canonicalFilePath() != QDir(canonicalDirectory).filePath(input.fileName())
            || !QFile::remove(path)) {
            ++failed;
        }
    }
    if (failed > 0) {
        m_error = tr("The records were deleted, but %1 input snapshots could not be removed.")
                      .arg(failed);
    }
}

bool TaskHistoryStore::remove(const QString &id)
{
    if (!createDirectory()) {
        return false;
    }
    QLockFile lock(QDir(m_directory).filePath(QString(History::LockFileName)));
    if (!lock.tryLock()) {
        m_error = tr("Task history is being updated by another window. Try again.");
        return false;
    }
    if (!reload()) {
        return false;
    }
    auto entries = m_entries;
    const auto found = std::find_if(entries.begin(), entries.end(),
                                    [&id](const auto &entry) { return entry.id == id; });
    if (!validId(id) || found == entries.end()) {
        m_error = tr("The task was not found in task history.");
        return false;
    }
    const TaskHistoryEntry removed = *found;
    entries.erase(found);
    auto objects = m_objects;
    objects.remove(id);
    if (!write(entries, objects)) {
        return false;
    }
    cleanupSnapshots({removed});
    return true;
}

bool TaskHistoryStore::clear()
{
    if (!createDirectory()) {
        return false;
    }
    QLockFile lock(QDir(m_directory).filePath(QString(History::LockFileName)));
    if (!lock.tryLock()) {
        m_error = tr("Task history is being updated by another window. Try again.");
        return false;
    }
    if (!reload()) {
        return false;
    }
    const auto removed = m_entries;
    if (!write({}, {})) {
        return false;
    }
    cleanupSnapshots(removed);
    return true;
}
