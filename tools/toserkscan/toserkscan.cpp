#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QMap>
#include <QSet>
#include <QTextStream>

#include <algorithm>
#include <QByteArray>
#include <QByteArrayView>
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <iostream>

namespace {
const QString kDefaultKey = QStringLiteral("/usr/share/toserkscan/trust/tos-release.pub.pem");
const QStringList kTosIds = {QStringLiteral("tos"), QStringLiteral("techos"), QStringLiteral("techoperatingsystem")};
const QStringList kTdeMarkers = {
    QStringLiteral("var/lib/techde-baked"),
    QStringLiteral("usr/share/wayland-sessions/techcompositor.desktop"),
    QStringLiteral("usr/share/xsessions/techcompositor.desktop"),
    QStringLiteral("usr/local/share/wayland-sessions/techcompositor.desktop")
};

struct CommandResult { int code = -1; QString out; QString error; };

CommandResult run(const QString &program, const QStringList &args, int timeoutMs = 30000) {
    QProcess process;
    process.start(program, args);
    if (!process.waitForStarted(5000)) return {-1, {}, process.errorString()};
    if (!process.waitForFinished(timeoutMs)) {
        process.kill();
        process.waitForFinished();
        return {-1, {}, QStringLiteral("command timed out")};
    }
    return {process.exitCode(), QString::fromLocal8Bit(process.readAllStandardOutput()),
            QString::fromLocal8Bit(process.readAllStandardError())};
}

bool safeRegular(const QString &path) {
    QFileInfo info(path);
    return info.isFile() && !info.isSymLink();
}

QString readValue(const QString &path, const QString &key) {
    if (path.isEmpty() || key.isEmpty()) return {};
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) return {};
    while (!file.atEnd()) {
        const QString line = QString::fromUtf8(file.readLine()).trimmed();
        if (line.startsWith(key + QLatin1Char('='))) {
            QString value = line.mid(key.size() + 1).trimmed();
            if (value.size() >= 2 && ((value.startsWith('"') && value.endsWith('"')) ||
                                      (value.startsWith('\'') && value.endsWith('\''))))
                value = value.mid(1, value.size() - 2);
            return value;
        }
    }
    return {};
}

QStringList tdeMarkers(const QString &root) {
    QStringList hits;
    for (const QString &marker : kTdeMarkers)
        if (safeRegular(QDir(root).filePath(marker))) hits << marker;
    return hits;
}

QJsonObject identify(const QString &rootPath) {
    const QString root = QFileInfo(rootPath).canonicalFilePath();
    if (root.isEmpty() || !QFileInfo(root).isDir()) return {};
    const QString osFile = safeRegular(root + "/etc/os-release") ? root + "/etc/os-release" :
                           (safeRegular(root + "/usr/lib/os-release") ? root + "/usr/lib/os-release" : QString());
    const QString distroId = readValue(osFile, "ID").toLower();
    const QString distroName = readValue(osFile, "PRETTY_NAME").isEmpty()
        ? (readValue(osFile, "NAME").isEmpty() ? distroId : readValue(osFile, "NAME"))
        : readValue(osFile, "PRETTY_NAME");
    const QString tosId = readValue(root + "/etc/tos-release", "ID").toLower();
    const bool isTos = kTosIds.contains(distroId) || kTosIds.contains(tosId);
    if (osFile.isEmpty() && !isTos) return {};

    const QStringList markers = tdeMarkers(root);
    const bool isTde = markers.contains(kTdeMarkers.at(0)) ||
                       markers.contains(kTdeMarkers.at(1)) ||
                       markers.contains(kTdeMarkers.at(2)) ||
                       markers.size() >= 2;

    QJsonObject result;
    result.insert("root", root);
    result.insert("distribution_id", distroId.isEmpty() ? (isTos ? "tos" : "unknown") : distroId);
    result.insert("distribution_name", distroName.isEmpty() ? (isTos ? "tOS" : "GNU/Linux") : distroName);
    result.insert("is_tos", isTos);
    result.insert("is_tde", isTde);
    result.insert("tde_markers", QJsonArray::fromStringList(markers));
    result.insert("reinstall_available", isTos);
    result.insert("reinstall_message", isTos
        ? "tOS reinstall is available from trusted tOSERK media; detection alone does not authorize or start it."
        : "Reinstall unavailable: this is not a tOS installation. The existing GNU/Linux distribution will not be overwritten.");
    return result;
}

QString unescapeLsblk(QString value) {
    value.replace("\\x20", " ");
    value.replace("\\x2c", ",");
    value.replace("\\x5c", "\\");
    value.replace("\\x22", "\"");
    return value;
}

QMap<QString, QString> parsePairs(const QString &line) {
    QMap<QString, QString> values;
    static const QRegularExpression re(QStringLiteral(R"REGEX(([A-Z0-9_]+)="((?:\\.|[^"])*)")REGEX"));
    auto it = re.globalMatch(line);
    while (it.hasNext()) {
        const auto match = it.next();
        values.insert(match.captured(1), unescapeLsblk(match.captured(2)));
    }
    return values;
}

QString optionsFor(const QString &fs) {
    static const QMap<QString, QString> options = {
        {"ext2", "ro,nosuid,nodev,noexec,noload"}, {"ext3", "ro,nosuid,nodev,noexec,noload"},
        {"ext4", "ro,nosuid,nodev,noexec,noload"}, {"xfs", "ro,nosuid,nodev,noexec,norecovery"},
        {"btrfs", "ro,nosuid,nodev,noexec,nologreplay"}, {"vfat", "ro,nosuid,nodev,noexec"},
        {"fat", "ro,nosuid,nodev,noexec"}, {"exfat", "ro,nosuid,nodev,noexec"},
        {"ntfs", "ro,nosuid,nodev,noexec"}, {"ntfs3", "ro,nosuid,nodev,noexec"}
    };
    return options.value(fs.toLower(), {});
}

int openRegularAtRootNoFollow(const QString &root, const QString &relative,
                             QString *error) {
    if (root.isEmpty() || relative.isEmpty() || relative.startsWith('/') ||
        relative.contains('\\\\') || relative.contains("//")) {
        if (error) *error = "empty or unsafe root-relative path";
        return -1;
    }
    const QStringList parts = relative.split('/');
    if (parts.isEmpty()) { if (error) *error = "empty relative path"; return -1; }
    int directory = ::open(QFile::encodeName(root).constData(),
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (directory < 0) {
        if (error) *error = QStringLiteral("cannot open trusted root: ") + QString::fromLocal8Bit(std::strerror(errno));
        return -1;
    }
    for (qsizetype i = 0; i < parts.size(); ++i) {
        const QByteArray component = QFile::encodeName(parts.at(i));
        if (component.isEmpty() || component == "." || component == ".." ||
            component.contains('/')) {
            ::close(directory);
            if (error) *error = "unsafe path component";
            return -1;
        }
        const bool last = (i + 1 == parts.size());
        const int flags = last
            ? (O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
            : (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        const int next = ::openat(directory, component.constData(), flags);
        const int saved = errno;
        ::close(directory);
        if (next < 0) {
            if (error) *error = QStringLiteral("openat rejected path component: ") + QString::fromLocal8Bit(std::strerror(saved));
            return -1;
        }
        directory = next;
    }
    struct stat st {};
    if (::fstat(directory, &st) != 0 || !S_ISREG(st.st_mode)) {
        const int saved = errno;
        ::close(directory);
        if (error) *error = QStringLiteral("payload is not a regular file: ") + QString::fromLocal8Bit(std::strerror(saved));
        return -1;
    }
    return directory;
}

bool walkInventoryDirectory(int directoryFd, const QString &prefix,
                           const QSet<QString> &allowed, bool *valid) {
    const int duplicate = ::dup(directoryFd);
    if (duplicate < 0) { *valid = false; return false; }
    DIR *stream = ::fdopendir(duplicate);
    if (!stream) { ::close(duplicate); *valid = false; return false; }
    for (;;) {
        errno = 0;
        dirent *entry = ::readdir(stream);
        if (!entry) {
            if (errno != 0) *valid = false;
            break;
        }
        const QByteArray rawName(entry->d_name);
        if (rawName == "." || rawName == "..") continue;
        const QString name = QString::fromUtf8(rawName);
        if (name.isEmpty() || name.toUtf8() != rawName) {
            *valid = false;
            continue;
        }
        const QString relative = prefix.isEmpty() ? name : prefix + QLatin1Char('/') + name;
        struct stat st {};
        if (::fstatat(::dirfd(stream), rawName.constData(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            *valid = false;
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            const int child = ::openat(::dirfd(stream), rawName.constData(),
                                       O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            if (child < 0) {
                *valid = false;
                continue;
            }
            struct stat opened {};
            if (::fstat(child, &opened) != 0 || !S_ISDIR(opened.st_mode) ||
                opened.st_dev != st.st_dev || opened.st_ino != st.st_ino) {
                *valid = false;
                ::close(child);
                continue;
            }
            walkInventoryDirectory(child, relative, allowed, valid);
            ::close(child);
        } else if (S_ISREG(st.st_mode)) {
            const int file = ::openat(::dirfd(stream), rawName.constData(),
                                      O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
            if (file < 0) {
                *valid = false;
                continue;
            }
            struct stat opened {};
            if (::fstat(file, &opened) != 0 || !S_ISREG(opened.st_mode) ||
                opened.st_dev != st.st_dev || opened.st_ino != st.st_ino ||
                !allowed.contains(relative)) *valid = false;
            ::close(file);
        } else {
            *valid = false;
        }
    }
    ::closedir(stream);
    return *valid;
}

bool verifyInventoryRootNoFollow(const QString &root, const QString &relative,
                                 const QSet<QString> &allowed) {
    if (root.isEmpty() || relative.isEmpty() || relative.startsWith('/') ||
        relative.contains('\\\\') || relative.contains("//")) return false;
    const QStringList parts = relative.split('/');
    if (parts.isEmpty()) return false;
    int directory = ::open(QFile::encodeName(root).constData(),
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (directory < 0) return false;
    for (const QString &part : parts) {
        const QByteArray component = QFile::encodeName(part);
        if (component.isEmpty() || component == "." || component == ".." ||
            component.contains('/')) {
            ::close(directory);
            return false;
        }
        const int next = ::openat(directory, component.constData(),
                                  O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        ::close(directory);
        if (next < 0) return false;
        directory = next;
    }
    bool valid = true;
    walkInventoryDirectory(directory, relative, allowed, &valid);
    ::close(directory);
    return valid;
}

bool readDescriptorBounded(int fd, qsizetype maximum, QByteArray *contents,
                           QString *error) {
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        st.st_size > maximum) {
        if (error) *error = "input is not a regular file or exceeds the size limit";
        return false;
    }
    QByteArray bytes;
    char buffer[65536];
    for (;;) {
        const ssize_t count = ::read(fd, buffer, sizeof(buffer));
        if (count > 0) {
            if (bytes.size() > maximum - count) {
                if (error) *error = "input exceeds the size limit";
                return false;
            }
            bytes.append(buffer, static_cast<qsizetype>(count));
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        if (error) *error = QStringLiteral("input read failed: ") + QString::fromLocal8Bit(std::strerror(errno));
        return false;
    }
    if (contents) *contents = bytes;
    return true;
}

bool readRegularAtRootNoFollow(const QString &root, const QString &relative,
                               qsizetype maximum, QByteArray *contents,
                               QString *error) {
    const int fd = openRegularAtRootNoFollow(root, relative, error);
    if (fd < 0) return false;
    const bool ok = readDescriptorBounded(fd, maximum, contents, error);
    ::close(fd);
    return ok;
}

bool readAbsoluteRegularNoFollow(const QString &path, qsizetype maximum,
                                 QByteArray *contents, QString *error) {
    const QByteArray encoded = QFile::encodeName(path);
    const int fd = ::open(encoded.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (error) *error = QStringLiteral("cannot open trusted key without following symlinks: ") + QString::fromLocal8Bit(std::strerror(errno));
        return false;
    }
    const bool ok = readDescriptorBounded(fd, maximum, contents, error);
    ::close(fd);
    return ok;
}

bool hashRegularFileNoFollow(const QString &root, const QString &relative,
                             QByteArray *digest, QString *error) {
    const int fd = openRegularAtRootNoFollow(root, relative, error);
    if (fd < 0) return false;
    QCryptographicHash hash(QCryptographicHash::Sha256);
    char buffer[1024 * 1024];
    for (;;) {
        const ssize_t count = ::read(fd, buffer, sizeof(buffer));
        if (count > 0) {
            hash.addData(QByteArrayView(buffer, static_cast<qsizetype>(count)));
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        if (error) *error = QStringLiteral("payload read failed: ") + QString::fromLocal8Bit(std::strerror(errno));
        ::close(fd);
        return false;
    }
    ::close(fd);
    if (digest) *digest = hash.result().toHex();
    return true;
}

QJsonObject integrityAssessment(const QString &root, const QString &publicKey) {
    QJsonArray checks;
    auto add = [&checks](const QString &name, const QString &status, const QString &detail) {
        QJsonObject item; item.insert("name", name); item.insert("status", status); item.insert("detail", detail); checks.append(item);
    };
    const QString manifestRelative = QStringLiteral("usr/lib/tos/integrity.manifest.json");
    const QString signatureRelative = QStringLiteral("usr/lib/tos/integrity.manifest.sig");
    QByteArray publicKeyBytes, manifestBytes, signatureBytes;
    QString inputError;
    const QFileInfo keyInfo(publicKey);
    const QString canonicalKey = keyInfo.canonicalFilePath();
    if (!keyInfo.isFile() || keyInfo.isSymLink() || canonicalKey.isEmpty() ||
        !readAbsoluteRegularNoFollow(canonicalKey, 1024 * 1024, &publicKeyBytes, &inputError) ||
        !readRegularAtRootNoFollow(root, manifestRelative, 16 * 1024 * 1024, &manifestBytes, &inputError) ||
        !readRegularAtRootNoFollow(root, signatureRelative, 1024 * 1024, &signatureBytes, &inputError)) {
        add("manifest_trust", "critical", inputError.isEmpty()
            ? "trusted public key, manifest, or detached signature is missing or unsafe" : inputError);
        return {{"status", "critical"}, {"recommended_mode", "emergency-recovery-diagnostics-only"}, {"checks", checks}};
    }
    char workspaceTemplate[] = "/tmp/toserkscan-verify-XXXXXX";
    char *createdWorkspace = ::mkdtemp(workspaceTemplate);
    if (!createdWorkspace) {
        add("manifest_trust", "critical", QStringLiteral("cannot create private verification workspace: ") +
            QString::fromLocal8Bit(std::strerror(errno)));
        return {{"status", "critical"}, {"recommended_mode", "emergency-recovery-diagnostics-only"}, {"checks", checks}};
    }
    const std::string workspacePath(createdWorkspace);
    struct WorkspaceCleanup {
        std::string path;
        ~WorkspaceCleanup() {
            if (!path.empty()) QDir(QString::fromLocal8Bit(path.c_str())).removeRecursively();
        }
    } workspaceCleanup{workspacePath};
    const std::string keyCopy = workspacePath + "/trusted.pub";
    const std::string manifestCopy = workspacePath + "/manifest.json";
    const std::string signatureCopy = workspacePath + "/manifest.sig";
    auto writeSnapshot = [](const std::string &path, const QByteArray &bytes, QString *error) {
        const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) {
            if (error) *error = QString::fromLocal8Bit(std::strerror(errno));
            return false;
        }
        qsizetype offset = 0;
        while (offset < bytes.size()) {
            const ssize_t count = ::write(fd, bytes.constData() + offset,
                                          static_cast<std::size_t>(bytes.size() - offset));
            if (count > 0) offset += static_cast<qsizetype>(count);
            else if (count < 0 && errno == EINTR) continue;
            else {
                if (error) *error = QString::fromLocal8Bit(std::strerror(errno));
                ::close(fd);
                return false;
            }
        }
        const bool closed = (::close(fd) == 0);
        if (!closed && error) *error = QString::fromLocal8Bit(std::strerror(errno));
        return closed;
    };
    QString snapshotError;
    if (!writeSnapshot(keyCopy, publicKeyBytes, &snapshotError) ||
        !writeSnapshot(manifestCopy, manifestBytes, &snapshotError) ||
        !writeSnapshot(signatureCopy, signatureBytes, &snapshotError)) {
        add("manifest_trust", "critical", "cannot create immutable-input verification snapshots: " + snapshotError);
        return {{"status", "critical"}, {"recommended_mode", "emergency-recovery-diagnostics-only"}, {"checks", checks}};
    }
    const auto verify = run("openssl", {"dgst", "-sha256", "-verify", QString::fromLocal8Bit(keyCopy.c_str()),
                                        "-signature", QString::fromLocal8Bit(signatureCopy.c_str()),
                                        QString::fromLocal8Bit(manifestCopy.c_str())}, 15000);
    if (verify.code != 0) {
        add("manifest_signature", "critical", verify.error.isEmpty() ? verify.out : verify.error);
        return {{"status", "critical"}, {"recommended_mode", "emergency-recovery-diagnostics-only"}, {"checks", checks}};
    }
    add("manifest_signature", "ok", "manifest signature verified");
    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(manifestBytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject() ||
        !doc.object().value("files").isArray()) {
        add("manifest", "critical", "manifest JSON is malformed or has no files array");
        return {{"status", "critical"}, {"recommended_mode", "emergency-recovery-diagnostics-only"}, {"checks", checks}};
    }
    const QJsonObject object = doc.object();
    const int format = object.value("format").toInt(1);
    if (format != 1 && format != 2) {
        add("manifest_format", "critical", "unsupported signed manifest format");
        return {{"status", "critical"}, {"recommended_mode", "emergency-recovery-diagnostics-only"}, {"checks", checks}};
    }
    QSet<QString> seen;
    bool criticalFailure = false, degraded = false;
    for (const QJsonValue &entryValue : object.value("files").toArray()) {
        const QJsonObject entry = entryValue.toObject();
        const QString relative = entry.value("path").toString();
        const QString expected = entry.value("sha256").toString().toLower();
        const bool critical = entry.value("critical").toBool(true);
        const QStringList parts = relative.split('/');
        bool safe = !relative.isEmpty() && !relative.startsWith('/') && !relative.contains('\\') &&
                    !relative.contains("//") && !seen.contains(relative);
        for (const QString &part : parts) if (part.isEmpty() || part == "." || part == "..") safe = false;
        if (!safe || !QRegularExpression("^[0-9a-f]{64}$").match(expected).hasMatch()) {
            add("manifest_entry", "critical", "invalid, unsafe, or duplicate manifest entry");
            criticalFailure = true; continue;
        }
        seen.insert(relative);
        QByteArray actualDigest;
        QString hashError;
        if (!hashRegularFileNoFollow(root, relative, &actualDigest, &hashError)) {
            add(relative, critical ? "critical" : "degraded",
                hashError.isEmpty() ? "file is missing, non-regular, or a symlink" : hashError);
            criticalFailure |= critical; degraded |= !critical; continue;
        }
        const bool matches = actualDigest == expected.toLatin1();
        add(relative, matches ? "ok" : (critical ? "critical" : "degraded"),
            matches ? "SHA-256 matches signed manifest" : "SHA-256 mismatch");
        criticalFailure |= !matches && critical;
        degraded |= !matches && !critical;
    }
    if (format >= 2) {
        const QJsonArray roots = object.value("inventory_roots").toArray();
        const QJsonArray mutableArray = object.value("mutable_paths").toArray();
        const QJsonArray criticalArray = object.value("critical_paths").toArray();
        QSet<QString> allowed = seen;
        QSet<QString> mutablePaths;
        bool inventoryOk = !roots.isEmpty() && !criticalArray.isEmpty();
        for (const QJsonValue &value : mutableArray) {
            const QString path = value.toString();
            QString mutableError;
            const int mutableFd = openRegularAtRootNoFollow(root, path, &mutableError);
            if (path.isEmpty() || mutablePaths.contains(path) || seen.contains(path) ||
                mutableFd < 0) {
                inventoryOk = false;
            }
            if (mutableFd >= 0) ::close(mutableFd);
            mutablePaths.insert(path);
            allowed.insert(path);
        }
        for (const QJsonValue &value : criticalArray)
            if (!seen.contains(value.toString()) || mutablePaths.contains(value.toString())) inventoryOk = false;
        for (const QJsonValue &value : roots) {
            const QString rel = value.toString();
            if (rel.isEmpty() || rel.startsWith('/') || rel.contains("..")) { inventoryOk = false; continue; }
            if (!verifyInventoryRootNoFollow(root, rel, allowed)) inventoryOk = false;
        }
        add("closed_world_inventory", inventoryOk ? "ok" : "critical",
            inventoryOk ? "protected inventory roots contain no unlisted files" :
                          "protected inventory contains missing, unexpected, or unsafe entries");
        criticalFailure |= !inventoryOk;
    } else {
        add("closed_world_inventory", "degraded", "format 1 manifest cannot detect unexpected files");
        degraded = true;
    }
    const QString status = criticalFailure ? "critical" : (degraded ? "degraded" : "healthy");
    const QString mode = criticalFailure ? "emergency-recovery-diagnostics-only" :
                         (degraded ? "manual-maintenance-warning" : "manual-maintenance");
    return {{"status", status}, {"recommended_mode", mode}, {"checks", checks}};
}

QJsonObject scanDisks(const QString &publicKey) {
    QJsonObject report; QJsonArray installations, devices, warnings;
    if (geteuid() != 0) {
        report.insert("error", "whole-disk scan requires root");
        report.insert("installations", installations); report.insert("devices", devices); report.insert("warnings", warnings);
        return report;
    }
    const auto listing = run("lsblk", {"--list", "--pairs", "--paths", "--output",
        "PATH,TYPE,FSTYPE,LABEL,UUID,MOUNTPOINTS,RO"}, 20000);
    if (listing.code != 0) {
        report.insert("error", listing.error.isEmpty() ? listing.out : listing.error);
        report.insert("installations", installations); report.insert("devices", devices); report.insert("warnings", warnings);
        return report;
    }
    QSet<QString> seenRoots;
    const QStringList supportedTypes = {"disk", "part", "lvm", "crypt", "raid", "md", "mpath"};
    const QStringList lines = listing.out.split('\n', Qt::SkipEmptyParts);
    for (const QString &line : lines) {
        const auto values = parsePairs(line);
        const QString path = values.value("PATH"), type = values.value("TYPE");
        const QString fs = values.value("FSTYPE").toLower();
        if (path.isEmpty() || !supportedTypes.contains(type)) continue;
        QJsonObject device{{"path", path}, {"type", type}, {"filesystem", fs},
                           {"label", values.value("LABEL")}, {"uuid", values.value("UUID")},
                           {"read_only", values.value("RO") == "1"}};
        devices.append(device);
        QStringList mounts = values.value("MOUNTPOINTS").split(',', Qt::SkipEmptyParts);
        bool inspected = false;
        for (const QString &mount : mounts) {
            const QJsonObject found = identify(mount);
            if (found.isEmpty()) continue;
            const QString root = found.value("root").toString();
            if (seenRoots.contains(root)) continue;
            seenRoots.insert(root);
            QJsonObject item = found; item.insert("device", path); item.insert("filesystem", fs);
            if (item.value("is_tos").toBool()) {
                const auto integrity = integrityAssessment(root, publicKey);
                item.insert("integrity_status", integrity.value("status"));
                item.insert("recommended_mode", integrity.value("recommended_mode"));
                item.insert("integrity_checks", integrity.value("checks"));
            } else {
                item.insert("integrity_status", "not-applicable");
                item.insert("recommended_mode", "external-distro-detected");
            }
            installations.append(item); inspected = true;
        }
        if (inspected) continue;
        if (fs.isEmpty()) {
            warnings.append(QJsonObject{{"device", path}, {"reason", "no filesystem signature; encrypted, swap, raw, or unsupported volume skipped"}});
            continue;
        }
        const QString options = optionsFor(fs);
        if (options.isEmpty()) {
            warnings.append(QJsonObject{{"device", path}, {"reason", "unsupported filesystem type skipped: " + fs}});
            continue;
        }
        QTemporaryDir temporary(QStringLiteral("/run/toserkscan-XXXXXX"));
        if (!temporary.isValid()) {
            warnings.append(QJsonObject{{"device", path}, {"reason", "could not create temporary mount directory"}});
            continue;
        }
        // Never let QTemporaryDir recursively clean a path while it might
        // still be a mountpoint. Remove only the empty directory after umount.
        temporary.setAutoRemove(false);
        const auto mounted = run("mount", {"-t", fs, "-o", options, "--", path, temporary.path()}, 30000);
        if (mounted.code != 0) {
            warnings.append(QJsonObject{{"device", path}, {"reason", mounted.error.isEmpty() ? mounted.out : mounted.error}});
            continue;
        }
        const auto verified = run("findmnt", {"--noheadings", "--output", "OPTIONS", "--target", temporary.path()}, 10000);
        const QStringList actualOptions = verified.out.trimmed().split(',');
        if (verified.code != 0 || !actualOptions.contains("ro")) {
            warnings.append(QJsonObject{{"device", path}, {"reason", "CRITICAL: could not verify temporary mount is read-only; contents not inspected"}});
        } else {
            const QJsonObject found = identify(temporary.path());
            if (!found.isEmpty()) {
                const QString root = found.value("root").toString();
                if (!seenRoots.contains(root)) {
                    seenRoots.insert(root);
                    QJsonObject item = found; item.insert("device", path); item.insert("filesystem", fs);
                    if (item.value("is_tos").toBool()) {
                        const auto integrity = integrityAssessment(root, publicKey);
                        item.insert("integrity_status", integrity.value("status"));
                        item.insert("recommended_mode", integrity.value("recommended_mode"));
                        item.insert("integrity_checks", integrity.value("checks"));
                    } else {
                        item.insert("integrity_status", "not-applicable");
                        item.insert("recommended_mode", "external-distro-detected");
                    }
                    installations.append(item);
                }
            }
        }
        const auto unmounted = run("umount", {"--", temporary.path()}, 30000);
        if (unmounted.code != 0) {
            warnings.append(QJsonObject{{"device", path}, {"reason", "CRITICAL: temporary read-only mount could not be unmounted; inspect manually"}});
        } else {
            QDir().rmdir(temporary.path());
        }
    }
    report.insert("installations", installations); report.insert("devices", devices); report.insert("warnings", warnings);
    return report;
}
}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const QStringList args = app.arguments();
    QString key = kDefaultKey;
    if (args.contains("--public-key")) {
        const int index = args.indexOf("--public-key");
        if (index + 1 < args.size()) key = args.at(index + 1);
    }
    QJsonObject report;
    if (args.contains("--scan-disks")) {
        report = scanDisks(key);
    } else if (args.contains("--identify-root")) {
        const int index = args.indexOf("--identify-root");
        if (index + 1 >= args.size()) {
            QTextStream(stderr) << "--identify-root requires a path\n"; return 2;
        }
        report = identify(args.at(index + 1));
        if (report.isEmpty()) { QTextStream(stderr) << "No GNU/Linux installation found\n"; return 2; }
        if (report.value("is_tos").toBool()) {
            const auto integrity = integrityAssessment(report.value("root").toString(), key);
            report.insert("integrity_status", integrity.value("status"));
            report.insert("recommended_mode", integrity.value("recommended_mode"));
            report.insert("integrity_checks", integrity.value("checks"));
        }
    } else {
        QTextStream(stdout) << "toserkscan (native C++ / Qt Core)\n"
            << "Usage:\n"
            << "  toserkscan --scan-disks [--public-key PATH] [--json]\n"
            << "  toserkscan --identify-root PATH [--public-key PATH] [--json]\n";
        return args.contains("--help") ? 0 : 2;
    }
    const bool json = args.contains("--json");
    if (json) {
        QTextStream(stdout) << QJsonDocument(report).toJson(QJsonDocument::Indented);
    } else if (report.contains("error")) {
        QTextStream(stderr) << report.value("error").toString() << '\n'; return 2;
    } else if (report.contains("distribution_name")) {
        QTextStream(stdout) << report.value("root").toString() << ": "
            << report.value("distribution_name").toString()
            << " | tOS=" << (report.value("is_tos").toBool() ? "yes" : "no")
            << " | tDE=" << (report.value("is_tde").toBool() ? "yes" : "no")
            << " | Reinstall=" << (report.value("reinstall_available").toBool() ? "available" : "UNAVAILABLE") << '\n'
            << report.value("reinstall_message").toString() << '\n';
        if (report.contains("integrity_status"))
            QTextStream(stdout) << "Integrity: " << report.value("integrity_status").toString()
                                << " | mode: " << report.value("recommended_mode").toString() << '\n';
    } else {
        const QJsonArray found = report.value("installations").toArray();
        if (found.isEmpty()) QTextStream(stdout) << "No GNU/Linux installations found on supported readable filesystems.\n";
        for (const auto &value : found) {
            const auto item = value.toObject();
            QTextStream(stdout) << item.value("root").toString() << " (" << item.value("device").toString()
                << "): " << item.value("distribution_name").toString()
                << " | tOS=" << (item.value("is_tos").toBool() ? "yes" : "no")
                << " | tDE=" << (item.value("is_tde").toBool() ? "yes" : "no")
                << " | Reinstall=" << (item.value("reinstall_available").toBool() ? "available" : "UNAVAILABLE") << '\n';
            if (!item.value("is_tos").toBool()) QTextStream(stdout) << "  Reinstall unavailable: not a tOS installation.\n";
            else QTextStream(stdout) << "  Integrity: " << item.value("integrity_status").toString()
                                     << " | mode: " << item.value("recommended_mode").toString() << '\n';
        }
        for (const auto &warning : report.value("warnings").toArray()) {
            const auto item = warning.toObject();
            QTextStream(stdout) << "WARNING " << item.value("device").toString() << ": " << item.value("reason").toString() << '\n';
        }
    }
    if (report.contains("error")) return 2;
    if (report.contains("distribution_name")) {
        const QString status = report.value("integrity_status").toString();
        return status == "critical" ? 3 : (status == "degraded" ? 1 : 0);
    }
    const QJsonArray found = report.value("installations").toArray();
    if (found.isEmpty()) return 2;
    bool degraded = false;
    for (const QJsonValue &value : found) {
        const QString status = value.toObject().value("integrity_status").toString();
        if (status == "critical") return 3;
        degraded |= status == "degraded";
    }
    return degraded ? 1 : 0;
}
