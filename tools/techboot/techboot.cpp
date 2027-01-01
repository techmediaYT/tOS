#include <QApplication>
#include <QWidget>
#include <QPainter>
#include <QPainterPath>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QListWidget>
#include <QListWidgetItem>
#include <QMessageBox>
#include <QProcess>
#include <QDateTime>
#include <QRegularExpression>
#include <QScrollBar>
#include <QFont>
#include <QFrame>
#include <QDialog>
#include <QDialogButtonBox>
#include <QTextEdit>
#include <QTimer>
#include <QFile>
#include <QFileInfo>
#include <QPixmap>
#include <QIcon>
#include <QStringList>
#include <QDir>
#include <QDirIterator>
#include <QTemporaryDir>
#include <QImage>
#include <QImageReader>
#include <QSaveFile>
#include <QStandardPaths>
#include <QStyle>
#include <QScreen>
#include <algorithm>

struct BootEntry {
    QString number;
    QString name;
    QString devicePath;
    QString espPartUuid;
    bool active = false;
};

static QString runCommand(const QString &program, const QStringList &args, int timeoutMs = 5000) {
    QProcess p;
    p.start(program, args);
    if (!p.waitForStarted(timeoutMs)) return {};
    if (!p.waitForFinished(timeoutMs)) { p.kill(); p.waitForFinished(); return {}; }
    if (p.exitStatus() != QProcess::NormalExit || p.exitCode() != 0) return {};
    return QString::fromLocal8Bit(p.readAllStandardOutput());
}

static QVector<BootEntry> discoverEntries(QString *diagnostic) {
    QVector<BootEntry> entries;
    const QString output = runCommand(QStringLiteral("efibootmgr"), {QStringLiteral("-v")});
    if (output.isEmpty()) {
        *diagnostic = QStringLiteral("Could not read UEFI entries. Run techBoot on a UEFI-booted system with efibootmgr installed and suitable permissions.");
        return entries;
    }
    const QRegularExpression re(QStringLiteral(R"(^Boot([0-9A-Fa-f]{4})(\*)?\s+(.+?)\s+HD\()" ));
    const QRegularExpression generic(QStringLiteral(R"(^Boot([0-9A-Fa-f]{4})(\*)?\s+(.+)$)"));
    const QStringList lines = output.split('\n');
    for (const QString &line : lines) {
        auto m = re.match(line);
        if (!m.hasMatch()) m = generic.match(line);
        if (!m.hasMatch()) continue;
        BootEntry e;
        e.number = m.captured(1).toUpper();
        e.active = !m.captured(2).isEmpty();
        e.name = m.captured(3).trimmed();
        if (e.name.isEmpty()) continue;
        const QRegularExpression gptGuid(QStringLiteral(R"(HD\(\d+,GPT,([0-9A-Fa-f-]{36}),)"), QRegularExpression::CaseInsensitiveOption);
        const auto guidMatch = gptGuid.match(line);
        if (guidMatch.hasMatch()) e.espPartUuid = guidMatch.captured(1);
        const int hd = line.indexOf(QStringLiteral("HD("));
        if (hd >= 0) {
            const int end = line.indexOf(QStringLiteral(")/"), hd);
            e.devicePath = end > hd ? line.mid(hd, end - hd + 1) : line.mid(hd);
        }
        if (e.name.compare(QStringLiteral("UEFI Firmware Settings"), Qt::CaseInsensitive) == 0) continue;
        entries.push_back(e);
    }
    std::stable_sort(entries.begin(), entries.end(), [](const BootEntry &a, const BootEntry &b) {
        if (a.active != b.active) return a.active;
        return a.name.localeAwareCompare(b.name) < 0;
    });
    if (entries.isEmpty()) *diagnostic = QStringLiteral("No usable UEFI boot entries were found. Existing firmware entries were not modified.");
    else *diagnostic = QStringLiteral("Read %1 UEFI boot entr%2. Discovery is read-only.").arg(entries.size()).arg(entries.size() == 1 ? QStringLiteral("y") : QStringLiteral("ies"));
    return entries;
}

static QStringList distroLogoIds(const QString &label) {
    const QString n = label.toLower();
    QStringList ids;
    // Prefer specific IDs before broad family matches.
    if (n.contains(QStringLiteral("linux mint")) || n.contains(QStringLiteral("mint"))) ids << QStringLiteral("linuxmint") << QStringLiteral("mint");
    else if (n.contains(QStringLiteral("opensuse")) || n.contains(QStringLiteral("open suse"))) ids << QStringLiteral("opensuse") << QStringLiteral("suse");
    else if (n.contains(QStringLiteral("kali"))) ids << QStringLiteral("kali");
    else if (n.contains(QStringLiteral("pop!_os")) || n.contains(QStringLiteral("pop os"))) ids << QStringLiteral("pop-os") << QStringLiteral("popos");
    else if (n.contains(QStringLiteral("elementary"))) ids << QStringLiteral("elementary");
    else if (n.contains(QStringLiteral("zorin"))) ids << QStringLiteral("zorin");
    else if (n.contains(QStringLiteral("manjaro"))) ids << QStringLiteral("manjaro");
    else if (n.contains(QStringLiteral("endeavour"))) ids << QStringLiteral("endeavouros") << QStringLiteral("endeavour");
    else if (n.contains(QStringLiteral("arch"))) ids << QStringLiteral("archlinux") << QStringLiteral("arch");
    else if (n.contains(QStringLiteral("debian"))) ids << QStringLiteral("debian");
    else if (n.contains(QStringLiteral("ubuntu"))) ids << QStringLiteral("ubuntu");
    else if (n.contains(QStringLiteral("fedora"))) ids << QStringLiteral("fedora");
    else if (n.contains(QStringLiteral("nix"))) ids << QStringLiteral("nixos");
    else if (n.contains(QStringLiteral("gentoo"))) ids << QStringLiteral("gentoo");
    else if (n.contains(QStringLiteral("alpine"))) ids << QStringLiteral("alpine");
    else if (n.contains(QStringLiteral("rocky"))) ids << QStringLiteral("rocky");
    else if (n.contains(QStringLiteral("alma"))) ids << QStringLiteral("almalinux") << QStringLiteral("alma");
    else if (n.contains(QStringLiteral("oracle"))) ids << QStringLiteral("oraclelinux") << QStringLiteral("oracle");
    else if (n.contains(QStringLiteral("garuda"))) ids << QStringLiteral("garuda");
    else if (n.contains(QStringLiteral("mx linux")) || n == QStringLiteral("mx")) ids << QStringLiteral("mx");
    else if (n.contains(QStringLiteral("void"))) ids << QStringLiteral("void");
    else if (n.contains(QStringLiteral("solus"))) ids << QStringLiteral("solus");
    else if (n.contains(QStringLiteral("deepin"))) ids << QStringLiteral("deepin");
    else if (n.contains(QStringLiteral("bazzite"))) ids << QStringLiteral("bazzite");
    else if (n.contains(QStringLiteral("nobara"))) ids << QStringLiteral("nobara");
    else if (n.contains(QStringLiteral("mageia"))) ids << QStringLiteral("mageia");
    else if (n.contains(QStringLiteral("clear linux"))) ids << QStringLiteral("clear-linux");
    else if (n.contains(QStringLiteral("windows"))) ids << QStringLiteral("windows");
    else if (n.contains(QStringLiteral("tos")) || n.contains(QStringLiteral("tech"))) ids << QStringLiteral("tos");

    // Permit any distro to provide an icon named after its normalized UEFI label.
    QString normalized = n;
    normalized.replace(QRegularExpression(QStringLiteral("[^a-z0-9]+")), QStringLiteral("-"));
    while (normalized.startsWith(QLatin1Char('-'))) normalized.remove(0, 1);
    while (normalized.endsWith(QLatin1Char('-'))) normalized.chop(1);
    if (!normalized.isEmpty() && !ids.contains(normalized)) ids << normalized;
    return ids;
}

static QStringList logoFileStems(const QString &id) {
    return {id, id + QStringLiteral("-logo"), id + QStringLiteral("-logo-icon"),
            id + QStringLiteral("-icon")};
}

static QString resolveDistroLogo(const QString &label) {
    const QStringList ids = distroLogoIds(label);
    const QStringList roots = {
        QStringLiteral("/usr/share/techBoot/logos"),
        QStringLiteral("/usr/local/share/techBoot/logos"),
        QStringLiteral("/var/cache/techBoot/logos"),
        QStringLiteral("/usr/share/pixmaps"),
        QStringLiteral("/usr/share/icons/hicolor/scalable/apps"),
        QStringLiteral("/usr/share/icons/hicolor/symbolic/apps"),
        QStringLiteral("/usr/share/icons/hicolor/512x512/apps"),
        QStringLiteral("/usr/share/icons/hicolor/256x256/apps"),
        QStringLiteral("/usr/share/icons/hicolor/128x128/apps"),
        QStringLiteral("/usr/share/icons/hicolor/64x64/apps"),
        QStringLiteral("/usr/share/icons/hicolor/48x48/apps"),
        QStringLiteral("/usr/share/icons/hicolor/32x32/apps")
    };
    // SVGs are loaded only when the host has a Qt image plugin for SVG.
    // No logos are redrawn or approximated when an official asset is absent.
    const QStringList suffixes = {QStringLiteral(".svg"), QStringLiteral(".png"),
        QStringLiteral(".webp"), QStringLiteral(".jpg"), QStringLiteral(".jpeg")};
    for (const QString &id : ids) {
        for (const QString &stem : logoFileStems(id)) {
            for (const QString &root : roots) {
                for (const QString &suffix : suffixes) {
                    const QString path = root + QLatin1Char('/') + stem + suffix;
                    const QFileInfo candidate(path);
                    if (candidate.isFile() && candidate.isReadable()) return path;
                }
            }
        }
    }
    return {};
}


static bool runCommandOk(const QString &program, const QStringList &args,
                         QString *standardOutput = nullptr, int timeoutMs = 10000) {
    QProcess p;
    p.start(program, args);
    if (!p.waitForStarted(3000)) return false;
    if (!p.waitForFinished(timeoutMs)) {
        p.kill();
        p.waitForFinished();
        return false;
    }
    if (standardOutput) *standardOutput = QString::fromLocal8Bit(p.readAllStandardOutput());
    return p.exitStatus() == QProcess::NormalExit && p.exitCode() == 0;
}

static bool deviceIsAlreadyMounted(const QString &device, bool *mounted) {
    const QString findmnt = QStandardPaths::findExecutable(QStringLiteral("findmnt"));
    if (findmnt.isEmpty()) return false;
    QProcess p;
    p.start(findmnt, {QStringLiteral("--noheadings"), QStringLiteral("--source"), device,
                      QStringLiteral("--output"), QStringLiteral("TARGET")});
    if (!p.waitForStarted(3000) || !p.waitForFinished(5000)) {
        p.kill();
        p.waitForFinished();
        return false;
    }
    const QString output = QString::fromLocal8Bit(p.readAllStandardOutput()).trimmed();
    if (p.exitStatus() != QProcess::NormalExit) return false;
    if (p.exitCode() == 0) {
        *mounted = !output.isEmpty();
        return true;
    }
    // findmnt returns 1 when the source has no mountpoint.
    if (p.exitCode() == 1 && output.isEmpty()) {
        *mounted = false;
        return true;
    }
    return false;
}

static QString normalizedId(QString value) {
    value = value.trimmed().toLower();
    value.replace(QRegularExpression(QStringLiteral("[^a-z0-9]+")), QStringLiteral("-"));
    while (value.startsWith(QLatin1Char('-'))) value.remove(0, 1);
    while (value.endsWith(QLatin1Char('-'))) value.chop(1);
    return value;
}

static QString rootSpecFromEsp(const QString &espMount, const QString &entryLabel) {
    QStringList candidates;
    QStringList configFiles;
    const QString loaderDir = espMount + QStringLiteral("/loader/entries");
    QDir loader(loaderDir);
    if (loader.exists()) {
        const auto files = loader.entryInfoList({QStringLiteral("*.conf")}, QDir::Files | QDir::NoSymLinks);
        for (const QFileInfo &fi : files) configFiles << fi.absoluteFilePath();
    }

    const QStringList grubRoots = {
        espMount + QStringLiteral("/EFI"),
        espMount + QStringLiteral("/grub"),
        espMount + QStringLiteral("/grub2")
    };
    for (const QString &root : grubRoots) {
        QDir dir(root);
        if (!dir.exists()) continue;
        QDirIterator it(root, {QStringLiteral("grub.cfg")}, QDir::Files | QDir::NoSymLinks,
                        QDirIterator::Subdirectories);
        while (it.hasNext() && configFiles.size() < 80) configFiles << it.next();
    }

    const QRegularExpression rootToken(
        QStringLiteral(R"((?:^|\s)root=(UUID=[^\s"']+|PARTUUID=[^\s"']+|/dev/[^\s"']+))"),
        QRegularExpression::CaseInsensitiveOption);
    const QString wanted = entryLabel.trimmed();
    for (const QString &path : configFiles) {
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly)) continue;
        if (file.size() > 1024 * 1024) continue;
        const QString content = QString::fromUtf8(file.readAll());
        if (!content.contains(wanted, Qt::CaseInsensitive)) continue;
        auto it = rootToken.globalMatch(content);
        while (it.hasNext()) {
            const QString spec = it.next().captured(1).trimmed();
            if (!candidates.contains(spec)) candidates << spec;
        }
    }
    // A multi-entry GRUB config often contains several roots. Never guess which
    // one belongs to a firmware label when the config cannot disambiguate it.
    return candidates.size() == 1 ? candidates.first() : QString();
}

static QString resolveRootDevice(const QString &rootSpec) {
    QString output;
    if (rootSpec.startsWith(QStringLiteral("UUID="), Qt::CaseInsensitive)) {
        if (runCommandOk(QStringLiteral("blkid"), {QStringLiteral("-U"), rootSpec.mid(5)}, &output))
            return output.trimmed();
    } else if (rootSpec.startsWith(QStringLiteral("PARTUUID="), Qt::CaseInsensitive)) {
        if (runCommandOk(QStringLiteral("blkid"),
                         {QStringLiteral("-t"), rootSpec, QStringLiteral("-o"), QStringLiteral("device")}, &output))
            return output.trimmed().section(QLatin1Char('\n'), 0, 0).trimmed();
    } else if (rootSpec.startsWith(QStringLiteral("/dev/"))) {
        const QFileInfo device(rootSpec);
        if (device.exists() && device.isSymLink()) return device.canonicalFilePath();
        if (device.exists()) return device.absoluteFilePath();
    }
    return {};
}

static bool mountRootReadOnly(const QString &device, const QString &mountPoint) {
    QString fsType;
    if (!runCommandOk(QStringLiteral("blkid"),
                      {QStringLiteral("-s"), QStringLiteral("TYPE"), QStringLiteral("-o"),
                       QStringLiteral("value"), device}, &fsType))
        return false;
    fsType = fsType.trimmed().toLower();
    QString options;
    if (fsType == QStringLiteral("ext2") || fsType == QStringLiteral("ext3") ||
        fsType == QStringLiteral("ext4"))
        options = QStringLiteral("ro,noload,nosuid,nodev,noexec");
    else if (fsType == QStringLiteral("btrfs"))
        options = QStringLiteral("ro,nologreplay,nosuid,nodev,noexec");
    else if (fsType == QStringLiteral("xfs"))
        options = QStringLiteral("ro,norecovery,nosuid,nodev,noexec");
    else if (fsType == QStringLiteral("vfat") || fsType == QStringLiteral("fat") ||
             fsType == QStringLiteral("exfat") || fsType == QStringLiteral("ntfs") ||
             fsType == QStringLiteral("ntfs3") || fsType == QStringLiteral("squashfs"))
        options = QStringLiteral("ro,nosuid,nodev,noexec");
    else
        return false; // Unknown, encrypted, layered, or unsupported filesystems fail closed.

    bool alreadyMounted = false;
    if (!deviceIsAlreadyMounted(device, &alreadyMounted) || alreadyMounted)
        return false; // Do not mount a filesystem that is already mounted elsewhere.

    return runCommandOk(QStringLiteral("mount"),
                        {QStringLiteral("-o"), options, device, mountPoint});
}

static QString osReleaseValue(const QString &contents, const QString &key) {
    const QRegularExpression re(QStringLiteral("^") + QRegularExpression::escape(key) +
                                QStringLiteral("=(.*)$"), QRegularExpression::MultilineOption);
    const auto match = re.match(contents);
    if (!match.hasMatch()) return {};
    QString value = match.captured(1).trimmed();
    if (value.size() >= 2 && ((value.startsWith('"') && value.endsWith('"')) ||
                              (value.startsWith('\'') && value.endsWith('\''))))
        value = value.mid(1, value.size() - 2);
    return value;
}

static QString cacheExternalDistroLogo(const BootEntry &entry) {
    if (entry.espPartUuid.isEmpty()) return {};
    QString espDeviceOutput;
    const QString espPartUuid = entry.espPartUuid;
    if (!runCommandOk(QStringLiteral("blkid"),
                      {QStringLiteral("-t"), QStringLiteral("PARTUUID=") + espPartUuid,
                       QStringLiteral("-o"), QStringLiteral("device")}, &espDeviceOutput))
        return {};
    const QString espDevice = espDeviceOutput.section(QLatin1Char('\n'), 0, 0).trimmed();
    if (espDevice.isEmpty()) return {};

    QTemporaryDir espMount(QStringLiteral("/tmp/techboot-esp-XXXXXX"));
    if (!espMount.isValid()) return {};
    espMount.setAutoRemove(false);
    bool espAlreadyMounted = false;
    if (!deviceIsAlreadyMounted(espDevice, &espAlreadyMounted) || espAlreadyMounted)
        return {};
    if (!runCommandOk(QStringLiteral("mount"),
                      {QStringLiteral("-o"), QStringLiteral("ro,nosuid,nodev,noexec"),
                       espDevice, espMount.path()}))
        return {};

    const QString rootSpec = rootSpecFromEsp(espMount.path(), entry.name);
    const bool espUnmounted = runCommandOk(QStringLiteral("umount"), {espMount.path()});
    if (espUnmounted) QDir().rmdir(espMount.path());
    if (!espUnmounted || rootSpec.isEmpty()) return {};

    const QString rootDevice = resolveRootDevice(rootSpec);
    if (rootDevice.isEmpty()) return {};
    QTemporaryDir rootMount(QStringLiteral("/tmp/techboot-root-XXXXXX"));
    if (!rootMount.isValid()) return {};
    rootMount.setAutoRemove(false);
    if (!mountRootReadOnly(rootDevice, rootMount.path())) return {};

    QString logoPath;
    QString distroId;
    const QString osReleasePath = rootMount.path() + QStringLiteral("/etc/os-release");
    const QString canonicalOsRelease = QFileInfo(osReleasePath).canonicalFilePath();
    const QString canonicalRoot = QFileInfo(rootMount.path()).canonicalFilePath() + QLatin1Char('/');
    QFile osRelease;
    if (!canonicalOsRelease.isEmpty() && canonicalOsRelease.startsWith(canonicalRoot))
        osRelease.setFileName(canonicalOsRelease);
    if (!osRelease.fileName().isEmpty() &&
        osRelease.open(QIODevice::ReadOnly) && osRelease.size() <= 65536) {
        const QString release = QString::fromUtf8(osRelease.readAll());
        distroId = normalizedId(osReleaseValue(release, QStringLiteral("ID")));
        QStringList ids;
        if (!distroId.isEmpty()) ids << distroId;
        const QString logoName = normalizedId(osReleaseValue(release, QStringLiteral("LOGO")));
        if (!logoName.isEmpty() && !ids.contains(logoName)) ids << logoName;
        const QStringList roots = {
            QStringLiteral("/usr/share/techBoot/logos"),
            QStringLiteral("/usr/local/share/techBoot/logos"),
            QStringLiteral("/usr/share/pixmaps"),
            QStringLiteral("/usr/share/icons/hicolor/scalable/apps"),
            QStringLiteral("/usr/share/icons/hicolor/512x512/apps"),
            QStringLiteral("/usr/share/icons/hicolor/256x256/apps"),
            QStringLiteral("/usr/share/icons/hicolor/128x128/apps"),
            QStringLiteral("/usr/share/icons/hicolor/64x64/apps"),
            QStringLiteral("/usr/share/icons/hicolor/48x48/apps"),
            QStringLiteral("/usr/share/icons/hicolor/32x32/apps")
        };
        const QStringList suffixes = {QStringLiteral(".svg"), QStringLiteral(".png"),
                                       QStringLiteral(".webp"), QStringLiteral(".jpg"),
                                       QStringLiteral(".jpeg")};
        for (const QString &id : ids) {
            for (const QString &stem : logoFileStems(id)) {
                for (const QString &root : roots) {
                    for (const QString &suffix : suffixes) {
                        const QString candidatePath = rootMount.path() + root + QLatin1Char('/') + stem + suffix;
                        const QFileInfo candidate(candidatePath);
                        if (!candidate.isFile() || !candidate.isReadable() || candidate.size() > 4 * 1024 * 1024)
                            continue;
                        const QString canonical = candidate.canonicalFilePath();
                        const QString mountPrefix = QFileInfo(rootMount.path()).canonicalFilePath() + QLatin1Char('/');
                        if (!canonical.startsWith(mountPrefix)) continue;
                        logoPath = canonical;
                        break;
                    }
                    if (!logoPath.isEmpty()) break;
                }
                if (!logoPath.isEmpty()) break;
            }
            if (!logoPath.isEmpty()) break;
        }
    }

    QImage decoded;
    if (!logoPath.isEmpty()) {
        QImageReader reader(logoPath);
        const QSize dimensions = reader.size();
        if (dimensions.isValid() && dimensions.width() <= 8192 && dimensions.height() <= 8192) {
            reader.setScaledSize(QSize(128, 128));
            decoded = reader.read();
        }
    }

    const bool rootUnmounted = runCommandOk(QStringLiteral("umount"), {rootMount.path()});
    if (rootUnmounted) QDir().rmdir(rootMount.path());
    if (!rootUnmounted || decoded.isNull() || distroId.isEmpty()) return {};

    const QString cacheDir = QStringLiteral("/var/cache/techBoot/logos");
    if (!QDir().mkpath(cacheDir)) return {};
    const QString cachePath = cacheDir + QLatin1Char('/') + distroId + QStringLiteral(".png");
    QSaveFile cacheFile(cachePath);
    if (!cacheFile.open(QIODevice::WriteOnly) || !decoded.save(&cacheFile, "PNG") || !cacheFile.commit())
        return {};
    const QString entryId = normalizedId(entry.name);
    if (!entryId.isEmpty() && entryId != distroId) {
        QSaveFile entryCache(cacheDir + QLatin1Char('/') + entryId + QStringLiteral(".png"));
        if (entryCache.open(QIODevice::WriteOnly) && decoded.save(&entryCache, "PNG"))
            entryCache.commit();
    }
    return cachePath;
}

class OsMark final : public QWidget {
public:
    explicit OsMark(const BootEntry &entry, QWidget *parent = nullptr)
        : QWidget(parent), m_name(entry.name) {
        setFixedSize(42, 42);
        loadInstalledLogo();
        if (m_logo.isNull() && !entry.espPartUuid.isEmpty()) {
            // Defer read-only inspection of the boot target until after first paint.
            QTimer::singleShot(0, this, [this, entry] {
                const QString discovered = cacheExternalDistroLogo(entry);
                if (!discovered.isEmpty() && m_logo.load(discovered)) update();
            });
        }
    }
protected:
    void paintEvent(QPaintEvent *) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        if (!m_logo.isNull()) {
            const QSize targetSize = size() - QSize(4, 4);
            const QPixmap fitted = m_logo.scaled(targetSize, Qt::KeepAspectRatio,
                                                  Qt::SmoothTransformation);
            const QRect target(QPoint((width() - fitted.width()) / 2,
                                      (height() - fitted.height()) / 2), fitted.size());
            p.drawPixmap(target, fitted);
            return;
        }

        // A neutral placeholder is intentional. Never fabricate a trademark logo.
        p.setPen(QPen(QColor("#777386"), 1));
        p.setBrush(QColor("#25232E"));
        p.drawRoundedRect(QRectF(3, 3, 36, 36), 9, 9);
        p.setPen(QColor("#C4BECE"));
        p.setFont(QFont(QStringLiteral("Inter"), 9, QFont::DemiBold));
        p.drawText(rect(), Qt::AlignCenter, QStringLiteral("OS"));
    }
private:
    QString m_name;
    QPixmap m_logo;

    void loadInstalledLogo() {
        const QStringList ids = distroLogoIds(m_name);
        for (const QString &id : ids) {
            // Prefer a logo explicitly installed by the OS, then the active icon theme.
            const QString path = resolveDistroLogo(id);
            if (!path.isEmpty()) {
                QImageReader reader(path);
                const QSize dimensions = reader.size();
                if (dimensions.isValid() && dimensions.width() <= 8192 &&
                    dimensions.height() <= 8192) {
                    reader.setScaledSize(QSize(128, 128));
                    m_logo = QPixmap::fromImageReader(&reader);
                    if (!m_logo.isNull()) return;
                }
            }
            const QIcon themed = QIcon::fromTheme(id);
            if (!themed.isNull()) {
                m_logo = themed.pixmap(128, 128);
                if (!m_logo.isNull()) return;
            }
        }
    }
};

class EntryWidget final : public QFrame {
public:
    EntryWidget(const BootEntry &entry, QWidget *parent = nullptr) : QFrame(parent), m_entry(entry) {
        setObjectName(QStringLiteral("entryCard"));
        // Let QListWidget own pointer input so clicks select the whole card.
        setAttribute(Qt::WA_TransparentForMouseEvents);
        auto *row = new QHBoxLayout(this); row->setContentsMargins(15, 11, 15, 11); row->setSpacing(14);
        row->addWidget(new OsMark(entry, this));
        auto *texts = new QVBoxLayout; texts->setSpacing(2);
        auto *name = new QLabel(entry.name, this); name->setObjectName(QStringLiteral("entryName"));
        auto *detail = new QLabel(QStringLiteral("UEFI %1%2").arg(entry.number, entry.devicePath.isEmpty() ? QString() : QStringLiteral("  ·  ") + entry.devicePath), this);
        detail->setObjectName(QStringLiteral("entryDetail"));
        texts->addWidget(name); texts->addWidget(detail); row->addLayout(texts, 1);
        auto *launch = new QLabel(QStringLiteral("›"), this); launch->setObjectName(QStringLiteral("launchMark")); row->addWidget(launch);
    }
    BootEntry entry() const { return m_entry; }
    void setSelected(bool selected) {
        setProperty("selected", selected);
        style()->unpolish(this);
        style()->polish(this);
        update();
    }
private: BootEntry m_entry;
};

class TechBoot final : public QWidget {
public:
    explicit TechBoot(bool demoMode = false) : m_demoMode(demoMode) {
        setWindowTitle(QStringLiteral("techBoot"));
        setMinimumSize(900, 650);
        resize(1280, 820);
        setStyleSheet(R"(
            QWidget { background:#101116; color:#F4F2FA; font-family:Inter,"Noto Sans",sans-serif; }
            QLabel { background:transparent; }
            QLabel#brand { font-size:25px; font-weight:700; color:#F7F2FF; }
            QLabel#status { color:#A6A2B2; font-size:13px; }
            QLabel#section { color:#B8B4C7; font-size:13px; font-weight:700; letter-spacing:2px; }
            QFrame#entryCard { background:#1B1B25; border:1px solid #393644; border-radius:17px; }
            QFrame#entryCard:hover { background:#1B1B25; border:1px solid #393644; }
            QFrame#entryCard[selected="true"],
            QFrame#entryCard[selected="true"]:hover { background:#292238; border:2px solid #9875DC; }
            QLabel#entryName { background:transparent; font-size:21px; font-weight:650; }
            QLabel#entryDetail { background:transparent; color:#A29EAF; font-size:13px; }
            QLabel#launchMark { background:transparent; color:#BDA1FF; font-size:34px; font-weight:500; }
            QPushButton { background:#262431; border:1px solid #3B3748; border-radius:12px; padding:14px 22px; color:#EEEAF7; font-size:14px; font-weight:600; }
            QPushButton:hover { background:#342D45; border-color:#9C7BE1; }
            QPushButton#primary { background:#7654B8; border-color:#9673D7; }
            QPushButton#primary:hover { background:#8968C9; }
            QListWidget { border:0; background:transparent; outline:0; }
            QListWidget::item { background:transparent; border:0; padding:5px 0; }
            QScrollBar:vertical { width:8px; background:transparent; margin:4px 0; }
            QScrollBar::handle:vertical { background:#514A60; border-radius:4px; min-height:36px; }
            QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical { height:0; }
            QScrollBar::add-page:vertical,QScrollBar::sub-page:vertical { background:transparent; }
        )");
        auto *root = new QVBoxLayout(this); root->setContentsMargins(52, 38, 52, 34); root->setSpacing(22);
        auto *top = new QHBoxLayout;
        auto *brand = new QLabel(QStringLiteral("◐  techBoot"), this); brand->setObjectName(QStringLiteral("brand"));
        top->addWidget(brand); top->addStretch();
        auto *clock = new QLabel(this); clock->setObjectName(QStringLiteral("status"));
        clock->setText(QDateTime::currentDateTime().toString(QStringLiteral("ddd, d MMM  ·  HH:mm")));
        top->addWidget(clock); root->addLayout(top);
        auto *subtitle = new QLabel(QStringLiteral("Choose an operating system"), this); subtitle->setStyleSheet("font-size:34px;font-weight:700;margin-top:12px;");
        root->addWidget(subtitle);
        auto *section = new QLabel(QStringLiteral("AVAILABLE BOOT ENTRIES"), this); section->setObjectName(QStringLiteral("section")); root->addWidget(section);
        m_list = new QListWidget(this); m_list->setSpacing(10); m_list->setSelectionMode(QAbstractItemView::SingleSelection); m_list->setSelectionBehavior(QAbstractItemView::SelectItems); m_list->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel); m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff); m_list->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff); root->addWidget(m_list, 1);
        m_status = new QLabel(this); m_status->setObjectName(QStringLiteral("status")); m_status->setWordWrap(true); root->addWidget(m_status);
        auto *actions = new QHBoxLayout; actions->setSpacing(12);
        auto *advanced = new QPushButton(QStringLiteral("Advanced startup"), this);
        auto *check = new QPushButton(QStringLiteral("Startup check"), this);
        auto *power = new QPushButton(QStringLiteral("Power  ⏻"), this);
        auto *boot = new QPushButton(QStringLiteral("Boot selected"), this); boot->setObjectName(QStringLiteral("primary")); boot->setEnabled(false);
        auto *refresh = new QPushButton(QStringLiteral("↻"), this); refresh->setToolTip(QStringLiteral("Refresh firmware entries"));
        actions->addWidget(advanced); actions->addWidget(check); actions->addStretch(); actions->addWidget(boot); actions->addWidget(refresh); actions->addWidget(power);
        root->addLayout(actions);
        auto *hint = new QLabel(m_demoMode
            ? QStringLiteral("DEMO MODE  ·  Simulated entries  ·  No firmware or power actions")
            : QStringLiteral("UEFI-first  ·  Existing firmware entries are preserved"), this); hint->setObjectName(QStringLiteral("status")); root->addWidget(hint);
        connect(refresh, &QPushButton::clicked, this, [this, boot]{ refreshEntries(); boot->setEnabled(false); });
        connect(m_list, &QListWidget::currentRowChanged, this, [this, boot](int row) {
            boot->setEnabled(row >= 0);
            for (int i = 0; i < m_list->count(); ++i) {
                auto *card = static_cast<EntryWidget *>(m_list->itemWidget(m_list->item(i)));
                if (card) card->setSelected(i == row);
            }
        });
        connect(boot, &QPushButton::clicked, this, [this]{ if (auto *item = m_list->currentItem()) launch(item); });
        connect(check, &QPushButton::clicked, this, [this]{ startupCheck(); });
        connect(advanced, &QPushButton::clicked, this, [this]{ advancedStartup(); });
        connect(power, &QPushButton::clicked, this, [this]{ powerMenu(); });
        connect(m_list, &QListWidget::itemDoubleClicked, this, [this](QListWidgetItem *item){ launch(item); });
        refreshEntries();
    }
private:
    QListWidget *m_list = nullptr;
    QLabel *m_status = nullptr;
    QVector<BootEntry> m_entries;
    bool m_demoMode = false;
    void refreshEntries() {
        QString d;
        if (m_demoMode) {
            m_entries = {
                {QStringLiteral("0001"), QStringLiteral("tOS — techOperatingSystem"), QStringLiteral("DEMO"), {}, true},
                {QStringLiteral("0002"), QStringLiteral("Fedora Linux"), QStringLiteral("DEMO"), {}, true},
                {QStringLiteral("0003"), QStringLiteral("Windows Boot Manager"), QStringLiteral("DEMO"), {}, true},
                {QStringLiteral("0004"), QStringLiteral("Ubuntu"), QStringLiteral("DEMO"), {}, true},
                {QStringLiteral("0005"), QStringLiteral("UEFI USB Recovery"), QStringLiteral("DEMO"), {}, true}
            };
            d = QStringLiteral("Demo mode: sample boot entries are simulated; no firmware variables are read or changed.");
        } else {
            m_entries = discoverEntries(&d);
        }
        m_list->clear();
        for (const auto &e : m_entries) {
            auto *item = new QListWidgetItem(); item->setSizeHint(QSize(0, 88));
            m_list->addItem(item); m_list->setItemWidget(item, new EntryWidget(e, m_list));
        }
        if (!m_entries.isEmpty()) m_list->setCurrentRow(0);
        m_status->setText(d + QStringLiteral("  ·  Double-tap an entry to boot it."));
    }
    void launch(QListWidgetItem *item) {
        const int i = m_list->row(item); if (i < 0 || i >= m_entries.size()) return;
        bootEntry(m_entries.at(i));
    }
    void bootEntry(const BootEntry &e) {
        if (m_demoMode) {
            QMessageBox::information(this, QStringLiteral("Demo boot"),
                QStringLiteral("This is a simulated launch of %1. No BootNext variable was written and no restart was requested.").arg(e.name));
            return;
        }
        const auto answer = QMessageBox::warning(this, QStringLiteral("Boot %1?").arg(e.name),
            QStringLiteral("The next reboot will select UEFI entry %1 (%2). techBoot will only set BootNext; it will not delete or reorder any firmware entries. Continue?").arg(e.number, e.name),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
        if (answer != QMessageBox::Yes) return;
        QProcess p;
        p.start(QStringLiteral("efibootmgr"), {QStringLiteral("-n"), e.number});
        if (!p.waitForStarted(3000) || !p.waitForFinished(5000) || p.exitStatus() != QProcess::NormalExit || p.exitCode() != 0) {
            QMessageBox::critical(this, QStringLiteral("Boot selection failed"), QStringLiteral("Could not set UEFI BootNext. No reboot was requested.\\n") + QString::fromLocal8Bit(p.readAllStandardError())); return;
        }
        if (!QProcess::startDetached(QStringLiteral("systemctl"), {QStringLiteral("reboot")})) {
            QProcess::startDetached(QStringLiteral("efibootmgr"), {QStringLiteral("-N")});
            QMessageBox::critical(this, QStringLiteral("Restart failed"), QStringLiteral("The restart request failed. techBoot attempted to clear the one-time BootNext selection."));
        }
    }
    void advancedStartup() {
        QDialog dialog(this);
        dialog.setWindowTitle(QStringLiteral("Advanced startup"));
        dialog.setMinimumSize(620, 480);
        dialog.setStyleSheet(styleSheet());
        auto *layout = new QVBoxLayout(&dialog);
        auto *heading = new QLabel(QStringLiteral("Advanced startup"), &dialog);
        heading->setStyleSheet("font-size:25px;font-weight:650;");
        layout->addWidget(heading);
        auto *description = new QLabel(QStringLiteral("Recovery, alternate boot targets and firmware tools"), &dialog);
        description->setObjectName(QStringLiteral("status"));
        layout->addWidget(description);

        auto *recoveryTitle = new QLabel(QStringLiteral("RECOVERY ENVIRONMENTS"), &dialog);
        recoveryTitle->setObjectName(QStringLiteral("section"));
        layout->addWidget(recoveryTitle);
        auto *recoveryList = new QListWidget(&dialog);
        recoveryList->setSpacing(6);
        layout->addWidget(recoveryList, 1);
        QVector<BootEntry> recoveryEntries;
        for (const auto &entry : m_entries) {
            const QString n = entry.name.toLower();
            if (n.contains(QStringLiteral("tre")) || n.contains(QStringLiteral("techrecovery")) ||
                n.contains(QStringLiteral("toserk")) || n.contains(QStringLiteral("erk")) ||
                n.contains(QStringLiteral("recovery"))) {
                recoveryEntries.push_back(entry);
                auto *item = new QListWidgetItem(QStringLiteral("%1   ·   UEFI %2").arg(entry.name, entry.number), recoveryList);
                item->setSizeHint(QSize(0, 54));
            }
        }
        if (recoveryEntries.isEmpty()) {
            auto *empty = new QLabel(QStringLiteral("No registered tRE or tOSERK boot entry was detected. Connect external tOSERK media or install an independently bootable tRE to make it available here."), &dialog);
            empty->setWordWrap(true);
            empty->setStyleSheet("color:#A8A4B5;padding:12px;background:#1A1B24;border:1px solid #34313F;border-radius:10px;");
            layout->addWidget(empty);
        }
        auto *otherTitle = new QLabel(QStringLiteral("OTHER STARTUP TOOLS"), &dialog);
        otherTitle->setObjectName(QStringLiteral("section"));
        layout->addWidget(otherTitle);
        auto *tools = new QHBoxLayout;
        auto *checkButton = new QPushButton(QStringLiteral("Startup check"), &dialog);
        auto *firmwareButton = new QPushButton(QStringLiteral("UEFI firmware settings"), &dialog);
        firmwareButton->setEnabled(!m_demoMode);
        if (m_demoMode) firmwareButton->setToolTip(QStringLiteral("Disabled in safe demo mode."));
        tools->addWidget(checkButton);
        tools->addWidget(firmwareButton);
        tools->addStretch();
        layout->addLayout(tools);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
        auto *bootButton = buttons->addButton(QStringLiteral("Boot selected recovery"), QDialogButtonBox::AcceptRole);
        bootButton->setObjectName(QStringLiteral("primary"));
        bootButton->setEnabled(!recoveryEntries.isEmpty());
        layout->addWidget(buttons);
        connect(recoveryList, &QListWidget::currentRowChanged, bootButton, [bootButton](int row){ bootButton->setEnabled(row >= 0); });
        connect(recoveryList, &QListWidget::itemDoubleClicked, &dialog, [&dialog, &recoveryEntries](QListWidgetItem *item) {
            const int row = item ? item->listWidget()->row(item) : -1;
            if (row >= 0 && row < recoveryEntries.size()) {
                dialog.setProperty("selectedBootNumber", recoveryEntries.at(row).number);
                dialog.accept();
            }
        });
        connect(checkButton, &QPushButton::clicked, &dialog, [this]{ startupCheck(); });
        connect(firmwareButton, &QPushButton::clicked, &dialog, [this, &dialog] {
            const auto answer = QMessageBox::warning(&dialog, QStringLiteral("Restart to firmware settings"),
                QStringLiteral("The computer will restart and ask UEFI firmware to open its setup screen. Continue?"),
                QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
            if (answer != QMessageBox::Yes) return;
            QProcess p;
            p.start(QStringLiteral("systemctl"), {QStringLiteral("reboot"), QStringLiteral("--firmware-setup")});
            if (!p.waitForStarted(3000) || !p.waitForFinished(5000) || p.exitCode() != 0)
                QMessageBox::warning(&dialog, QStringLiteral("Firmware setup unavailable"), QStringLiteral("This system could not schedule a reboot into UEFI firmware settings. The current session remains available."));
        });
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        connect(bootButton, &QPushButton::clicked, &dialog, [&dialog, recoveryList] {
            if (recoveryList->currentRow() >= 0) dialog.accept();
        });
        if (dialog.exec() == QDialog::Accepted) {
            const int row = recoveryList->currentRow();
            if (row >= 0 && row < recoveryEntries.size()) bootEntry(recoveryEntries.at(row));
        }
    }
    void startupCheck() {
        QString d; const auto entries = discoverEntries(&d);
        const QString firmware = runCommand(QStringLiteral("efibootmgr"), {QStringLiteral("-v")});
        const QString state = runCommand(QStringLiteral("bootctl"), {QStringLiteral("status"), QStringLiteral("--no-pager")});
        QString report = QStringLiteral("READ-ONLY STARTUP CHECK\n\n%1\n\nDetected UEFI entries: %2\n\n").arg(d).arg(entries.size());
        report += firmware.isEmpty() ? QStringLiteral("efibootmgr: unavailable or permission denied\n") : QStringLiteral("efibootmgr: readable\n");
        report += state.isEmpty() ? QStringLiteral("systemd-boot status: unavailable (not necessarily an error)\n") : QStringLiteral("systemd-boot status:\n") + state;
        report += QStringLiteral("\nNo firmware variables, boot files, partitions, or other operating systems were modified.");
        QMessageBox::information(this, QStringLiteral("Startup check"), report);
    }
    void powerMenu() {
        if (m_demoMode) {
            QMessageBox::information(this, QStringLiteral("Demo power menu"),
                QStringLiteral("Power actions are disabled in demo mode."));
            return;
        }
        // Power is intentionally limited to the two actions in the tBoard mockup.
        // Firmware setup and recovery tools live under Advanced startup.
        QMessageBox box(QMessageBox::Question, QStringLiteral("Power"), QStringLiteral("Restart or shut down this computer?"), QMessageBox::NoButton, this);
        auto *restart = box.addButton(QStringLiteral("Restart"), QMessageBox::AcceptRole);
        auto *shutdown = box.addButton(QStringLiteral("Shut down"), QMessageBox::DestructiveRole);
        box.addButton(QStringLiteral("Cancel"), QMessageBox::RejectRole);
        box.exec();
        if (box.clickedButton() == restart) QProcess::startDetached(QStringLiteral("systemctl"), {QStringLiteral("reboot")});
        if (box.clickedButton() == shutdown) QProcess::startDetached(QStringLiteral("systemctl"), {QStringLiteral("poweroff")});
    }
};

int main(int argc, char **argv) {
    bool demoMode = false;
    for (int i = 1; i < argc; ++i)
        if (QString::fromLocal8Bit(argv[i]) == QStringLiteral("--demo"))
            demoMode = true;
    QApplication app(argc, argv);
    TechBoot window(demoMode);
    // Keep the Linux preview windowed, but use the available desktop area
    // instead of the old fixed 900x680 prototype dimensions.
    if (QScreen *screen = app.primaryScreen()) {
        const QRect area = screen->availableGeometry();
        const int width = qMin(area.width(), qMax(1100, qRound(area.width() * 0.94)));
        const int height = qMin(area.height(), qMax(720, qRound(area.height() * 0.92)));
        window.resize(width, height);
        window.move(area.center() - QPoint(width / 2, height / 2));
    }
    window.show();
    return app.exec();
}
