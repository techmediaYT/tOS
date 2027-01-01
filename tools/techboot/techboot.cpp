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
#include <algorithm>

struct BootEntry {
    QString number;
    QString name;
    QString devicePath;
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

class OsMark final : public QWidget {
public:
    explicit OsMark(QString name, QWidget *parent = nullptr) : QWidget(parent), m_name(std::move(name)) {
        setFixedSize(42, 42);
    }
protected:
    void paintEvent(QPaintEvent *) override {
        QPainter p(this); p.setRenderHint(QPainter::Antialiasing);
        const QString n = m_name.toLower();
        if (n.contains("windows")) {
            p.setPen(Qt::NoPen);
            p.setBrush(QColor("#00A4EF"));
            p.drawRect(5, 6, 14, 14); p.drawRect(22, 4, 15, 15);
            p.drawRect(5, 23, 14, 14); p.drawRect(22, 22, 15, 15);
        } else if (n.contains("fedora")) {
            p.setPen(QPen(QColor("#51A2DA"), 3)); p.setBrush(Qt::NoBrush);
            p.drawEllipse(4, 4, 34, 34);
            p.setPen(QPen(QColor("#51A2DA"), 5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            QPainterPath f; f.moveTo(25, 12); f.lineTo(17, 12); f.quadTo(13, 12, 13, 17); f.lineTo(13, 31); f.moveTo(13, 22); f.lineTo(24, 22);
            p.drawPath(f);
        } else if (n.contains("tos") || n.contains("tech")) {
            p.setPen(Qt::NoPen); p.setBrush(QColor("#B99BFF")); p.drawEllipse(4, 4, 34, 34);
            p.setBrush(QColor("#171522")); p.drawEllipse(15, 0, 29, 29);
            p.setBrush(QColor("#E9DFFF")); p.drawEllipse(11, 30, 3, 3); p.drawEllipse(29, 8, 2, 2);
        } else {
            p.setPen(QPen(QColor("#B8C0CC"), 2)); p.setBrush(QColor("#303744")); p.drawRoundedRect(4, 4, 34, 34, 9, 9);
            p.setPen(QColor("#E8EDF5")); p.setFont(QFont(QStringLiteral("Inter"), 17, QFont::DemiBold));
            p.drawText(rect(), Qt::AlignCenter, QStringLiteral("?"));
        }
    }
private:
    QString m_name;
};

class EntryWidget final : public QFrame {
public:
    EntryWidget(const BootEntry &entry, QWidget *parent = nullptr) : QFrame(parent), m_entry(entry) {
        setObjectName(QStringLiteral("entryCard"));
        auto *row = new QHBoxLayout(this); row->setContentsMargins(15, 11, 15, 11); row->setSpacing(14);
        row->addWidget(new OsMark(entry.name, this));
        auto *texts = new QVBoxLayout; texts->setSpacing(2);
        auto *name = new QLabel(entry.name, this); name->setObjectName(QStringLiteral("entryName"));
        auto *detail = new QLabel(QStringLiteral("UEFI %1%2").arg(entry.number, entry.devicePath.isEmpty() ? QString() : QStringLiteral("  ·  ") + entry.devicePath), this);
        detail->setObjectName(QStringLiteral("entryDetail"));
        texts->addWidget(name); texts->addWidget(detail); row->addLayout(texts, 1);
        auto *launch = new QLabel(QStringLiteral("›"), this); launch->setObjectName(QStringLiteral("launchMark")); row->addWidget(launch);
    }
    BootEntry entry() const { return m_entry; }
private: BootEntry m_entry;
};

class TechBoot final : public QWidget {
public:
    TechBoot() {
        setWindowTitle(QStringLiteral("techBoot"));
        setMinimumSize(760, 560);
        resize(900, 680);
        setStyleSheet(R"(
            QWidget { background:#101116; color:#F4F2FA; font-family:Inter,"Noto Sans",sans-serif; }
            QLabel#brand { font-size:22px; font-weight:700; color:#F7F2FF; }
            QLabel#status { color:#9B9AA8; font-size:12px; }
            QLabel#section { color:#B8B4C7; font-size:12px; font-weight:700; letter-spacing:2px; }
            QFrame#entryCard { background:#1A1B24; border:1px solid #34313F; border-radius:13px; }
            QFrame#entryCard:hover { background:#242131; border:1px solid #9875DC; }
            QLabel#entryName { font-size:17px; font-weight:600; }
            QLabel#entryDetail { color:#9895A5; font-size:11px; }
            QLabel#launchMark { color:#BDA1FF; font-size:30px; }
            QPushButton { background:#262431; border:1px solid #3B3748; border-radius:10px; padding:11px 16px; color:#EEEAF7; font-weight:600; }
            QPushButton:hover { background:#342D45; border-color:#9C7BE1; }
            QPushButton#primary { background:#7654B8; border-color:#9673D7; }
            QPushButton#primary:hover { background:#8968C9; }
            QListWidget { border:0; background:transparent; outline:0; }
            QListWidget::item { border:0; padding:4px 0; }
        )");
        auto *root = new QVBoxLayout(this); root->setContentsMargins(34, 26, 34, 24); root->setSpacing(16);
        auto *top = new QHBoxLayout;
        auto *brand = new QLabel(QStringLiteral("◐  techBoot"), this); brand->setObjectName(QStringLiteral("brand"));
        top->addWidget(brand); top->addStretch();
        auto *clock = new QLabel(this); clock->setObjectName(QStringLiteral("status"));
        clock->setText(QDateTime::currentDateTime().toString(QStringLiteral("ddd, d MMM  ·  HH:mm")));
        top->addWidget(clock); root->addLayout(top);
        auto *subtitle = new QLabel(QStringLiteral("Choose an operating system"), this); subtitle->setStyleSheet("font-size:27px;font-weight:650;margin-top:8px;");
        root->addWidget(subtitle);
        auto *section = new QLabel(QStringLiteral("AVAILABLE BOOT ENTRIES"), this); section->setObjectName(QStringLiteral("section")); root->addWidget(section);
        m_list = new QListWidget(this); m_list->setSpacing(7); m_list->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel); root->addWidget(m_list, 1);
        m_status = new QLabel(this); m_status->setObjectName(QStringLiteral("status")); m_status->setWordWrap(true); root->addWidget(m_status);
        auto *actions = new QHBoxLayout; actions->setSpacing(9);
        auto *advanced = new QPushButton(QStringLiteral("Advanced startup"), this);
        auto *check = new QPushButton(QStringLiteral("Startup check"), this);
        auto *power = new QPushButton(QStringLiteral("Power  ⏻"), this);
        auto *refresh = new QPushButton(QStringLiteral("↻"), this); refresh->setToolTip(QStringLiteral("Refresh firmware entries"));
        actions->addWidget(advanced); actions->addWidget(check); actions->addStretch(); actions->addWidget(refresh); actions->addWidget(power);
        root->addLayout(actions);
        auto *hint = new QLabel(QStringLiteral("UEFI-first  ·  Existing firmware entries are preserved"), this); hint->setObjectName(QStringLiteral("status")); root->addWidget(hint);
        connect(refresh, &QPushButton::clicked, this, [this]{ refreshEntries(); });
        connect(check, &QPushButton::clicked, this, [this]{ startupCheck(); });
        connect(advanced, &QPushButton::clicked, this, [this]{ QMessageBox::information(this, QStringLiteral("Advanced startup"), QStringLiteral("Recovery entries will appear here when an independently bootable tRE or external tOSERK environment is detected. No recovery environment is currently registered by this prototype.")); });
        connect(power, &QPushButton::clicked, this, [this]{ powerMenu(); });
        connect(m_list, &QListWidget::itemDoubleClicked, this, [this](QListWidgetItem *item){ launch(item); });
        refreshEntries();
    }
private:
    QListWidget *m_list = nullptr;
    QLabel *m_status = nullptr;
    QVector<BootEntry> m_entries;
    void refreshEntries() {
        QString d; m_entries = discoverEntries(&d); m_list->clear();
        for (const auto &e : m_entries) {
            auto *item = new QListWidgetItem(); item->setSizeHint(QSize(0, 68));
            m_list->addItem(item); m_list->setItemWidget(item, new EntryWidget(e, m_list));
        }
        m_status->setText(d + QStringLiteral("  ·  Double-tap an entry to boot it."));
    }
    void launch(QListWidgetItem *item) {
        const int i = m_list->row(item); if (i < 0 || i >= m_entries.size()) return;
        const auto e = m_entries.at(i);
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
        QMessageBox box(QMessageBox::Question, QStringLiteral("Power"), QStringLiteral("Choose a power action."), QMessageBox::NoButton, this);
        auto *restart = box.addButton(QStringLiteral("Restart"), QMessageBox::AcceptRole);
        auto *shutdown = box.addButton(QStringLiteral("Shut down"), QMessageBox::DestructiveRole);
        box.addButton(QMessageBox::Cancel);
        box.exec();
        if (box.clickedButton() == restart) QProcess::startDetached(QStringLiteral("systemctl"), {QStringLiteral("reboot")});
        if (box.clickedButton() == shutdown) QProcess::startDetached(QStringLiteral("systemctl"), {QStringLiteral("poweroff")});
    }
};

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    TechBoot window; window.show();
    return app.exec();
}
