#include <QApplication>
#include <QComboBox>
#include <QCheckBox>
#include <QDateTime>
#include <QFileDialog>
#include <QFrame>
#include <QGraphicsBlurEffect>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QPixmap>
#include <QLabel>
#include <QMainWindow>
#include <QMessageBox>
#include <QInputDialog>
#include <QLineEdit>
#include <pwd.h>
#include <unistd.h>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QScrollArea>
#include <QStandardPaths>
#include <QTableWidget>
#include <QTextEdit>
#include <QVBoxLayout>
#include <QHeaderView>
#include <QDir>
#include <QFileInfo>
#include <QFile>
#include <QPainter>
#include <QLinearGradient>
#include <QRadialGradient>
#include <QColor>
#include <QTextCursor>
#include <QAbstractItemView>
#include <QTimer>
#include <QRegularExpression>
#include <QPainterPath>
#include <QResizeEvent>
#ifdef TECHBRUTE_HAS_TECHBLUR
#include "TechBruteBlur.h"
#endif

class TechBruteWindow final : public QMainWindow {
    Q_OBJECT
public:
    TechBruteWindow() {
        setWindowTitle("techBrute");
        setAttribute(Qt::WA_TranslucentBackground);
        setWindowOpacity(0.70);
        resize(1240, 820);
        setMinimumSize(900, 620);
        setStyleSheet(R"(
            QMainWindow { background: transparent; }
            QWidget#rootSurface { background: rgba(16,13,28,178); border: 1px solid rgba(205,180,255,42); border-radius: 24px; }
            QWidget { color: #f4f0ff; font-family: Inter, "Noto Sans", sans-serif; font-size: 13px; }
            QFrame#glass { background: rgba(36, 27, 57, 218); border: 1px solid rgba(205,180,255,42); border-radius: 18px; }
            QFrame#soft { background: rgba(255,255,255,12); border: 1px solid rgba(255,255,255,20); border-radius: 13px; }
            QLabel#muted { color: #b7accd; }
            QLabel#hero { font-size: 29px; font-weight: 700; }
            QLabel#section { font-size: 17px; font-weight: 650; }
            QPushButton { background: rgba(255,255,255,13); border: 1px solid rgba(220,205,255,42); border-radius: 10px; padding: 10px 15px; }
            QPushButton:hover { background: rgba(160,115,255,45); border-color: #b99aff; }
            QPushButton:disabled { color: #81798f; background: rgba(255,255,255,6); }
            QPushButton#primary { background: #8154d9; border: 1px solid #a987ff; font-weight: 650; }
            QPushButton#primary:hover { background: #9568ee; }
            QComboBox, QLineEdit { background: rgba(12,9,23,180); border: 1px solid rgba(210,190,255,50); border-radius: 9px; padding: 9px; }
            QTableWidget { background: rgba(12,9,23,110); alternate-background-color: rgba(255,255,255,5); border: 0; gridline-color: rgba(255,255,255,15); border-radius: 10px; }
            QHeaderView::section { background: rgba(130,90,205,70); color: #eee5ff; padding: 9px; border: 0; }
            QTextEdit { background: rgba(10,8,18,150); border: 1px solid rgba(255,255,255,20); border-radius: 10px; padding: 8px; selection-background-color: #8154d9; }
            QProgressBar { background: rgba(255,255,255,12); border: 0; border-radius: 6px; height: 9px; text-align: center; }
            QProgressBar::chunk { background: #a77bff; border-radius: 6px; }
        )");

        auto *root = new QWidget;
        root->setObjectName("rootSurface");
        root->setAttribute(Qt::WA_TranslucentBackground);
        auto *layers = new QGridLayout(root);
        layers->setContentsMargins(0,0,0,0);
        auto *backdrop = new QLabel(root);
        QPixmap ambient(1500,1000);
        ambient.fill(QColor("#100d1c"));
        QPainter painter(&ambient);
        QRadialGradient violet(QPointF(1120,180),650);
        violet.setColorAt(0.0,QColor(100,58,170,210));
        violet.setColorAt(1.0,QColor(32,20,52,0));
        painter.fillRect(ambient.rect(),violet);
        QRadialGradient blue(QPointF(260,820),620);
        blue.setColorAt(0.0,QColor(42,72,125,155));
        blue.setColorAt(1.0,QColor(16,13,28,0));
        painter.fillRect(ambient.rect(),blue);
        painter.end();
        backdrop->setPixmap(ambient);
        backdrop->setScaledContents(true);
        layers->addWidget(backdrop,0,0);
        auto *content = new QWidget;
        content->setAttribute(Qt::WA_TranslucentBackground);
        auto *outer = new QHBoxLayout(content);
        outer->setContentsMargins(18,18,18,18);
        outer->setSpacing(14);
        layers->addWidget(content,0,0);

        auto *nav = new QFrame;
        nav->setObjectName("glass");
        nav->setFixedWidth(205);
        auto *navLayout = new QVBoxLayout(nav);
        navLayout->setContentsMargins(17,20,17,18);
        auto *brand = new QLabel("techBrute");
        brand->setStyleSheet("font-size:22px;font-weight:750;color:#d9c6ff;");
        navLayout->addWidget(brand);
        auto *tag = new QLabel("DATA RECOVERY");
        tag->setObjectName("muted");
        tag->setStyleSheet("font-size:10px;letter-spacing:2px;");
        navLayout->addWidget(tag);
        navLayout->addSpacing(30);
        addNav(navLayout, "Overview", true);
        addNav(navLayout, "Device diagnostics");
        addNav(navLayout, "Recovery sessions");
        addNav(navLayout, "Reports & logs");
        navLayout->addStretch();
        auto *version = new QLabel("tOS recovery suite\nRead-only source workflow");
        version->setObjectName("muted");
        version->setWordWrap(true);
        navLayout->addWidget(version);

        auto *mainCol = new QVBoxLayout;
        mainCol->setSpacing(14);
        auto *top = new QHBoxLayout;
        auto *titleCol = new QVBoxLayout;
        auto *eyebrow = new QLabel("STORAGE RECOVERY");
        eyebrow->setObjectName("muted");
        eyebrow->setStyleSheet("letter-spacing:2px;font-size:10px;");
        auto *title = new QLabel("Recovery workspace");
        title->setObjectName("hero");
        titleCol->addWidget(eyebrow);
        titleCol->addWidget(title);
        top->addLayout(titleCol);
        top->addStretch();
        status_ = new QLabel("●  Ready");
        status_->setStyleSheet("color:#a8e5c1;font-weight:650;padding:9px 13px;background:rgba(85,190,130,25);border-radius:12px;");
        top->addWidget(status_);
        mainCol->addLayout(top);

        auto *summary = new QHBoxLayout;
        summary->addWidget(metric("Detection", "Automatic", "USB · SATA · NVMe inventory"));
        summary->addWidget(metric("Source protection", "Enabled", "No source writes or repair"));
        summary->addWidget(metric("Recovery engine", "GNU ddrescue", "Persistent mapfile imaging"));
        mainCol->addLayout(summary);

        auto *deviceCard = new QFrame;
        deviceCard->setObjectName("glass");
        auto *deviceLayout = new QVBoxLayout(deviceCard);
        deviceLayout->setContentsMargins(18,16,18,18);
        auto *deviceHead = new QHBoxLayout;
        auto *deviceTitle = new QLabel("Detected storage devices");
        deviceTitle->setObjectName("section");
        deviceHead->addWidget(deviceTitle);
        deviceHead->addStretch();
        auto *refresh = new QPushButton("Refresh detection");
        connect(refresh, &QPushButton::clicked, this, &TechBruteWindow::refreshDevices);
        deviceHead->addWidget(refresh);
        deviceLayout->addLayout(deviceHead);
        auto *hint = new QLabel("Select a physical source drive to inspect its identity and begin a protected recovery session.");
        hint->setObjectName("muted");
        deviceLayout->addWidget(hint);
        devices_ = new QTableWidget(0,5);
        devices_->setHorizontalHeaderLabels({"Device","Capacity","Model / vendor","Transport","Mountpoints"});
        devices_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        devices_->verticalHeader()->hide();
        devices_->setSelectionBehavior(QAbstractItemView::SelectRows);
        devices_->setSelectionMode(QAbstractItemView::SingleSelection);
        devices_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        devices_->setAlternatingRowColors(true);
        devices_->setMinimumHeight(190);
        deviceLayout->addWidget(devices_);
        mainCol->addWidget(deviceCard, 3);

        auto *bottom = new QHBoxLayout;
        auto *actionCard = new QFrame;
        actionCard->setObjectName("glass");
        actionCard->setMinimumWidth(330);
        auto *actionLayout = new QVBoxLayout(actionCard);
        actionLayout->setContentsMargins(18,16,18,18);
        auto *actionTitle = new QLabel("Start a recovery");
        actionTitle->setObjectName("section");
        actionLayout->addWidget(actionTitle);
        actionLayout->addWidget(new QLabel("Recovery destination root"));
        auto *destRow = new QHBoxLayout;
        destination_ = new QComboBox;
        destination_->setEditable(true);
        destination_->addItem("/recovery");
        destination_->setMinimumWidth(170);
        auto *browse = new QPushButton("Browse");
        connect(browse, &QPushButton::clicked, this, [this] {
            const QString dir = QFileDialog::getExistingDirectory(this, "Choose recovery destination", destination_->currentText());
            if (!dir.isEmpty()) destination_->setCurrentText(dir);
        });
        destRow->addWidget(destination_,1);
        destRow->addWidget(browse);
        actionLayout->addLayout(destRow);
        auto *warning = new QLabel("The recovery destination must be on a different physical disk, have enough free space, and pass destination-health checks. It will not be formatted.");
        warning->setWordWrap(true);
        warning->setObjectName("muted");
        actionLayout->addWidget(warning);
        auto *autoDisconnect = new QCheckBox("Allow automatic USB port power-off after verified sanitize completion");
        autoDisconnect->setChecked(false);
        autoDisconnect->setToolTip("Unchecked by default. Only techPortBroker may request power-off, and only after the controller reports sanitize complete.");
        actionLayout->addWidget(autoDisconnect);
        auto *sanitize = new QPushButton("Sanitize selected drive…");
        connect(sanitize, &QPushButton::clicked, this, [this, autoDisconnect] { startSanitize(autoDisconnect->isChecked()); });
        actionLayout->addWidget(sanitize);
        auto *recover = new QPushButton("Create image & recover");
        recover->setObjectName("primary");
        connect(recover, &QPushButton::clicked, this, &TechBruteWindow::startRecovery);
        actionLayout->addWidget(recover);
        auto *deviceState = new QPushButton("Check selected device status");
        connect(deviceState, &QPushButton::clicked, this, &TechBruteWindow::checkDeviceState);
        actionLayout->addWidget(deviceState);
        auto *scan = new QPushButton("Run detailed diagnostics");
        connect(scan, &QPushButton::clicked, this, &TechBruteWindow::runDiagnostics);
        actionLayout->addWidget(scan);
        auto *map = new QPushButton("Analyze image partitions");
        connect(map, &QPushButton::clicked, this, &TechBruteWindow::analyzeImage);
        actionLayout->addWidget(map);
        auto *status = new QPushButton("Check saved session status");
        connect(status, &QPushButton::clicked, this, &TechBruteWindow::checkSession);
        actionLayout->addWidget(status);
        actionLayout->addStretch();
        progress_ = new QProgressBar;
        progress_->setRange(0,0);
        progress_->hide();
        actionLayout->addWidget(progress_);
        bottom->addWidget(actionCard, 1);

        auto *logCard = new QFrame;
        logCard->setObjectName("glass");
        auto *logLayout = new QVBoxLayout(logCard);
        logLayout->setContentsMargins(18,16,18,18);
        auto *logHead = new QHBoxLayout;
        auto *logTitle = new QLabel("Activity & diagnostics");
        logTitle->setObjectName("section");
        logHead->addWidget(logTitle);
        logHead->addStretch();
        auto *clear = new QPushButton("Clear");
        connect(clear, &QPushButton::clicked, this, [this]{ log_->clear(); });
        logHead->addWidget(clear);
        logLayout->addLayout(logHead);
        log_ = new QTextEdit;
        log_->setReadOnly(true);
        log_->setPlaceholderText("Device detection, diagnostic output and recovery progress will appear here.");
        log_->setMinimumHeight(180);
        logLayout->addWidget(log_);
        bottom->addWidget(logCard, 2);
        mainCol->addLayout(bottom, 2);

        outer->addWidget(nav);
        outer->addLayout(mainCol,1);
        setCentralWidget(root);
        refreshDevices();
    }

protected:
    void resizeEvent(QResizeEvent *event) override {
        QMainWindow::resizeEvent(event);
        QPainterPath path;
        path.addRoundedRect(rect(), 24.0, 24.0);
        setMask(QRegion(path.toFillPolygon().toPolygon()));
    }

private:
    QTableWidget *devices_{};
    QComboBox *destination_{};
    QTextEdit *log_{};
    QLabel *status_{};
    QProgressBar *progress_{};
    QProcess *active_{};
    QString activeMode_;
    bool retryPrompted_ = false;
    bool sanitizeIdentityPrompted_ = false;
    bool sanitizePhrasePrompted_ = false;
    QString lastImagePath_;

    void addNav(QVBoxLayout *layout, const QString &name, bool selected=false) {
        auto *b = new QPushButton(name);
        b->setCursor(Qt::PointingHandCursor);
        b->setStyleSheet(selected ? "text-align:left;background:rgba(150,105,245,65);border:1px solid rgba(205,175,255,90);" : "text-align:left;background:transparent;border-color:transparent;");
        layout->addWidget(b);
        connect(b, &QPushButton::clicked, this, [this,name] {
            if (name != "Overview") QMessageBox::information(this, name, "This workspace section is being connected to the shared techBrute session/report engine.");
        });
    }
    QWidget *metric(const QString &name, const QString &value, const QString &detail) {
        auto *card = new QFrame;
        card->setObjectName("soft");
        auto *l = new QVBoxLayout(card);
        l->setContentsMargins(15,12,15,12);
        auto *n = new QLabel(name); n->setObjectName("muted");
        auto *v = new QLabel(value); v->setStyleSheet("font-size:18px;font-weight:700;color:#e3d4ff;");
        auto *d = new QLabel(detail); d->setObjectName("muted");
        l->addWidget(n); l->addWidget(v); l->addWidget(d);
        return card;
    }
    QString executable() const {
        const QString beside = QCoreApplication::applicationDirPath() + "/techbrute";
        if (QFileInfo::exists(beside)) return beside;
        return QStandardPaths::findExecutable("techbrute");
    }
    void append(const QString &s) {
        log_->moveCursor(QTextCursor::End);
        log_->insertPlainText(s);
        log_->moveCursor(QTextCursor::End);
    }
    QString selectedDevice() const {
        const auto rows = devices_->selectionModel()->selectedRows();
        if (rows.isEmpty()) return {};
        return devices_->item(rows.first().row(),0)->text();
    }
    void setBusy(bool busy, const QString &message) {
        status_->setText(busy ? "●  Working" : "●  Ready");
        status_->setStyleSheet(busy ? "color:#f6d79a;font-weight:650;padding:9px 13px;background:rgba(225,165,65,25);border-radius:12px;" :
                                        "color:#a8e5c1;font-weight:650;padding:9px 13px;background:rgba(85,190,130,25);border-radius:12px;");
        progress_->setVisible(busy);
    }
    void runCommand(const QStringList &args, const QString &mode, QByteArray initialInput = {}) {
        if (active_) { QMessageBox::warning(this,"Operation in progress","Wait for the current techBrute operation to finish."); return; }
        const QString exe = executable();
        if (exe.isEmpty()) { QMessageBox::critical(this,"techBrute engine missing","Install the techbrute CLI beside this GUI or in PATH. The GUI intentionally uses the same native recovery engine."); return; }
        active_ = new QProcess(this);
        activeMode_ = mode;
        retryPrompted_ = false;
        sanitizeIdentityPrompted_ = false;
        sanitizePhrasePrompted_ = false;
        active_->setProgram(exe);
        active_->setArguments(args);
        active_->setProcessChannelMode(QProcess::MergedChannels);
        connect(active_, &QProcess::readyRead, this, [this] {
            const QString out = QString::fromLocal8Bit(active_->readAll());
            append(out);
            if (activeMode_ == "sanitize" && !sanitizeIdentityPrompted_ && out.contains("First confirmation")) {
                sanitizeIdentityPrompted_ = true;
                QRegularExpression re("type exactly (SANITIZE [^\\r\\n]+)");
                auto match = re.match(out);
                const QString required = match.hasMatch() ? match.captured(1) : QString();
                bool ok = false;
                const QString answer = QInputDialog::getText(this, "Confirm target identity", "Type exactly: " + required, QLineEdit::Normal, {}, &ok);
                if (active_) active_->write((ok ? answer : QString()).toUtf8() + "\n");
            }
            if (activeMode_ == "sanitize" && !sanitizePhrasePrompted_ && out.contains("Final confirmation")) {
                sanitizePhrasePrompted_ = true;
                const QString required = "I understand this will permanently erase all data on this drive";
                bool ok = false;
                const QString answer = QInputDialog::getText(this, "Final sanitize confirmation", "Type exactly: " + required, QLineEdit::Normal, {}, &ok);
                if (active_) active_->write((ok ? answer : QString()).toUtf8() + "\n");
            }
            if (out.contains("ELECTRICAL FAULT") || out.contains("USB POWER INTEGRITY FAULT") ||
                out.contains("POWER TELEMETRY UNAVAILABLE")) {
                status_->setText("●  Electrical safety fault — techPowerDetector");
                status_->setStyleSheet("color:#ffaaaa;font-weight:650;padding:9px 13px;background:rgba(220,65,65,35);border-radius:12px;");
            } else if (out.contains("DEVICE DISCONNECTED") || out.contains("STORAGE UNAVAILABLE") ||
                out.contains("DEVICE IDENTITY CHANGED") || out.contains("DEVICE IDENTITY UNVERIFIED")) {
                status_->setText("●  Device failure / identity warning");
                status_->setStyleSheet("color:#ffaaaa;font-weight:650;padding:9px 13px;background:rgba(220,65,65,35);border-radius:12px;");
            } else if (out.contains("DEVICE NOT RESPONDING")) {
                status_->setText("●  Device not responding");
                status_->setStyleSheet("color:#ffaaaa;font-weight:650;padding:9px 13px;background:rgba(220,65,65,35);border-radius:12px;");
            } else if (out.contains("DEVICE DETECTED — STORAGE RESPONDING")) {
                status_->setText("●  Device responding");
                status_->setStyleSheet("color:#a8e5c1;font-weight:650;padding:9px 13px;background:rgba(85,190,130,25);border-radius:12px;");
            }
            if (activeMode_ == "recovery" && !retryPrompted_ && out.contains("Type RETRY to continue")) {
                retryPrompted_ = true;
                QTimer::singleShot(0, this, [this] {
                    const auto answer = QMessageBox::question(this,"Retry failing sectors?",
                        "The initial imaging pass has completed. A retry pass can stress failing media.\n\nPreserve the current image and mapfile, or attempt up to three retry passes?",
                        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
                    if (active_) active_->write(answer == QMessageBox::Yes ? "RETRY\n" : "SKIP\n");
                });
            }
        });
        connect(active_, qOverload<int,QProcess::ExitStatus>(&QProcess::finished), this, [this](int code,QProcess::ExitStatus) {
            append(QString("\n[techBrute exited with status %1]\n").arg(code));
            const QString observedDeviceStatus = status_->text();
            const QString observedDeviceStyle = status_->styleSheet();
            setBusy(false, {});
            if (activeMode_ == "device-state" && observedDeviceStatus != "●  Working") {
                status_->setText(observedDeviceStatus);
                status_->setStyleSheet(observedDeviceStyle);
            }
            if (activeMode_ == "recovery" && code != 0) {
                status_->setText("●  Recovery stopped — session preserved");
                status_->setStyleSheet("color:#ffaaaa;font-weight:650;padding:9px 13px;background:rgba(220,65,65,35);border-radius:12px;");
            }
            active_->deleteLater();
            active_ = nullptr;
            if (activeMode_ == "recovery") QMessageBox::information(this, code==0?"Recovery workflow finished":"Recovery workflow stopped",
                code==0 ? "techBrute finished the requested workflow. Keep the image and .map file together." :
                          "The operation stopped or reported an error. Preserve the image and .map file; do not delete the session.");
            if (activeMode_ == "diagnostics") refreshDevices();
            if (activeMode_ == "status" && !lastImagePath_.isEmpty()) {
                QFile events(lastImagePath_ + ".events.log");
                if (events.open(QIODevice::ReadOnly | QIODevice::Text)) {
                    const QString history = QString::fromUtf8(events.readAll());
                    append("\n[USB / electrical monitoring event history]\n" + history);
                }
            }
        });
        connect(active_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError) {
            append("\n[Could not start techBrute process]\n");
            setBusy(false, {});
            if (active_) { active_->deleteLater(); active_=nullptr; }
        });
        setBusy(true, {});
        active_->start();
        if (mode == "recovery") {
            connect(active_, &QProcess::started, this, [this, initialInput] {
                if (!initialInput.isEmpty()) active_->write(initialInput);
                active_->write("RECOVER\n");
            });
        }
    }

private slots:
    void refreshDevices() {
        const QString exe = executable();
        if (exe.isEmpty()) { append("techbrute engine not found in PATH.\n"); return; }
        QProcess p;
        p.start(exe, {"inventory"});
        if (!p.waitForStarted(2000) || !p.waitForFinished(10000)) {
            append("Device inventory timed out or could not start.\n");
            return;
        }
        const QString output = QString::fromLocal8Bit(p.readAllStandardOutput());
        devices_->setRowCount(0);
        const auto lines = output.split('\n', Qt::SkipEmptyParts);
        for (qsizetype i=1;i<lines.size();++i) {
            const auto fields = lines[i].split('\t');
            if (fields.size() < 9 || fields[1] != "disk") continue;
            const int row = devices_->rowCount();
            devices_->insertRow(row);
            const QStringList values{fields[0],fields[2],fields[3].trimmed(),fields[4],fields[8]};
            for (int c=0;c<values.size();++c) devices_->setItem(row,c,new QTableWidgetItem(values[c]));
        }
        append(QString("Detected %1 physical disk(s).\n").arg(devices_->rowCount()));
        if (devices_->rowCount()==0) append("No physical disks were returned by lsblk. Check permissions and device connectivity.\n");
    }
    void analyzeImage() {
        if (lastImagePath_.isEmpty()) {
            const QString image = QFileDialog::getOpenFileName(this,"Select an existing disk image",destination_->currentText(),"Disk images (*.img *.dd);;All files (*)");
            if (image.isEmpty()) return;
            lastImagePath_=image;
        }
        runCommand({"partition-map",lastImagePath_}, "partition-map");
    }
    void checkSession() {
        if (lastImagePath_.isEmpty()) {
            const QString image = QFileDialog::getOpenFileName(this,"Select a techBrute session image",destination_->currentText(),"Disk images (*.img *.dd);;All files (*)");
            if (image.isEmpty()) return;
            lastImagePath_=image;
        }
        runCommand({"status",lastImagePath_}, "status");
    }
    void checkDeviceState() {
        const QString dev = selectedDevice();
        if (dev.isEmpty()) { QMessageBox::warning(this,"Select a device","Select a physical disk first."); return; }
        append("Checking real Linux block-device responsiveness and USB identity for " + dev + "…\n");
        runCommand({"device-state",dev}, "device-state");
    }
    void runDiagnostics() {
        const QString dev = selectedDevice();
        if (dev.isEmpty()) { QMessageBox::warning(this,"Select a source","Select a physical disk first."); return; }
        log_->clear();
        append("Running detailed read-only device diagnostics for " + dev + "…\n");
        runCommand({"report",dev}, "diagnostics");
    }
    void startSanitize(bool allowAutoDisconnect) {
        const QString dev = selectedDevice();
        if (dev.isEmpty()) { QMessageBox::warning(this,"Select a device","Select a physical disk first."); return; }
        const auto answer = QMessageBox::warning(this,"Irreversible drive sanitization",
            QString("This permanently erases the entire selected drive: %1\\n\\nThe CLI will show the controller-supported method and require two exact typed confirmations.\\n\\nContinue?").arg(dev),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
        if (answer != QMessageBox::Yes) return;
        QStringList args{"sanitize",dev,"--method","auto","--execute"};
        if (allowAutoDisconnect) args << "--auto-disconnect";
        append(allowAutoDisconnect
            ? "Automatic USB power-off explicitly enabled for this sanitize operation.\\n"
            : "Automatic disconnection disabled for this sanitize operation.\\n");
        runCommand(args,"sanitize");
    }
    void startRecovery() {
        const QString dev = selectedDevice();
        if (dev.isEmpty()) { QMessageBox::warning(this,"Select a source","Select a physical disk first."); return; }
        const QString root = QDir::cleanPath(destination_->currentText().trimmed());
        if (root.isEmpty() || !QFileInfo(root).isDir()) {
            QMessageBox::warning(this,"Destination required","Choose an existing mounted recovery destination directory. techBrute will not format or create a filesystem.");
            return;
        }
        const auto confirm = QMessageBox::warning(this,"Confirm source and destination",
            QString("Source: %1\nRecovery root: %2\n\nThe source must remain untouched. techBrute will verify that the destination is on another physical disk and has sufficient free space. Do not disconnect either drive during imaging.\n\nContinue to the engine's final RECOVER confirmation?").arg(dev,root),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
        if (confirm != QMessageBox::Yes) return;
        QByteArray initialInput;
        const auto riskChoice = QMessageBox::warning(this,"Extreme-risk override",
            "Enable --assume-risk? This can cause permanent data loss, overwrite or corrupt data, and continue despite failing storage/hardware warnings.\n\nYou must enter the exact phrase, your account password, and root's password if a separate usable root password exists. Same-physical-device source/destination remains forbidden.",
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        QStringList arguments{"recover",dev,root};
        if (riskChoice == QMessageBox::Yes) {
            const QString requiredPhrase = "I understand the risks of this operation";
            bool ok = false;
            const QString phrase = QInputDialog::getText(this,"Confirm extreme risk","Type exactly: " + requiredPhrase,QLineEdit::Normal,{},&ok);
            if (!ok || phrase != requiredPhrase) { QMessageBox::warning(this,"Cancelled","The exact confirmation phrase was not entered."); return; }
            const uid_t caller = getuid();
            struct passwd *account = getpwuid(caller);
            if (!account || !account->pw_name) { QMessageBox::critical(this,"Authentication unavailable","Cannot identify the invoking OS account."); return; }
            QString userPassword = QInputDialog::getText(this,"Authenticate invoking account",QString("Password for %1:").arg(QString::fromLocal8Bit(account->pw_name)),QLineEdit::Password,{},&ok);
            if (!ok) return;
            QString rootPassword;
            if (caller != 0) {
                rootPassword = QInputDialog::getText(this,"Authenticate root account","Root account password:",QLineEdit::Password,{},&ok);
                if (!ok) { userPassword.fill(QChar(0)); return; }
            }
            initialInput = phrase.toUtf8() + "\n" + userPassword.toUtf8() + "\n";
            if (caller != 0) initialInput += rootPassword.toUtf8() + "\n";
            userPassword.fill(QChar(0)); rootPassword.fill(QChar(0));
            arguments << "--assume-risk";
            append("EXTREME RISK OVERRIDE requested; the engine will independently verify credentials through PAM.\n");
        }
        log_->clear();
        append("Preparing recovery session for " + dev + "…\n");
        runCommand(arguments, "recovery", initialInput);
        if (!initialInput.isEmpty()) initialInput.fill(char(0));
    }
};

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName("techBrute");
    QApplication::setOrganizationName("techmediaYT");
    TechBruteWindow window;
    window.show();
#ifdef TECHBRUTE_HAS_TECHBLUR
    // Attach to the real Wayland surface after show() creates it.
    new TechBruteBlur(window.windowHandle());
#endif
    // CI and maintainers can capture the real Qt-rendered interface without
    // changing the production UI or requiring a physical display.
    if (argc >= 3 && QString::fromLocal8Bit(argv[1]) == "--screenshot") {
        const QString output = QString::fromLocal8Bit(argv[2]);
        QTimer::singleShot(1800, &window, [&window, &app, output] {
            window.grab().save(output);
            app.quit();
        });
    }
    return app.exec();
}

#include "techbrute-gui.moc"
