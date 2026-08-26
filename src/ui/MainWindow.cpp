#include "ui/MainWindow.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMessageBox>
#include <QNetworkInterface>
#include <QProgressBar>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QSettings>
#include <QSpinBox>
#include <QSplitter>
#include <QStatusBar>
#include <QStringConverter>
#include <QTableView>
#include <QTextStream>
#include <QVBoxLayout>

#include <algorithm>

#include "ui/HostTableModel.h"
#include "ui/IpGridWidget.h"
#include "core/RemarkStore.h"

static const char *kOrg = "IPNetScan";
static const char *kApp = "IPNetScan";

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , m_engine(this)
{
    buildUi();
    loadSettings();
    loadInterfaces();
    setScanning(false);
}

MainWindow::~MainWindow() = default;

// ---------------------------------------------------------------------------
// UI 构建
// ---------------------------------------------------------------------------

void MainWindow::buildUi()
{
    setWindowTitle(tr("IPNetScan - IP 网段存活扫描"));
    resize(1560, 840);

    // ---- 顶栏 ----
    auto *top = new QWidget;
    auto *topLay = new QHBoxLayout(top);
    topLay->setContentsMargins(8, 8, 8, 4);

    auto *targetLabel = new QLabel(tr("目标:"));
    m_targetEdit = new QComboBox;
    m_targetEdit->setEditable(true);
    m_targetEdit->setMinimumWidth(340);
    m_targetEdit->setToolTip(tr("支持 192.168.1.0/24、10.0.0.1-254、单 IP，"
                                 "逗号/空格分隔多个目标"));
    m_targetEdit->addItem(QStringLiteral("192.168.1.0/24"));

    m_startBtn = new QPushButton(tr("扫描"));
    m_startBtn->setDefault(true);
    m_stopBtn = new QPushButton(tr("停止"));
    m_stopBtn->setEnabled(false);
    m_exportBtn = new QPushButton(tr("导出 CSV"));
    m_optionsBtn = new QPushButton(tr("选项..."));

    topLay->addWidget(targetLabel);
    topLay->addWidget(m_targetEdit, 1);
    topLay->addWidget(m_startBtn);
    topLay->addWidget(m_stopBtn);
    topLay->addWidget(m_exportBtn);
    topLay->addWidget(m_optionsBtn);

    // ---- 左面板：网卡 / 进度 / 统计 / 快捷选项 ----
    auto *left = new QWidget;
    auto *leftLay = new QVBoxLayout(left);
    leftLay->setContentsMargins(0, 0, 4, 0);

    auto *ifaceLabel = new QLabel(tr("本机网卡（双击扫描该网段 /24）:"));
    m_ifaceList = new QListWidget;
    m_ifaceList->setAlternatingRowColors(true);
    leftLay->addWidget(ifaceLabel);
    leftLay->addWidget(m_ifaceList, 2);

    m_progressBar = new QProgressBar;
    m_progressBar->setTextVisible(true);
    m_scanLabel = new QLabel(tr("已扫描 0 / 0"));
    m_aliveLabel = new QLabel(tr("存活主机: 0"));
    QFont statFont = m_aliveLabel->font();
    statFont.setBold(true);
    m_aliveLabel->setFont(statFont);
    leftLay->addWidget(m_progressBar);
    leftLay->addWidget(m_scanLabel);
    leftLay->addWidget(m_aliveLabel);

    auto *quickBox = new QGroupBox(tr("快捷选项"));
    auto *quickLay = new QVBoxLayout(quickBox);
    m_chkArp = new QCheckBox(tr("ARP 合并（发现防火墙屏蔽的主机）"));
    m_chkArp->setChecked(true);
    m_chkDns = new QCheckBox(tr("解析主机名（反向 DNS）"));
    m_chkDns->setChecked(true);
    m_chkNetbios = new QCheckBox(tr("NetBIOS 探测（Windows 主机名/系统）"));
    m_chkNetbios->setChecked(true);
    m_chkPorts = new QCheckBox(tr("探测常用端口 (80/443/3389)"));
    m_chkPorts->setChecked(false);
    quickLay->addWidget(m_chkArp);
    quickLay->addWidget(m_chkDns);
    quickLay->addWidget(m_chkNetbios);
    quickLay->addWidget(m_chkPorts);
    leftLay->addWidget(quickBox);
    leftLay->addStretch(1);

    // ---- 右侧：过滤 + 结果网格 ----
    auto *right = new QWidget;
    auto *rightLay = new QVBoxLayout(right);
    rightLay->setContentsMargins(4, 0, 0, 0);

    auto *filterBar = new QWidget;
    auto *filterLay = new QHBoxLayout(filterBar);
    filterLay->setContentsMargins(0, 0, 0, 4);
    auto *filterLabel = new QLabel(tr("过滤:"));
    m_filterEdit = new QLineEdit;
    m_filterEdit->setPlaceholderText(tr("IP / 主机名 / MAC / 厂商 包含..."));
    m_aliveOnly = new QCheckBox(tr("仅显示存活"));
    m_aliveOnly->setChecked(true);
    filterLay->addWidget(filterLabel);
    filterLay->addWidget(m_filterEdit, 1);
    filterLay->addWidget(m_aliveOnly);
    rightLay->addWidget(filterBar);

    m_model = new HostTableModel(this);
    m_proxy = new HostProxyModel(this);
    m_proxy->setSourceModel(m_model);

    // 备注存储：按 MAC 关联，持久化到 exe 同目录 remarks.json
    m_remarks = new RemarkStore(QCoreApplication::applicationDirPath()
                                + QStringLiteral("/remarks.json"));
    m_remarks->load();
    m_model->setRemarkStore(m_remarks);

    m_table = new QTableView;
    m_table->setModel(m_proxy);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_table->setAlternatingRowColors(true);
    m_table->verticalHeader()->setVisible(false);
    m_table->setShowGrid(false);
    m_table->setSortingEnabled(true);
    m_table->setContextMenuPolicy(Qt::CustomContextMenu);
    m_table->horizontalHeader()->setStretchLastSection(false);
    m_table->horizontalHeader()->setSectionResizeMode(HostTableModel::ColHostname,
                                                      QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(HostTableModel::ColVendor,
                                                      QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(HostTableModel::ColServices,
                                                      QHeaderView::Stretch);
    for (int col : { HostTableModel::ColStatus, HostTableModel::ColIp,
                     HostTableModel::ColMac, HostTableModel::ColOs,
                     HostTableModel::ColTtl, HostTableModel::ColRtt,
                     HostTableModel::ColVia, HostTableModel::ColPorts }) {
        m_table->horizontalHeader()->setSectionResizeMode(col,
                                                          QHeaderView::ResizeToContents);
    }
    m_table->setWordWrap(false);
    // 仅“备注”列可双击编辑（其余列受模型 flags() 限制仍只读）
    m_table->setEditTriggers(QAbstractItemView::DoubleClicked
                             | QAbstractItemView::EditKeyPressed);
    m_table->horizontalHeader()->setSectionResizeMode(HostTableModel::ColRemark,
                                                      QHeaderView::Interactive);
    m_table->horizontalHeader()->resizeSection(HostTableModel::ColRemark, 200);
    // 默认按 IP 升序
    m_table->sortByColumn(HostTableModel::ColIp, Qt::AscendingOrder);
    rightLay->addWidget(m_table, 1);

    // ---- 底部：IP 占用热力图（平铺整行，长方形带数字）----
    m_grid = new IpGridWidget;
    m_grid->setFixedHeight(308); // 16 列布局，加高让每格更高
    m_grid->setToolTip(tr("网段占用热力图：深灰=未扫描 浅绿=空闲 亮绿=存活 蓝=本机"));
    rightLay->addWidget(m_grid);

    // ---- 组装 ----
    auto *splitter = new QSplitter(Qt::Horizontal);
    splitter->addWidget(left);
    splitter->addWidget(right);
    splitter->setStretchFactor(0, 0);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes({236, 1324});

    auto *central = new QWidget;
    auto *centralLay = new QVBoxLayout(central);
    centralLay->setContentsMargins(4, 0, 4, 4);
    centralLay->setSpacing(4);
    centralLay->addWidget(top);
    centralLay->addWidget(splitter, 1);
    setCentralWidget(central);

    // ---- 状态栏 ----
    m_statusLeft = new QLabel(tr("就绪"));
    statusBar()->addWidget(m_statusLeft, 1);

    // ---- 信号连接 ----
    connect(m_startBtn, &QPushButton::clicked, this, &MainWindow::onStart);
    connect(m_stopBtn, &QPushButton::clicked, this, &MainWindow::onStop);
    connect(m_exportBtn, &QPushButton::clicked, this, &MainWindow::onExportCsv);
    connect(m_optionsBtn, &QPushButton::clicked, this, &MainWindow::onOptions);
    connect(m_targetEdit->lineEdit(), &QLineEdit::returnPressed,
            this, &MainWindow::onStart);
    connect(m_ifaceList, &QListWidget::itemDoubleClicked, this,
            [this](QListWidgetItem *) {
                onInterfaceDoubleClicked(m_ifaceList->currentRow());
            });
    connect(m_filterEdit, &QLineEdit::textChanged, this,
            &MainWindow::onFilterChanged);
    connect(m_aliveOnly, &QCheckBox::toggled, m_proxy, &HostProxyModel::setShowAliveOnly);
    connect(m_table, &QTableView::customContextMenuRequested, this,
            &MainWindow::onContextMenu);

    connect(&m_engine, &ScanEngine::hostAlive, this, &MainWindow::onHostAlive);
    connect(&m_engine, &ScanEngine::hostUpdated, this, &MainWindow::onHostUpdated);
    connect(&m_engine, &ScanEngine::progress, this, &MainWindow::onProgress);
    connect(&m_engine, &ScanEngine::retryRound, this, &MainWindow::onRetryRound);
    connect(&m_engine, &ScanEngine::finished, this, &MainWindow::onFinished);
    connect(&m_engine, &ScanEngine::error, this, &MainWindow::onScanError);

    connect(&m_elapsedTimer, &QTimer::timeout, this, &MainWindow::onElapsedTick);
    m_elapsedTimer.setInterval(200);
}

void MainWindow::loadInterfaces()
{
    m_ifaceList->clear();
    m_selfIps.clear();

    const auto ifaces = QNetworkInterface::allInterfaces();
    for (const QNetworkInterface &iface : ifaces) {
        // 跳过未运行接口；IPv4 留空的在后面 continue
        if (!(iface.flags() & QNetworkInterface::IsUp))
            continue;

        QString ipv4;
        const auto addrs = iface.addressEntries();
        for (const QNetworkAddressEntry &ae : addrs) {
            if (ae.ip().protocol() == QAbstractSocket::IPv4Protocol) {
                ipv4 = ae.ip().toString();
                bool ok = false;
                const quint32 v = SubnetUtils::ipv4FromString(ipv4, &ok);
                if (ok) m_selfIps.insert(v);
                break;
            }
        }
        if (ipv4.isEmpty()) continue;

        const QString text = QStringLiteral("%1  %2")
                                 .arg(iface.humanReadableName(), ipv4);
        auto *item = new QListWidgetItem(text, m_ifaceList);
        item->setToolTip(iface.hardwareAddress());
        // UserRole 存 IPv4（QString 便于双击直接使用）
        item->setData(Qt::UserRole, ipv4);
    }
}

// ---------------------------------------------------------------------------
// 扫描控制
// ---------------------------------------------------------------------------

ScanOptions MainWindow::currentOptions() const
{
    ScanOptions o = m_lastOptions;
    o.doArpMerge = m_chkArp->isChecked();
    o.doResolveNames = m_chkDns->isChecked();
    o.doResolveNetbios = m_chkNetbios->isChecked();
    if (m_chkPorts->isChecked()) {
        if (o.probePorts.isEmpty())
            o.probePorts = { 80, 443, 3389 };
    } else {
        o.probePorts.clear();
    }
    o.pingRetries = m_lastOptions.pingRetries;
    return o;
}

void MainWindow::onStart()
{
    const QString target = m_targetEdit->currentText().trimmed();
    if (target.isEmpty()) {
        QMessageBox::information(this, tr("提示"), tr("请输入扫描目标"));
        return;
    }

    // 初始化右下角占用热力图
    m_gridIps = SubnetUtils::parseTargets(target);
    m_grid->setIps(m_gridIps);

    m_model->clearAll();
    m_proxy->setFilterText(QString());
    m_scanStart.start();
    setScanning(true);
    m_engine.start(target, currentOptions());
}

void MainWindow::onStop()
{
    m_engine.stop();
}

void MainWindow::setScanning(bool scanning)
{
    m_startBtn->setEnabled(!scanning);
    m_stopBtn->setEnabled(scanning);
    m_targetEdit->setEnabled(!scanning);
    m_statusLeft->setText(scanning ? tr("扫描中...") : tr("就绪"));
    if (scanning)
        m_elapsedTimer.start();
    else
        m_elapsedTimer.stop();
}

void MainWindow::onHostAlive(const HostInfo &info)
{
    m_model->upsert(info);
    m_aliveLabel->setText(tr("存活主机: %1").arg(m_model->aliveCount()));
    m_grid->markState(info.ip, IpGridWidget::StateAlive);
}

void MainWindow::onHostUpdated(const HostInfo &info)
{
    m_model->upsert(info);
}

void MainWindow::onProgress(int scanned, int total)
{
    m_lastScanned = scanned;
    m_lastTotal = total;
    m_progressBar->setRange(0, qMax(total, 1));
    m_progressBar->setValue(scanned);
    m_scanLabel->setText(tr("已扫描 %1 / %2").arg(scanned).arg(total));
}

// 漏报补扫轮次提示（进度条已 100%，此处告知还在补扫哪些）
void MainWindow::onRetryRound(int round, int totalRounds, int pendingIps)
{
    m_scanLabel->setText(tr("已扫描 %1 / %2 · 补扫第 %3/%4 轮（待查 %5 台）")
                             .arg(m_lastScanned).arg(m_lastTotal)
                             .arg(round).arg(totalRounds).arg(pendingIps));
}

void MainWindow::onFinished(bool aborted, int total, int alive, qint64 elapsedMs)
{
    setScanning(false);
    const QString secs = QString::number(elapsedMs / 1000.0, 'f', 1);
    m_statusLeft->setText(tr("%1：共 %2 个地址，存活 %3，耗时 %4 秒")
                              .arg(aborted ? tr("已中止") : tr("完成"))
                              .arg(total).arg(alive).arg(secs));

    // 补全热力图：已扫描未存活 = 空闲，本机 = 蓝色
    const QHash<quint32, HostInfo> &results = m_engine.results();
    for (quint32 ip : m_gridIps) {
        if (m_selfIps.contains(ip))
            m_grid->markState(ip, IpGridWidget::StateSelf);
        else if (results.contains(ip))
            m_grid->markState(ip, IpGridWidget::StateAlive);
        else
            m_grid->markState(ip, IpGridWidget::StateFree);
    }
}

void MainWindow::onScanError(const QString &message)
{
    setScanning(false);
    QMessageBox::warning(this, tr("扫描错误"), message);
}

void MainWindow::onElapsedTick()
{
    if (m_engine.isRunning() && m_scanStart.isValid())
        m_statusLeft->setText(tr("扫描中... %1 秒  存活 %2")
                                  .arg(QString::number(m_scanStart.elapsed() / 1000.0, 'f', 1),
                                       QString::number(m_model->aliveCount())));
}

// ---------------------------------------------------------------------------
// 网卡双击 / 过滤 / 右键菜单
// ---------------------------------------------------------------------------

void MainWindow::onInterfaceDoubleClicked(int row)
{
    if (row < 0 || row >= m_ifaceList->count()) return;
    const QString ipv4 = m_ifaceList->item(row)->data(Qt::UserRole).toString();
    if (ipv4.isEmpty()) return;

    // 取该地址所在 /24
    bool ok = false;
    const quint32 ip = SubnetUtils::ipv4FromString(ipv4, &ok);
    if (!ok) return;
    const quint32 net = (ip & 0xFFFFFF00u);
    const QString target = QStringLiteral("%1/24").arg(SubnetUtils::ipToString(net));

    m_targetEdit->setCurrentText(target);
    if (!m_engine.isRunning())
        onStart();
}

void MainWindow::onFilterChanged()
{
    m_proxy->setFilterText(m_filterEdit->text());
}

void MainWindow::onContextMenu(const QPoint &pos)
{
    const QModelIndex idx = m_table->indexAt(pos);
    if (!idx.isValid()) return;
    const QModelIndex srcIdx = m_proxy->mapToSource(idx);
    if (!srcIdx.isValid()) return;
    const int sourceRow = srcIdx.row();

    QMenu menu(this);
    QAction *copyIp = menu.addAction(tr("复制 IP"));
    QAction *copyRow = menu.addAction(tr("复制整行"));
    menu.addSeparator();
    QAction *editMacRemark = menu.addAction(tr("编辑 MAC / 备注..."));
    QAction *ping = menu.addAction(tr("在终端中 ping 该主机"));
    QAction *chosen = menu.exec(m_table->viewport()->mapToGlobal(pos));
    if (!chosen) return;

    const HostInfo *h = m_model->find(
        m_model->index(sourceRow, 0).data(HostTableModel::RoleIpValue).toUInt());
    if (!h) return;

    if (chosen == copyIp) {
        QApplication::clipboard()->setText(SubnetUtils::ipToString(h->ip));
    } else if (chosen == copyRow) {
        QApplication::clipboard()->setText(rowAsText(sourceRow));
    } else if (chosen == editMacRemark) {
        onEditMacRemark(pos);
    } else if (chosen == ping) {
        const QString ipStr = SubnetUtils::ipToString(h->ip);
#ifdef Q_OS_WIN
        QProcess::startDetached(QStringLiteral("cmd"),
                                { QStringLiteral("/c"), QStringLiteral("start"),
                                  QStringLiteral("ping"), QStringLiteral("-t"), ipStr });
#else
        QProcess::startDetached(QStringLiteral("xterm"),
                                { QStringLiteral("-e"), QStringLiteral("ping"),
                                  ipStr });
#endif
    }
}

// 右键菜单：编辑 MAC / 备注（无 MAC 的主机也能手动补 MAC + 备注，
// 备注有 MAC 按 MAC 关联，无 MAC 按 IP 兜底，均跨扫描保留）
void MainWindow::onEditMacRemark(const QPoint &pos)
{
    const QModelIndex idx = m_table->indexAt(pos);
    if (!idx.isValid()) return;
    const QModelIndex srcIdx = m_proxy->mapToSource(idx);
    if (!srcIdx.isValid()) return;
    const quint32 ip = m_model->index(srcIdx.row(), 0)
                           .data(HostTableModel::RoleIpValue).toUInt();
    const HostInfo *h = m_model->find(ip);
    if (!h) return;

    QDialog dlg(this);
    dlg.setWindowTitle(tr("编辑 MAC / 备注 - %1")
                           .arg(SubnetUtils::ipToString(ip)));
    auto *form = new QFormLayout(&dlg);

    auto *macEdit = new QLineEdit(h->mac);
    macEdit->setPlaceholderText(tr("如 00:1A:2B:3C:4D:5E（留空 = 不填）"));
    macEdit->setToolTip(tr("手动补充 MAC 后，备注将按 MAC 稳定关联；"
                            "留空则按 IP 兜底存储"));
    form->addRow(tr("MAC 地址:"), macEdit);

    const QString curRemark = m_remarks
        ? m_remarks->remark(h->mac, SubnetUtils::ipToString(h->ip)) : h->remark;
    auto *remarkEdit = new QLineEdit(curRemark);
    remarkEdit->setPlaceholderText(tr("设备备注（跨扫描保留）"));
    form->addRow(tr("备注:"), remarkEdit);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok
                                         | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    form->addRow(buttons);

    if (dlg.exec() != QDialog::Accepted) return;

    // 规范化 MAC：去分隔符，取 6 组 2 位十六进制，统一大写
    QString mac = macEdit->text().trimmed();
    if (!mac.isEmpty()) {
        QString hex;
        hex.reserve(mac.size());
        for (const QChar c : mac) {
            const ushort u = c.unicode();
            if ((u >= '0' && u <= '9') || (u >= 'a' && u <= 'f')
                || (u >= 'A' && u <= 'F'))
                hex += c;
        }
        QStringList parts;
        for (int i = 0; i + 2 <= hex.size() && parts.size() < 6; i += 2)
            parts << hex.mid(i, 2);
        if (parts.size() == 6)
            mac = parts.join(QLatin1Char(':')).toUpper();
        else
            mac = macEdit->text().trimmed().toUpper();
    }

    m_model->setMacAndRemark(ip, mac, remarkEdit->text());
    statusBar()->showMessage(tr("已更新 %1 的 MAC / 备注")
                                 .arg(SubnetUtils::ipToString(ip)), 3000);
}

QString MainWindow::rowAsText(int sourceRow) const
{
    QStringList cells;
    for (int col = 0; col < HostTableModel::ColCount; ++col) {
        QVariant v = m_model->index(sourceRow, col).data(Qt::DisplayRole);
        cells << (v.isNull() ? QString() : v.toString());
    }
    return cells.join(QLatin1Char('\t'));
}

void MainWindow::copySelectionToClipboard(bool wholeRow)
{
    const QModelIndexList sel = m_table->selectionModel()->selectedRows();
    if (sel.isEmpty()) return;
    QStringList lines;
    for (const QModelIndex &proxyIdx : sel) {
        const QModelIndex srcIdx = m_proxy->mapToSource(proxyIdx);
        if (!srcIdx.isValid()) continue;
        if (wholeRow) {
            lines << rowAsText(srcIdx.row());
        } else {
            lines << m_model->index(srcIdx.row(), HostTableModel::ColIp)
                         .data(Qt::DisplayRole).toString();
        }
    }
    QApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
}

// ---------------------------------------------------------------------------
// 导出 CSV（UTF-8 BOM，Excel 友好）
// ---------------------------------------------------------------------------

void MainWindow::onExportCsv()
{
    if (m_model->rowCount() == 0) {
        QMessageBox::information(this, tr("提示"), tr("没有可导出的数据"));
        return;
    }

    const QString suggested = m_lastCsvDir + QStringLiteral("/netscan.csv");
    const QString path = QFileDialog::getSaveFileName(
        this, tr("导出 CSV"), suggested, tr("CSV 文件 (*.csv)"));
    if (path.isEmpty()) return;
    m_lastCsvDir = QFileInfo(path).absolutePath();

    const QVector<HostInfo> hosts = m_model->all();

    // ---- CSV（UTF-8 BOM）----
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        QMessageBox::warning(this, tr("导出失败"),
                             tr("无法写入文件：%1").arg(path));
        return;
    }
    f.putChar('\xEF');
    f.putChar('\xBB');
    f.putChar('\xBF');
    QTextStream ts(&f);
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
    ts.setEncoding(QStringConverter::Utf8);
#endif
    QStringList headers;
    for (int col = 0; col < HostTableModel::ColCount; ++col)
        headers << m_model->headerData(col, Qt::Horizontal).toString();
    ts << headers.join(QStringLiteral(",")) << "\n";
    for (const HostInfo &h : hosts) {
        QStringList row;
        row << (h.alive ? QStringLiteral("存活") : QStringLiteral("空闲"))
            << SubnetUtils::ipToString(h.ip)
            << h.hostname << h.mac << h.vendor << h.os
            << (h.ttl ? QString::number(h.ttl) : QString())
            << (h.alive ? QString::number(h.rttMs) : QString())
            << h.via << h.openPorts.join(QStringLiteral(" "))
            << h.services.join(QStringLiteral("; "))
            << (m_remarks ? m_remarks->remark(h.mac, SubnetUtils::ipToString(h.ip))
                          : h.remark);
        // CSV 转义：含逗号/引号的字段加引号
        QStringList escaped;
        for (const QString &cell : row) {
            QString c = cell;
            if (c.contains(QLatin1Char(',')) || c.contains(QLatin1Char('"'))) {
                c.replace(QLatin1Char('"'), QStringLiteral("\"\""));
                c = QLatin1Char('"') + c + QLatin1Char('"');
            }
            escaped << c;
        }
        ts << escaped.join(QStringLiteral(",")) << "\n";
    }
    f.close();

    statusBar()->showMessage(tr("已导出 %1 行到 %2").arg(m_model->rowCount()).arg(path),
                             5000);
}

// ---------------------------------------------------------------------------
// 选项对话框
// ---------------------------------------------------------------------------

void MainWindow::onOptions()
{
    QDialog dlg(this);
    dlg.setWindowTitle(tr("扫描选项"));
    auto *form = new QFormLayout(&dlg);

    auto *timeoutSpin = new QSpinBox;
    timeoutSpin->setRange(50, 5000);
    timeoutSpin->setSingleStep(50);
    timeoutSpin->setSuffix(tr(" ms"));
    timeoutSpin->setValue(m_lastOptions.timeoutMs);
    form->addRow(tr("ICMP 超时:"), timeoutSpin);

    auto *threadSpin = new QSpinBox;
    threadSpin->setRange(2, 512);
    threadSpin->setValue(m_lastOptions.maxThreads);
    threadSpin->setToolTip(tr("并发探测线程数，网段大时适当调高"));
    form->addRow(tr("并发线程数:"), threadSpin);

    auto *portTimeoutSpin = new QSpinBox;
    portTimeoutSpin->setRange(50, 5000);
    portTimeoutSpin->setSingleStep(50);
    portTimeoutSpin->setSuffix(tr(" ms"));
    portTimeoutSpin->setValue(m_lastOptions.portTimeoutMs);
    form->addRow(tr("端口探测超时:"), portTimeoutSpin);

    auto *portsEdit = new QLineEdit;
    QStringList portStrs;
    for (int p : m_lastOptions.probePorts) portStrs << QString::number(p);
    portsEdit->setText(portStrs.join(QStringLiteral(", ")));
    portsEdit->setPlaceholderText(tr("如 80, 443, 3389, 445（留空=不探测）"));
    form->addRow(tr("探测端口列表:"), portsEdit);

    auto *snmpEdit = new QLineEdit;
    snmpEdit->setText(m_lastOptions.snmpCommunity);
    snmpEdit->setPlaceholderText(tr("留空=自动试 public"));
    snmpEdit->setToolTip(tr("跨网段扫描时，用 SNMP 查询网段内交换机/路由器的 ARP 表"
                            "来补全 MAC/厂商。填公司核心交换机的 community，"
                            "如 public / private / 公司自定义"));
    form->addRow(tr("SNMP community:"), snmpEdit);

    auto *snmpServerEdit = new QLineEdit;
    if (m_lastOptions.snmpServer != 0)
        snmpServerEdit->setText(SubnetUtils::ipToString(m_lastOptions.snmpServer));
    snmpServerEdit->setPlaceholderText(tr("留空=自动发现 (.1/.254/高TTL设备)"));
    snmpServerEdit->setToolTip(tr("核心交换机/汇聚交换机的管理 IP。指定后优先从"
                                  "这台设备拉 ARP 表，比自动发现更稳更快"));
    form->addRow(tr("SNMP 服务器:"), snmpServerEdit);

    auto *retrySpin = new QSpinBox;
    retrySpin->setRange(0, 5);
    retrySpin->setSuffix(tr(" 轮"));
    retrySpin->setValue(m_lastOptions.pingRetries);
    retrySpin->setToolTip(tr("对未存活 IP 额外轮询的次数（漏报补扫）。"
                              "0 = 仅扫一轮，2 = 共三轮，降低漏报率"));
    form->addRow(tr("漏报补扫轮数:"), retrySpin);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    form->addRow(buttons);

    if (dlg.exec() != QDialog::Accepted) return;

    m_lastOptions.timeoutMs = timeoutSpin->value();
    m_lastOptions.maxThreads = threadSpin->value();
    m_lastOptions.portTimeoutMs = portTimeoutSpin->value();
    m_lastOptions.snmpCommunity = snmpEdit->text().trimmed();
    {
        bool ok = false;
        const quint32 sv = SubnetUtils::ipv4FromString(
            snmpServerEdit->text().trimmed(), &ok);
        m_lastOptions.snmpServer = ok ? sv : 0;
    }
    m_lastOptions.pingRetries = retrySpin->value();

    QVector<int> ports;
    for (const QString &s : portsEdit->text().split(
             QRegularExpression(QStringLiteral("[,;\\s]+")), Qt::SkipEmptyParts)) {
        bool ok = false;
        const int p = s.toInt(&ok);
        if (ok && p > 0 && p < 65536 && !ports.contains(p))
            ports.append(p);
    }
    std::sort(ports.begin(), ports.end());
    m_lastOptions.probePorts = ports;
}

// ---------------------------------------------------------------------------
// 设置持久化
// ---------------------------------------------------------------------------

void MainWindow::loadSettings()
{
    QSettings s;
    const QByteArray geo = s.value(QStringLiteral("MainWindow/geometry")).toByteArray();
    if (!geo.isEmpty())
        restoreGeometry(geo);

    const QVariant targets = s.value(QStringLiteral("targets"));
    if (targets.isValid() && !targets.toStringList().isEmpty()) {
        m_targetEdit->clear();
        m_targetEdit->addItems(targets.toStringList());
    }
    m_targetEdit->setCurrentText(
        s.value(QStringLiteral("lastTarget"), QStringLiteral("192.168.1.0/24")).toString());

    m_chkArp->setChecked(s.value(QStringLiteral("opt/arp"), true).toBool());
    m_chkDns->setChecked(s.value(QStringLiteral("opt/dns"), true).toBool());
    m_chkNetbios->setChecked(s.value(QStringLiteral("opt/netbios"), true).toBool());
    m_chkPorts->setChecked(s.value(QStringLiteral("opt/ports"), false).toBool());
    m_aliveOnly->setChecked(s.value(QStringLiteral("view/aliveOnly"), true).toBool());

    m_lastOptions.timeoutMs = s.value(QStringLiteral("opt/timeout"), 300).toInt();
    m_lastOptions.maxThreads = s.value(QStringLiteral("opt/threads"), 64).toInt();
    m_lastOptions.portTimeoutMs = s.value(QStringLiteral("opt/portTimeout"), 300).toInt();
    m_lastOptions.snmpCommunity =
        s.value(QStringLiteral("opt/snmpCommunity")).toString();
    m_lastOptions.snmpServer = quint32(
        s.value(QStringLiteral("opt/snmpServer"), 0).toUInt());
    m_lastOptions.pingRetries = qBound(0,
        s.value(QStringLiteral("opt/retries"), 2).toInt(), 5);
    const QVariant ports = s.value(QStringLiteral("opt/portList"));
    if (ports.isValid()) {
        m_lastOptions.probePorts.clear();
        for (const QVariant &v : ports.toList())
            m_lastOptions.probePorts.append(v.toInt());
    }
    m_lastCsvDir = s.value(QStringLiteral("csvDir")).toString();

    // 表头状态
    m_table->horizontalHeader()->restoreState(
        s.value(QStringLiteral("view/header")).toByteArray());
}

void MainWindow::saveSettings()
{
    QSettings s;
    s.setValue(QStringLiteral("MainWindow/geometry"), saveGeometry());

    QStringList targets;
    const QString cur = m_targetEdit->currentText().trimmed();
    if (!cur.isEmpty()) targets << cur;
    for (int i = 0; i < m_targetEdit->count() && targets.size() < 12; ++i) {
        const QString t = m_targetEdit->itemText(i);
        if (!t.trimmed().isEmpty() && !targets.contains(t))
            targets << t;
    }
    s.setValue(QStringLiteral("targets"), targets);
    s.setValue(QStringLiteral("lastTarget"), cur);

    s.setValue(QStringLiteral("opt/arp"), m_chkArp->isChecked());
    s.setValue(QStringLiteral("opt/dns"), m_chkDns->isChecked());
    s.setValue(QStringLiteral("opt/netbios"), m_chkNetbios->isChecked());
    s.setValue(QStringLiteral("opt/ports"), m_chkPorts->isChecked());
    s.setValue(QStringLiteral("view/aliveOnly"), m_aliveOnly->isChecked());

    s.setValue(QStringLiteral("opt/timeout"), m_lastOptions.timeoutMs);
    s.setValue(QStringLiteral("opt/threads"), m_lastOptions.maxThreads);
    s.setValue(QStringLiteral("opt/portTimeout"), m_lastOptions.portTimeoutMs);
    s.setValue(QStringLiteral("opt/snmpCommunity"), m_lastOptions.snmpCommunity);
    s.setValue(QStringLiteral("opt/snmpServer"), m_lastOptions.snmpServer);
    s.setValue(QStringLiteral("opt/retries"), m_lastOptions.pingRetries);
    QVariantList ports;
    for (int p : m_lastOptions.probePorts) ports << p;
    s.setValue(QStringLiteral("opt/portList"), ports);
    s.setValue(QStringLiteral("csvDir"), m_lastCsvDir);

    s.setValue(QStringLiteral("view/header"),
               m_table->horizontalHeader()->saveState());
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (m_engine.isRunning())
        m_engine.stop();
    saveSettings();
    event->accept();
}
