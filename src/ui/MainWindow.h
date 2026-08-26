#pragma once

#include <QElapsedTimer>
#include <QMainWindow>
#include <QSet>
#include <QTimer>
#include <QVector>

#include "core/ScanEngine.h"

class QComboBox;
class QProgressBar;
class QPushButton;
class QLineEdit;
class QTableView;
class QListWidget;
class QLabel;
class QCheckBox;
class HostTableModel;
class HostProxyModel;
class IpGridWidget;
class RemarkStore;

// ---------------------------------------------------------------------------
// MainWindow : NetScan 风格主界面
//
//   +----------------------------------------------------------------------+
//   | 目标: [192.168.1.0/24        ] [扫描] [停止] [导出CSV] [选项]        |
//   +----------------------+-----------------------------------------------+
//   | 本机网卡             |  过滤: [____] [x]仅存活                        |
//   |  eth0 192.168.1.5    |  +-----------------------------------------+ |
//   |  ...  (双击填/24)    |  | QTableView 结果网格                      | |
//   |----------------------|  |                                         | |
//   | 进度: [========  ]   |  |                                         | |
//   | 已扫描 128 / 254     |  +-----------------------------------------+ |
//   | 存活主机: 12          |                                               |
//   |----------------------|                                               |
//   | 快捷端口探测         |                                               |
//   |  [x]80 [x]443 ...    |                                               |
//   +----------------------+-----------------------------------------------+
//   | 状态栏: 就绪 / 扫描中... 12.3s / 存活 12                              |
//   +----------------------------------------------------------------------+
// ---------------------------------------------------------------------------
class MainWindow : public QMainWindow
{
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void onStart();
    void onStop();
    void onHostAlive(const HostInfo &info);
    void onHostUpdated(const HostInfo &info);
    void onProgress(int scanned, int total);
    void onRetryRound(int round, int totalRounds, int pendingIps);
    void onFinished(bool aborted, int total, int alive, qint64 elapsedMs);
    void onScanError(const QString &message);
    void onInterfaceDoubleClicked(int row);
    void onContextMenu(const QPoint &pos);
    void onEditMacRemark(const QPoint &pos);
    void onExportCsv();
    void onOptions();
    void onFilterChanged();
    void onElapsedTick();

private:
    void buildUi();
    void loadInterfaces();
    void loadSettings();
    void saveSettings();
    void setScanning(bool scanning);
    ScanOptions currentOptions() const;
    void copySelectionToClipboard(bool wholeRow);
    QString rowAsText(int sourceRow) const;

    // 顶栏
    QComboBox *m_targetEdit = nullptr;
    QPushButton *m_startBtn = nullptr;
    QPushButton *m_stopBtn = nullptr;
    QPushButton *m_exportBtn = nullptr;
    QPushButton *m_optionsBtn = nullptr;

    // 左面板
    QListWidget *m_ifaceList = nullptr;
    QProgressBar *m_progressBar = nullptr;
    QLabel *m_scanLabel = nullptr;
    QLabel *m_aliveLabel = nullptr;
    QCheckBox *m_chkDns = nullptr;
    QCheckBox *m_chkArp = nullptr;
    QCheckBox *m_chkNetbios = nullptr;
    QCheckBox *m_chkPorts = nullptr;

    // 右侧
    QLineEdit *m_filterEdit = nullptr;
    QCheckBox *m_aliveOnly = nullptr;
    QTableView *m_table = nullptr;
    HostTableModel *m_model = nullptr;
    HostProxyModel *m_proxy = nullptr;
    IpGridWidget *m_grid = nullptr;     // 右下角 IP 占用热力图
    RemarkStore *m_remarks = nullptr;   // 备注存储（按 MAC，持久化）
    QVector<quint32> m_gridIps;         // 本轮目标 IP（升序）
    QSet<quint32> m_selfIps;            // 本机 IPv4 集合

    // 状态栏
    QLabel *m_statusLeft = nullptr;
    QTimer m_elapsedTimer;
    QElapsedTimer m_scanStart;
    int m_lastScanned = 0;   // 最近一次进度（已探测 IP 数）
    int m_lastTotal = 0;     // 最近一次进度（总 IP 数）

    ScanEngine m_engine;
    ScanOptions m_lastOptions;   // 选项对话框持久化值
    QString m_lastCsvDir;
};
