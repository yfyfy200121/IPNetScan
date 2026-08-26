#pragma once

#include <QVector>
#include <QWidget>

// ---------------------------------------------------------------------------
// IpGridWidget : IP 占用网格热力图（NetScan 风格）
//
//   16 列小方格，每格代表目标网段中的一个 IP：
//     深灰 = 未扫描      浅绿 = 空闲（扫描过无响应）
//     亮绿 = 存活主机     蓝   = 本机
//   悬停显示 IP 与状态。适合放在主界面右下角，小尺寸展示网段占用情况。
// ---------------------------------------------------------------------------
class IpGridWidget : public QWidget
{
    Q_OBJECT
public:
    enum State {
        StateUnknown = 0,
        StateFree,    // 空闲
        StateAlive,   // 存活
        StateSelf,    // 本机
    };

    explicit IpGridWidget(QWidget *parent = nullptr);

    // 设置目标网段全部 IP（升序）；重设全部状态为 Unknown
    void setIps(const QVector<quint32> &ips);

    // 标记某 IP 的状态（IP 不在列表内则忽略）
    void markState(quint32 ip, State s);

    // 是否在格内显示 IP 尾段数字
    void setShowNumbers(bool on) { m_showNumbers = on; update(); }

    int aliveCount() const { return m_aliveCount; }
    int freeCount() const { return m_freeCount; }

    QSize sizeHint() const override;

protected:
    void paintEvent(QPaintEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;
    void leaveEvent(QEvent *event) override;

private:
    int indexOf(quint32 ip) const;

    QVector<quint32> m_ips;
    QVector<quint8> m_states;
    int m_cols = 16;                 // 列数
    int m_hover = -1;
    bool m_showNumbers = true;
    int m_aliveCount = 0;
    int m_freeCount = 0;
};
