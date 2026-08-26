#include "ui/IpGridWidget.h"

#include <QMouseEvent>
#include <QPainter>
#include <QToolTip>

#include <algorithm>

#include "core/SubnetUtils.h"

IpGridWidget::IpGridWidget(QWidget *parent)
    : QWidget(parent)
{
    setMouseTracking(true);
    setToolTipDuration(2000);
}

QSize IpGridWidget::sizeHint() const
{
    // 长方块平铺：行高约 14px，宽度自适应父容器
    const int rows = (m_ips.size() + m_cols - 1) / m_cols;
    const int h = (rows > 0 ? rows * 15 : 60) + 28; // 行高14+间距1 + 底部统计
    return QSize(600, qBound(120, h, 420));
}

void IpGridWidget::setIps(const QVector<quint32> &ips)
{
    m_ips = ips;
    m_states.fill(static_cast<quint8>(StateUnknown), ips.size());
    m_aliveCount = 0;
    m_freeCount = 0;
    m_hover = -1;
    update();
}

int IpGridWidget::indexOf(quint32 ip) const
{
    const auto it = std::lower_bound(m_ips.cbegin(), m_ips.cend(), ip);
    if (it != m_ips.cend() && *it == ip)
        return static_cast<int>(it - m_ips.cbegin());
    return -1;
}

void IpGridWidget::markState(quint32 ip, State s)
{
    const int i = indexOf(ip);
    if (i < 0 || i >= m_states.size()) return;
    if (m_states[i] == static_cast<quint8>(s)) return;

    if (m_states[i] == static_cast<quint8>(StateAlive)) --m_aliveCount;
    if (m_states[i] == static_cast<quint8>(StateFree)) --m_freeCount;
    m_states[i] = static_cast<quint8>(s);
    if (s == StateAlive) ++m_aliveCount;
    if (s == StateFree) ++m_freeCount;
    update();
}

static QColor stateColor(IpGridWidget::State s)
{
    switch (s) {
    case IpGridWidget::StateAlive: return QColor(0x4C, 0xAF, 0x50); // 亮绿
    case IpGridWidget::StateFree:  return QColor(0xC8, 0xE6, 0xC9); // 浅绿
    case IpGridWidget::StateSelf:  return QColor(0x21, 0x96, 0xF3); // 蓝
    default:                       return QColor(0x6A, 0x6A, 0x6A); // 深灰
    }
}

static const char *stateText(IpGridWidget::State s)
{
    switch (s) {
    case IpGridWidget::StateAlive: return "存活";
    case IpGridWidget::StateFree:  return "空闲";
    case IpGridWidget::StateSelf:  return "本机";
    default:                       return "未扫描";
    }
}

void IpGridWidget::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, false);

    const int pad = 4;
    const int gap = 2;
    const int statH = 18;            // 底部统计栏预留
    const int cols = m_cols;
    if (m_ips.isEmpty()) {
        p.fillRect(rect(), QColor(0xF0, 0xF0, 0xF0));
        p.setPen(QColor(0x88, 0x88, 0x88));
        p.drawText(rect(), Qt::AlignCenter, QStringLiteral("扫描后显示网段占用"));
        return;
    }

    const int rows = (m_ips.size() + cols - 1) / cols;
    const int availW = qMax(0, width() - pad * 2);
    const int availH = qMax(0, height() - pad * 2 - statH);
    const int cellW = qMax(8, (availW - gap * (cols - 1)) / cols);
    const int cellH = qBound(8, (availH - gap * (rows - 1)) / rows, 26);

    for (int i = 0; i < m_ips.size(); ++i) {
        const int r = i / cols;
        const int c = i % cols;
        const int x = pad + c * (cellW + gap);
        const int y = pad + r * (cellH + gap);

        const State s = static_cast<State>(m_states.at(i));
        p.fillRect(QRect(x, y, cellW, cellH), stateColor(s));

        // 格内数字：IP 尾段（/24 网段为 .1~.254）
        if (m_showNumbers && cellW >= 14 && cellH >= 10) {
            QColor textColor;
            switch (s) {
            case StateAlive: textColor = QColor(0xFF, 0xFF, 0xFF); break;
            case StateFree:  textColor = QColor(0x2E, 0x7D, 0x32); break;
            case StateSelf:  textColor = QColor(0xFF, 0xFF, 0xFF); break;
            default:         textColor = QColor(0xB5, 0xB5, 0xB5); break;
            }
            QFont f = p.font();
            f.setPointSizeF(qBound(6.5, cellW / 4.6, 10.0));
            f.setBold(s == StateAlive || s == StateSelf);
            p.setFont(f);
            p.setPen(textColor);
            p.drawText(QRect(x, y, cellW, cellH), Qt::AlignCenter,
                       QString::number(m_ips.at(i) & 0xFF));
        }

        if (i == m_hover) {
            p.setPen(QPen(QColor(0x20, 0x20, 0x20), 2));
            p.drawRect(x, y, cellW, cellH);
        }
    }

    // 底部统计
    p.setPen(QColor(0x44, 0x44, 0x44));
    const QFont f = p.font();
    p.setFont(QFont(f.family(), qMax(7, f.pointSize() - 2)));
    p.drawText(QRect(pad, height() - 16, width() - pad * 2, 14), Qt::AlignCenter,
               QStringLiteral("占用 %1 / %2").arg(m_aliveCount).arg(m_ips.size()));
}

void IpGridWidget::mouseMoveEvent(QMouseEvent *event)
{
    // 网格为空（未扫描）时直接返回，避免 rows=0 除零崩溃
    if (m_ips.isEmpty()) {
        if (m_hover >= 0) {
            m_hover = -1;
            update();
        }
        return;
    }

    const int pad = 4, gap = 2;
    const int statH = 18;
    const int cols = m_cols;
    const int rows = (m_ips.size() + cols - 1) / cols;
    const int availW = qMax(0, width() - pad * 2);
    const int availH = qMax(0, height() - pad * 2 - statH);
    const int cellW = qMax(8, (availW - gap * (cols - 1)) / cols);
    const int cellH = qBound(8, (availH - gap * (rows - 1)) / rows, 26);

    const int c = (event->pos().x() - pad) / (cellW + gap);
    const int r = (event->pos().y() - pad) / (cellH + gap);
    const int idx = r * cols + c;
    if (idx >= 0 && idx < m_ips.size() && event->pos().x() >= pad
        && event->pos().y() >= pad) {
        if (idx != m_hover) {
            m_hover = idx;
            update();
        }
        const State s = static_cast<State>(m_states.at(idx));
        QToolTip::showText(event->globalPosition().toPoint(),
                           QStringLiteral("%1  %2")
                               .arg(SubnetUtils::ipToString(m_ips.at(idx)),
                                    QString::fromUtf8(stateText(s))),
                           this);
    } else if (m_hover >= 0) {
        m_hover = -1;
        update();
    }
}

void IpGridWidget::leaveEvent(QEvent *)
{
    m_hover = -1;
    update();
}
