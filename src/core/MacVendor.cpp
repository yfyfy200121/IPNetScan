#include "core/MacVendor.h"

#include <QFile>
#include <QStringConverter>
#include <QStringList>
#include <QTextStream>

MacVendor &MacVendor::instance()
{
    static MacVendor inst;
    return inst;
}

MacVendor::MacVendor()
{
    load();
}

void MacVendor::load()
{
    // 资源随 netscan_core 静态库分发：必须显式注册，否则链接器会
    // 丢弃未引用的 qrc 目标文件（经典静态库资源坑）
    Q_INIT_RESOURCE(resources);

    QFile f(QStringLiteral(":/data/mac_prefixes.txt"));
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        qWarning("MacVendor: cannot open :/data/mac_prefixes.txt");
        return;
    }

    QTextStream ts(&f);
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
    ts.setEncoding(QStringConverter::Latin1);
#endif
    QString line;
    while (ts.readLineInto(&line)) {
        const int tab = line.indexOf(QLatin1Char('\t'));
        if (tab <= 0) continue;
        const QString prefix = line.left(tab).trimmed().toUpper();
        const QString vendor = line.mid(tab + 1).trimmed();
        if (prefix.size() < 6 || prefix.size() > 9) continue;
        m_map.insert(prefix, vendor);
    }
}

QString MacVendor::lookup(const QString &mac) const
{
    if (mac.size() < 8) return QString();

    // 去分隔符，取大写十六进制
    static const QString seps = QStringLiteral(":-. ");
    QString digits;
    digits.reserve(12);
    for (const QChar c : mac) {
        if (!seps.contains(c))
            digits.append(c.toUpper());
        if (digits.size() >= 9) break; // 最多用到前 9 位
    }
    if (digits.size() < 6) return QString();

    // 从长到短尝试（MA-L 9 位 / MA-M 7~8 位 / MA-S 6 位）
    for (int len = qMin(9, digits.size()); len >= 6; --len) {
        const auto it = m_map.constFind(digits.left(len));
        if (it != m_map.constEnd())
            return it.value();
    }
    return QString();
}
