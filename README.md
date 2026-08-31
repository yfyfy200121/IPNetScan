# IPNetScan — IP 网段存活扫描工具

![version](https://img.shields.io/badge/version-1.4.1-blue)
![license](https://img.shields.io/badge/license-MIT-green)
![platform](https://img.shields.io/badge/platform-Windows-0078D4)
![language](https://img.shields.io/badge/language-C%2B%2B%20%2F%20Qt-orange)

基于 C++ / Qt 开发的局域网 IP 存活扫描工具，参考 nmap 的探测原理与
SoftPerfect NetScan 的交互形态，面向公司运维场景：**快速摸清网段内
哪些 IP 在线、是什么设备**。

> ⚠️ **用途与免责声明**：本工具仅用于你**拥有合法管理权限**的网络。
> 请遵守当地法律法规，勿对未授权网络进行扫描。使用者须自行承担一切
> 因不当使用产生的法律与合规责任。

## 界面预览

![IPNetScan 扫描界面](docs/screenshot.png)

## 简介

IPNetScan 是面向运维日常巡检的局域网存活扫描器。它把 nmap 的探测思路
（ICMP + ARP 双通道判定、内嵌 OUI 厂商库、服务指纹识别）封装进一个
**开箱即用的图形界面**，让你不必记命令行参数，也能在几秒内摸清一个
网段里：

- 哪些 IP 在线、哪些空闲（含占用热力图）
- 每台设备的主机名、MAC、厂商、操作系统
- 开放了哪些端口、跑着什么服务

既能用 GUI 点选扫描、排序、筛选、导出 CSV，也能用附带的 `netscan-cli`
把结果输出成表格 / JSON / CSV，直接写进巡检脚本。右键任意主机还可以
编辑 MAC 与备注，按设备资产沉淀信息。

## 目录

- [核心特性](#核心特性)
- [IPv6 发现](#ipv6-发现)
- [跨网段 MAC 补全](#跨网段-mac-补全)
- [目标语法](#目标语法)
- [构建](#构建)
- [CLI 用法](#cli-用法)
- [架构一览](#架构一览)
- [数据来源](#数据来源)
- [许可](#许可)

## 核心特性

- **双通道存活判定**（nmap 同款思路）
  - ICMP echo 扫荡（Windows 原生 `IcmpSendEcho`，**无需管理员权限**）
  - ARP 表合并：Windows 防火墙默认丢弃入站 ICMP，但同网段通信必留
    ARP 记录，借此发现" ping 不通但实际在线"的主机；对 ICMP 存活但
    ARP 无记录的主机会补一轮短 ping 触发 ARP 解析再合并
- **主机属性富化**：主机名（反向 DNS + NetBIOS）、MAC 地址、厂商（内嵌
  nmap 官方 mac-prefixes 数据库，52085 条）、系统类型（TTL + 端口 +
  NetBIOS 后缀综合推测）、TTL、延迟、开放端口探测
- **规模友好**：QThreadPool 并行扫荡（默认 64 线程，可调至 512），
  /24 网段秒级完成，支持最大 /18 网段（262144 地址）
- **NetScan 风格界面**：网卡一键扫描、实时进度、可排序过滤的存活
  网格、右键复制 / ping、CSV 导出（Excel 友好）
- **漏报补扫**：对未存活 IP 自动多轮重试（默认 2 轮补扫，可配 0~5），
  降低单次丢包造成的漏报
- **设备备注**：右键任意主机可编辑 MAC 与备注；备注以 MAC 稳定关联、
  跨扫描保留（无 MAC 的主机自动按 IP 兜底），备注列支持双击直接改
- **附赠 CLI**（`netscan-cli`）：表格 / JSON / CSV 三种输出，便于
  脚本化巡检
- **IPv6 发现**：IPv6 子网地址空间达 2^64，无法像 IPv4 那样"扫整个网段"。
  改用"发现"范式——NDP 邻居缓存（零流量读取本机 IPv6 邻居表）与多播
  ICMPv6（`ff02::1` 一发即可收到同链路所有主机回应）双路并发，快速列出
  链路内存活的 IPv6 主机及其 MAC（详见 [IPv6 发现](#ipv6-发现)）

## IPv6 发现

IPv6 的 `/64` 子网有 2^64 个地址，沿用 IPv4「扫整个网段」的思路完全不可行
（即便 10 亿包/秒也要约 584 年）。因此 IPv6 采用**「发现」而非「扫荡」**的范式，
走两条**极低流量**路径：

- **NDP 邻居缓存（零流量）**：读取本机 IPv6 邻居表
  `GetIpNetTable2(AF_INET6)`，等价于 IPv4 的 ARP 表，可直接拿到
  `IPv6 + MAC + 接口索引`，**完全不发包**，最安全。
- **多播 ICMPv6（1 个包发现同链路全部主机）**：向 `ff02::1`
  （链路本地范围内所有节点）发 1 个 echo request，同链路所有主机会各自回
  echo reply；Windows 侧用 `Icmp6SendEcho2` + `Icmp6ParseReplies` 收集多个回应。

关键约束：ICMPv6 必须显式指定**源地址**，且对 link-local 目标必须带正确的
`sin6_scope_id`（接口索引），否则发包直接失败——这与 IPv4 不同。本模块只负责
「发现存活的 IPv6 主机」，**不改动任何 IPv4 链路**，避免回归风险。

CLI 启用：加 `--ipv6` 即可（目标可空，自动发现本机所有 IPv6 接口）；
`--ipv6-mode ndp|multicast|both`（默认 `both`，两种都做）。JSON 输出会额外带
`ipv6Hosts` / `ipv6Alive` 字段，便于自动化消费。

> 注：IPv6 发现目前为 **Windows 实现**（依赖 `GetIpNetTable2` 与 `Icmp6SendEcho2`）。

## 跨网段 MAC 补全（SNMP）

ARP 是二层协议，**本机 ARP 表只能解析本机所在广播域（同网段）的 MAC**。
因此跨网段扫描（例如从 `192.168.80.x` 扫 `192.168.53.x`）时，本机 ARP 永远
拿不到对方网段 MAC —— 这是 TCP/IP 固有限制，并非工具 bug。

要拿跨网段 MAC，唯一可靠的途径是 **SNMP 查询核心三层交换机的 ARP 表**
（`ipNetToMediaTable`）。工具已内置该能力：

- **自动发现**：扫描时自动把**本机默认网关**加入 SNMP 候选（核心三层交换机
  几乎就是默认网关，持有所有 VLAN 的 ARP 表），并额外尝试目标网段 `.1` / `.254`
  及扫描中 TTL≥250 的"类网络设备"主机。
- **团体字**：默认依次尝试 `public` / `private`；若公司改过团体字，请在 GUI
  的「SNMP community」框填写，或 CLI 用 `--snmp-community <团体字>`。
- **手动指定核心交换机**：若自动发现仍拿不到，用 GUI「SNMP 服务器」框或
  CLI `--snmp-server <管理IP>` 直接指定核心 / 汇聚交换机管理 IP。

前提：核心交换机需开启 SNMP（UDP 161）且本机可路由访问其管理 IP；
否则跨网段 MAC 将无法补全（仅能拿到本机网段内的）。

## 目标语法

| 写法 | 含义 |
|------|------|
| `192.168.1.0/24` | CIDR 网段 |
| `10.0.0.1-10.0.0.254` | 完整范围 |
| `10.0.0.1-254` | 尾段简写 |
| `192.168.1.1` | 单 IP |

多个目标用逗号或空格分隔，可混合使用。

## 构建

依赖：Qt 6（或 Qt 5）+ MinGW / MSVC + CMake ≥ 3.16。

```
build.bat          （Windows，Qt 安装在 D:\Qt 时开箱即用）
```

或手动：

```
cmake -G Ninja -B build -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_PREFIX_PATH=D:/Qt/6.8.2/mingw_64 \
      -DCMAKE_C_COMPILER=D:/Qt/Tools/mingw1310_64/bin/gcc.exe \
      -DCMAKE_CXX_COMPILER=D:/Qt/Tools/mingw1310_64/bin/g++.exe
cmake --build build
```

产物：`build/IPNetScan.exe`（GUI）、`build/netscan-cli.exe`（CLI）。

## CLI 用法

```
netscan-cli [选项] <目标...>

  --timeout <ms>        ICMP 超时（默认 300）
  --threads <n>         并发线程数（默认 64）
  --retries <n>         漏报补扫轮数（默认 2，0 = 仅扫一轮）
  --no-arp              跳过 ARP 合并
  --no-dns              跳过反向 DNS
  --no-netbios          跳过 NetBIOS 探测（UDP 137）
  --no-snmp             跳过 SNMP 网关 ARP 查询（跨网段 MAC）
  --snmp-community <c>  SNMP 团体字（默认自动试 public/private）
  --snmp-server <ip>    手动指定 SNMP 服务器（核心交换机管理 IP）
  --ports <list>        TCP 端口探测，如 80,443,3389
  --port-timeout <ms>   端口探测超时（默认 300）
  --csv <file>          导出 CSV
  --json                JSON 输出（管道/自动化消费）
  --progress            进度输出到 stderr
  --ipv6                启用 IPv6 发现（NDP 邻居缓存 + 多播 ICMPv6）
  --ipv6-mode <mode>    ndp（零流量读邻居缓存）/ multicast（多播探测）/ both（默认）
```

示例：

```
netscan-cli 192.168.1.0/24
netscan-cli --json --ports 80,443,3389 10.0.0.1-254
netscan-cli --csv out.csv 172.16.0.0/22
netscan-cli --ipv6                                  # 仅 IPv6 发现（目标可空）
netscan-cli --ipv6 --ipv6-mode ndp 192.168.1.0/24   # IPv4 + IPv6 并行扫描
```

## 架构一览

```
src/
├── core/                    纯逻辑层（CLI 可独立复用）
│   ├── SubnetUtils          目标解析（CIDR/范围/简写）
│   ├── PingTask             ICMP 扫荡 + 富化任务（QRunnable）
│   ├── ArpCache             系统 ARP 表快照（Windows/Linux）
│   ├── MacVendor            OUI 厂商匹配（9/8/7/6 位前缀降序）
│   ├── Ipv6Discovery       IPv6 发现（NDP 邻居缓存 + 多播 ICMPv6）
│   └── ScanEngine           三阶段编排 + 并发/取消控制
└── ui/
    ├── HostTableModel       结果网格模型（按 IP 有序 + 数值排序角色）
    └── MainWindow           主界面（NetScan 风格布局）
```

三阶段扫描流程：

1. **并行 ICMP 扫荡** — 共享原子游标分发 IP，结果经 queued signal
   回主线程
2. **ARP 快照合并** — 补 MAC/厂商，发现防火墙屏蔽的主机
3. **存活主机富化** — worker 线程做反向 DNS + 端口探测

取消与隔离：每轮扫描独立 `runId` 代数 + 独立原子游标/中止标志，
停止立即以部分结果结束，迟到结果按代数丢弃。

## 数据来源

- MAC 厂商前缀：[nmap/nmap `nmap-mac-prefixes`](https://github.com/nmap/nmap)
  （清理脚本 `tools/clean_prefixes.py`，统一制表符分隔）

## 许可

[MIT License](LICENSE) © 2026 yfyfyfy200121

本工具仅用于你拥有管理权限的网络。请遵守当地法律法规，勿用于未授权扫描。
