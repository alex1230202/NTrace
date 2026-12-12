# NTrace · 5G SA 会话故障诊断

从 UE 注册到首个双向 ICMP 回包，将 Open5GS、UERANSIM 日志、三处抓包和 Linux 转发状态对齐到同一条时间线。给定一轮实验目录，输出失败阶段、可复核的帧号或日志行、下一步排查动作。

[离线报告](reports/NTrace.html) · [从零复跑](docs/REPRODUCE.md) · [参考资料与上游链接](docs/SOURCES.md) · [复测指标](reports/heldout/metrics.json) · [连续运行指标](reports/endurance/metrics.json)

## 先复核一次诊断

使用 Python 3.10+ 和 TShark 4.4.19。在仓库根目录运行以下命令。HTML 报告可下载后在浏览器打开。

```bash
python3 -m ntrace diagnose heldout/r001
python3 -m ntrace diagnose heldout/r002
make test
make replay
```

**为什么两次 ping 都 100% 丢包，只有一次能判定缺回程路由？** r001 的核心侧第 11 帧同时含 Registration Complete 和 PDU 请求，第 16 帧确认 Accept 并分配 10.45.0.2。第 25 帧内层 ICMP 的 ID 333、序号 1，与 ogstun 和 DN 两处第 1 帧一致。三个请求都抵达 DN，但在 DN 执行到 UE 的路由查询返回不可达。r002 也没有回复，路由却明确经 198.51.100.1。此时工具停在 DN 应答阶段，建议检查主机 ICMP 响应策略。

| 实测样本 | 关键证据 | 处理方向 |
| --- | --- | --- |
| [r004](heldout/r004) | 第 11 帧请求 media，签约 internet，第 13 帧 5GMM Status 91，AMF 日志第 24 行确认 | 核对同一 SUPI、SST 下的 DNN 与 UE 的 APN |
| [r005](heldout/r005) | 会话建立，N3 与 ogstun 各 4 次请求，DN 收到 0 次。ip_forward 为 0 | 恢复 UPF 所在网络空间的 IPv4 转发并复测 |
| [r001](heldout/r001) | DN 收到全部请求，回程查路失败 | 补齐到 10.45.0.0/16 的路由 |
| [r002](heldout/r002) | 4 次请求到达，回程路由存在，DN 无回复 | 保留根因判断，检查响应策略 |
| [r007](heldout/r007) | 首次往返经过 core #21、tun #1、dn #1/#2、tun #2、core #22 | 确认双向通流 |

## 实验拓扑

一台无外网网卡的 QEMU 虚拟机。UE 和 DN 各有独立 Linux 网络命名空间。gNB 与 5GC 运行在来宾机主网络空间，N2、N3、N4 在 lo 采集。DN 使用直连 veth 和显式回程路由，避免 SNAT 掩盖回程故障。

```mermaid
flowchart TD
  U["UE · uesimtun0"] -->|模拟无线链路| G["UERANSIM gNB"]
  G -->|N2 · NGAP / NAS| A["Open5GS AMF"]
  A -->|经 SCP| S["SMF"]
  S -->|N4 · PFCP| P["UPF"]
  G <-->|N3 · GTP-U| P
  P <-->|解封装与封装| T["ogstun · 10.45.0.1"]
  T <-->|Linux IPv4 转发| D["DN · 198.51.100.2"]
```

**版本**　Open5GS 2.8.0、UERANSIM 3.2.7、MongoDB 7.0.50、Linux 6.12.117、QEMU 10.0.13。签约数据从实验库读取。转发开关、路由来自探测时的内核状态。分类器不读取故障注入参数和 labels.csv。判定基于同一实验窗口内的多源证据。

## 留出测试与一次真实的中断

先用开发窗口编写规则，在 [冻结记录](docs/freeze.sha256) 中保存分析器和采集脚本哈希，再采集下列两组数据。两组使用相同分析器，均按轮计数。每组正常、DNN 错配、关闭转发、缺回程路由和 DN 静默各计划 6 轮。脚本打乱顺序，改变实验 IMSI、探测包长度与数量。每一轮包含三份 PCAP。主任务分母为正常加三类故障，静默另计。

| 指标 | 首次连续运行 | 分两次冷启动复测 |
| --- | ---: | ---: |
| 正常及目标场景错分或拒判 | 5/24（20.8%） | 0/24 |
| 上述场景给出明确结论 | 19/24 | 24/24 |
| 已给出结论中的错分 | 0/19 | 0/24 |
| 目标故障正确定位 | 13/18 | 18/18 |
| 正常或静默被误报为目标故障 | 0/12 | 0/12 |
| 静默组正确定位到 DN 应答阶段 | 5/6 | 6/6 |

首批使用种子 912126。第 25 轮出现 [nr-gnb 段错误](endurance/kernel.log)，[AMF 日志第 25 行](endurance/r025/amf.log) 记录 N2 断开，[tcpdump](endurance/r025/core.stats) 记录内核丢包 31 个。分析器拒绝使用残缺证据。随后 5 轮停在注册前，其中第 28 轮原计划为静默组。共 6 个窗口提前停止，全部保留。首批表格按计划标签计数，包括尚未触发预定故障的窗口。

重建脚本将每次启动限制为最多 15 轮。复测在新启动的两台虚拟机实例内依次完成，种子为 88317、41239，映射见 [boots.csv](heldout/boots.csv)。这是对长运行异常的隔离措施，尚未定位或修复上游 gNB 进程崩溃的代码原因。复测覆盖相同软件栈和拓扑下的新增抓包，样本规模不支持推断生产网络误判率。

## 项目入口

- [采集器](lab/collect.py) 管理测试用户、三点抓包、故障注入、状态读取和轮间恢复。
- [诊断器](ntrace/engine.py) 解析 TShark 字段，按 RAN UE ID、PSI、UE 地址和 ICMP 标识关联。注册未完成、采集丢包或证据冲突时返回 unknown。
- [评估入口](ntrace/__main__.py) 在读取标签前写出预测，生成混淆矩阵、覆盖率和逐类误报。每项计数数组按分子、分母排列。
- [测试](tests/test_engine.py) 包含更改目录名、删失抓包、篡改 ICMP ID、地址冲突、多故障和评估分母等反例。
- [校验清单](docs/data.sha256) 覆盖 5 轮开发样本、30 轮连续运行和 30 轮分批复测。说明文档列出从源码构建、单轮排查和复测命令。
