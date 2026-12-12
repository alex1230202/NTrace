# 从空实验网复跑

## 1　离线分析

在 Debian 13 x86-64 上安装 Python 3、make、tshark。已用 TShark 4.4.19 和 Python 3.12 验证。分析已有 PCAP 无需 root 或实时抓包权限。

```bash
sudo apt-get update
sudo apt-get install -y python3 make tshark
make test
make replay
python3 -m ntrace diagnose examples/r004
```

报告与逐轮 JSON 位于 build/replay 和 build/endurance。新版本若更改 NAS 字段名，请先看 TShark 标准错误。程序按实验室 NEA0 配置开启 null_decipher。启用了非空加密的生产抓包需要另外的解码条件。

## 2　从头启动真实网元

在独立的 Debian 13 amd64 工作环境中执行，建议 8 GiB 内存、4 GiB 空闲磁盘和 4 个 CPU 线程。使用无空格的项目路径。编译、启动及抓包用普通用户。虚拟机没有外网网卡，使用 QEMU TCG、4 个虚拟 CPU 和 4 GiB 内存。宿主安装项补齐构建工具和动态库。

```bash
sudo apt-get install -y build-essential cmake curl ca-certificates xz-utils \
  python3 python3.13 iproute2 libyaml-0-2 libcurl3t64-gnutls libcurl4t64 \
  libatomic1 libnghttp2-14 libsasl2-2 qemu-system-x86 tshark
bash lab/rebuild.sh 43177 1
```

第一个参数指定种子，第二个参数指定每类重复次数，范围为 1 至 3。每批使用全新种子与目录。运行期间请勿并行启动另一个构建或改动脚本。首次运行从上游下载 sources.lock 中的组件，逐一核对 SHA-256，再解包到 build/pkg 和编译 UERANSIM。缓存位于 build/cache。若上游撤下旧包，按锁文件的哈希取回原版本放入缓存。锁定内容不含宿主提供的系统库，复现实验关注逐轮结果和报文顺序，时间戳、地址分配与 TEID 会重新生成。

脚本在来宾机内启动临时 MongoDB、11 个 5GC 网元和 gNB。每轮创建一名测试用户并读回签约，启动三个 tcpdump，检查开始监听后启动 UE。建立会话后再切换转发或路由，读取实际内核状态，绑定 uesimtun0 发起 3 至 5 次 ICMP 探测，最后恢复转发、路由和应答设置。退出虚拟机后保留 build/batch-43177/cases 与 report。不要在宿主单独执行 guest.sh、start.sh 或 collect.py。

## 3　复测两次冷启动

```bash
bash lab/rebuild.sh 88317 3
bash lab/rebuild.sh 41239 3
python3 lab/combine.py build/fresh build/batch-88317 build/batch-41239
python3 -m ntrace evaluate build/fresh -o build/fresh-report --check
```

保留每个批次，包括未通过的窗口。合并器校验目录与标签逐一对应，boots.csv 追溯原始编号。评估器先保存所有预测再打开 labels.csv。单轮分析只读 state.json、UE/AMF 日志、ping 结果、三份 PCAP 和 tcpdump 统计。SMF、UPF 和 gNB 日志供人工复核。

## 4　手工在 Wireshark 对照

在 NAS-5GS 协议首选项启用空算法解码。等效命令如下。

```bash
tshark -n -o nas-5gs.null_decipher:TRUE -r examples/r002/core.pcap \
  -Y 'nas-5gs || pfcp' -T fields -e frame.number -e frame.time_epoch \
  -e nas-5gs.mm.message_type -e nas-5gs.sm.message_type \
  -e nas-5gs.cmn.dnn -e nas-5gs.mm.5gmm_cause
for point in core tun dn; do
  tshark -n -r examples/r004/$point.pcap -Y icmp -T fields \
    -e frame.number -e ip.src -e ip.dst -e gtp.teid -e icmp.type -e icmp.ident -e icmp.seq
done
```

同一 SCTP 帧可以承载 Registration Complete 和 PDU 请求，解析时保留多值。以 RAN UE NGAP ID 和 PSI 约束单会话，按 Accept 中的 IPv4 地址和 UE TUN 日志核对身份。三处 ICMP 按内层源/目的、标识符、序号和方向关联。TEID 只在 N3 存在，上下行取值可以不同。PFCP 成功说明已建立转发控制状态，双向通流仍需核对 UE 收包与三处请求、回复。

## 5　适用范围

限定为单 UE、单 PDU 会话、SST 1、IPv4、无 NAT、固定 DN 的 ICMP 实验。多个并发 UE、DNN 别名、跨时钟抓包、部分回包、截断文件都需要额外归并或校时。诊断使用运行时快照，单凭一份 N3 抓包无法唯一地区分转发关闭与回程缺路由。脚本对内核抓包丢包、材料缺失及相互矛盾的证据保留判断。

## 6　中断恢复复现

公开仓库提供新增两组实验的脱敏抓包、日志和报告。使用 TShark 4.4.19、Python 和 Make 复核原留出集并重算新增实验指标。

```bash
make test
make replay
make recovery
make replay-public
```

第三条命令校验冻结脚本，并从 outcomes.csv 重算各计分口径的混淆矩阵、误报与拒判。它只读取类别数据。

最后一条命令对公开脱敏版执行字段和校验和检查，重新分析 183 份 PCAP，核对所有窗口的预测。详见 [公开副本](PUBLIC.md)。

如果持有单独交付的 NTrace-Recovery-Evidence.zip，将其解压到仓库根目录，再运行 `make replay-recovery`。这一步校验两个压缩包，分别解压到临时目录，重新读取每一份新增 PCAP。先输出全部窗口的预测，再读取计划标签和进程记录，校验场景次序、重试关系、NG Setup、逐窗口预测哈希和审计结果。输出目录为 `build/recovery/{matched,interrupted}`，其中 `index.html` 可以直接打开。关闭程序后临时解压的原始数据自动清理。

如需查看一次中断的具体证据，直接在新目录中解压公开版。

```bash
python3 -m zipfile -e public/interrupted/captures.zip build/inspection
python3 -m ntrace diagnose build/inspection/cases/r025
python3 -m ntrace diagnose build/inspection/cases/r026
```

从源码复现时先按第 2 节安装依赖，在未使用过以下批次目录的工作区执行。原模式每次至多 15 轮。设置 NT_INTERRUPT 启用监控，0 表示不主动中断，1 至总轮数指定受控退出的计划轮次。监控模式每次至多 30 轮。

```bash
NT_INTERRUPT=0 bash lab/rebuild.sh 912126 6
NT_INTERRUPT=25 bash lab/rebuild.sh 694512 6
```

两次启动各用一台隔离的虚拟机。采集脚本只在来宾机内执行。两组分别运行后，查看每组的 `cases/events.jsonl`、`cases/gnb-*.log` 和 `report/audit.json`。重新采集的时间戳、进程号、收包时序和判定可能变化。严格哈希比对只用于随仓库发布的同一份抓包。

### 恢复机制

1. 监控器启动自己的 gNB 子进程，等候本次进程日志中的 NG Setup 成功，再开始采集。
2. 在采集前后读取进程状态。若在窗口外检测到退出，先重建连接再进行下轮。若在窗口内退出，保留原窗口、实际退出状态和计划标签，针对同一故障条件使用新测试用户补采一次。新的用户、包长等参数继续从随机序列生成。
3. 只按进程状态决定重试。诊断器的结论、ping 成败和计划标签均不能触发重试。若同轮第二次退出、全程超过三次重启或 NG Setup 超时，停止批次，保留已有证据。
4. 第 25 轮测试在 UE 日志文件出现后向该实验的 gNB 子进程发送一次 SIGTERM。采集器仍等待本窗口结束，所以端到端恢复时间包含 UE 等待与清理。使用来宾机单调时钟，记录的是监控器观测到的时间。进程未退出但失去响应属于另一类问题。
5. 独立保留首次、全部窗口和每轮末次三种计数。监控模式命令的通过条件是所有计划轮的末次尝试正确，包括静默组定位正确，且事件日志和标签完整。首次失败会在审计报告单列。

### 数据字段

| 文件 | 内容 |
| --- | --- |
| cases/events.jsonl | 单调时钟、进程代次、窗口编号、计划轮次、尝试序号和退出状态 |
| cases/labels.csv | 每个采集窗口的计划场景。注册中断时，预定故障可能尚未触发 |
| cases/gnb-N.log | 第 N 个进程的独立日志，便于排除旧日志中的成功标记 |
| report/audit.json | slots 将计划轮次映射到全部尝试，first、all_windows、final 分别给出三套统计 |
| report/predictions.json | 在读取场景标签之前写入的诊断结果，含指向原始帧与日志的时间线 |
