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
