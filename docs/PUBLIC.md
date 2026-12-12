# 两组恢复实验的公开副本

[同种子实验](../public/matched/captures.zip) 和 [受控中断实验](../public/interrupted/captures.zip) 分别包含 30 和 31 个采集窗口。每个窗口保留核心侧、ogstun 和 DN 三处 PCAP，包括没有报文的观测点。另有必要的状态字段、抓包统计、计划标签和进程事件。只保留与诊断有关的 AMF、UE、gNB 和 ping 日志行，删去的行保留空行以便按行号核对。省略 SMF 和 UPF 日志。进程号改为进程代次。

## 在干净的仓库中复核

```bash
make replay-public
python3 -m zipfile -e public/interrupted/captures.zip build/inspect-interrupted
python3 -m ntrace diagnose build/inspect-interrupted/cases/r025
python3 -m ntrace diagnose build/inspect-interrupted/cases/r026
```

TShark 和 mergecap 使用 4.4.19。第一条命令验证 [文件哈希](public.sha256)、字段替换和校验和，按原先冻结的分类器重新生成每一条预测和审计结果。输出位于 build/public 下的 matched 与 interrupted 目录。全部 PCAP 在临时目录解析，无需原始档案。

第 25 轮的两次尝试均保留。首次注册链不完整，因此保留待排查结论。重试的核心侧第 13 帧给出 5GMM 原因码 91，结合 AMF 日志第 24 行和签约快照，可确认请求 lab 与签约 internet 不一致。

## 处理边界

[处理脚本](../lab/sanitize.py) 仅针对 [两份已锁定哈希的原始实验包](windows.sha256)。早期 examples、heldout 与 endurance 数据集不在本次处理范围内。所有实验均在隔离软件网络中完成。

| 对象 | 公开处理 |
| --- | --- |
| 用户身份 | 文本只显示 UE-001 等顺序编号。NAS 中的 MSIN 和 PFCP 中的 IMSI 用对应序号构造定长测试编号，保留测试网络前缀。临时身份改用对应编号。 |
| 设备与网络实例 | 清空 IMEISV、MaskedIMEISV、PFCP 设备标识的有效数字。非零以太网地址替换为实验占位值，日志实例 UUID 和 SQN 数值移除。 |
| 鉴权材料 | NGAP SecurityKey、RAND、AUTN、AUTS、RES 与 NAS 消息认证码等字段等长清零。 |
| 用户面 | 保留内外层 IP、TEID、ICMP 方向、标识与序号，清零回显载荷。 |
| 校验 | 重新计算 IPv4、UDP、ICMP 与 SCTP CRC32c。原 NAS 完整性标签已清除，不能用副本验证鉴权或复现加密会话。 |

公开副本保留实验地址、时间戳、拓扑和窗口编号，允许与其他实验记录关联。临时身份只有 4 字节，在其他协议头和时间戳中也可能出现相同字节，验证时采用 TShark 的字段位置。发布前另对所有解包文件、预测和报告扫描原 IMSI、MSIN、编码字节串以及原设备与鉴权字段值。不发布原值与替换值的对照表。

## 一致性检查

1. 解码两份原件，校验字段位置、长度、对应用户与出现次数。只在副本上改写。保留 PCAP 记录头、帧号、长度和时间戳。
2. 重新解码公开副本并核对替换值。检查核心侧 1,494 帧、ogstun 243 帧、DN 197 帧的传输与网络层校验和。
3. 先预测再读计划标签。按窗口核对阶段、结论、原因、下一步、计数和整条时间线。将原预测中的身份按同样规则替换后，两组预测 JSON 与公开版逐字节一致。两份审计 JSON 与各自原版完全相同。见 [字段计数](../public/validation.json)。
4. 原始归档持有者可在项目根目录恢复两份私有 cases.zip，执行 `make replay-recovery` 后再执行 `python3 -m lab.sanitize` 重建公开文件。普通复核只需公开副本。
