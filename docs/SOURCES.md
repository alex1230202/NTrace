# 上游与参考资料

| 来源 | 本项目如何使用 |
| --- | --- |
| [Open5GS 官方排障文档](https://open5gs.org/open5gs/docs/troubleshoot/01-simple-issues/) | 核查服务、日志、SCTP、签约、隧道与 IP 转发 |
| [Open5GS Quickstart](https://open5gs.org/open5gs/docs/guide/01-quickstart/) | 5GC 组件、网络配置和用户面。实验采用可控 DN 静态路由，省去互联网和 NAT |
| [Open5GS v2.8.0](https://github.com/open5gs/open5gs/tree/v2.8.0) · [AMF 的 DNN 处理](https://github.com/open5gs/open5gs/blob/v2.8.0/src/amf/gmm-handler.c#L1417) | 对照 AMF 拒绝原因与实测日志 |
| [open5gs-dbctl](https://github.com/open5gs/open5gs/blob/v2.8.0/misc/db/open5gs-dbctl) | 参考订户文档结构，以 PyMongo 写入独立实验库并读回 DNN |
| [UERANSIM v3.2.7](https://github.com/aligungr/UERANSIM/tree/v3.2.7) · [构建说明](https://github.com/aligungr/UERANSIM/wiki/Installation) · [配置说明](https://github.com/aligungr/UERANSIM/wiki/Configuration) | 构建 UE/gNB，运行时基于上游 [UE](https://github.com/aligungr/UERANSIM/blob/v3.2.7/config/open5gs-ue.yaml) 和 [gNB](https://github.com/aligungr/UERANSIM/blob/v3.2.7/config/open5gs-gnb.yaml) 示例配置替换 IMSI、无线链路地址和 APN |
| [TShark 手册](https://www.wireshark.org/docs/man-pages/tshark.html) · [NAS-5GS](https://www.wireshark.org/docs/dfref/n/nas-5gs.html) · [PFCP](https://www.wireshark.org/docs/dfref/p/pfcp.html) · [GTP](https://www.wireshark.org/docs/dfref/g/gtp.html) | 字段解码与帧号；具体取值由实测 PCAP 验证 |
| [3GPP TS 24.501](https://www.3gpp.org/dynareport/24501.htm) · [TS 29.244](https://www.3gpp.org/dynareport/29244.htm) | 5GS NAS 消息与 PFCP 流程参考 |
| [Linux 网络参数](https://docs.kernel.org/networking/ip-sysctl.html) · [QEMU](https://www.qemu.org/docs/master/system/invocation.html) | IPv4 转发、ICMP 回应设置和离线虚拟机 |
| [Open5GS PPA](https://launchpad.net/~open5gs/+archive/ubuntu/latest) · [Debian](https://deb.debian.org/debian/) · [MongoDB](https://repo.mongodb.org/apt/debian/) | 精确下载路径与文件校验值见 [sources.lock](../lab/sources.lock) |

仓库包含项目代码与实验产生的抓包、日志、报告。软件包和 UERANSIM 源码在构建时从上游获取，遵循各自许可。测试 IMSI、凭据及地址均来自隔离实验环境。报告保留实验用户标识以便关联。
