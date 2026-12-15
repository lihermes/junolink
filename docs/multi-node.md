# JunoLink 多 PC 节点设计（预留，未部署）
- 每节点独立 JunoLink 实例：独立令牌、独立 roots、独立 Tailscale 主机名（如 tool2.tailnet.ts.net）。
- 配置预留：config.nodes = [{name, host, port, capabilities:[codex,agy,git], roots:[...]}]，当前版本忽略该字段。
- 调度：Juno 侧按节点队列深度（/status queuedJobs+runningJobs）与能力标签选空闲节点；同工程任务固定同一节点（工程文件不跨机同步）。
- 安全：节点间不互信、不转发令牌；每节点单独注册连接器或 helper --node 参数切换 host。
- 前置条件：第二台 PC 装 Tailscale+Node+各工人 CLI 登录，复制 junolink.js 与看门狗，改 config 的 roots/token/port。
- 风险：工程文件一致性、额度分散、证书各自续期（看门狗已自动）。
