# 金融大模型国密安全代理（GMProxy）

GMProxy 在客户端与 OpenAI 兼容上游之间提供国密保护。客户端使用 SM2 建立会话，通过 SM4-GCM 记录发送请求和接收普通或 SSE 响应。网关检查重放、虚拟密钥和客户端授权，识别输入风险，并向配置的模型路由转发请求。

## 快速开始

在 Linux amd64 或 WSL2 的 Linux 文件系统中克隆仓库。准备 Go 1.27、GCC、make、Perl、Python 3.10+、curl 和 flock。首次构建会下载 Go 模块和固定提交的 Tongsuo 源码，并校验源码包 SHA-256。

```bash
bash deploy/wsl2-build.sh all
bash deploy/wsl2-demo.sh
TONGSUO_ROOT="$PWD/bin/tongsuo-linux-amd64" python3 -B tests/acceptance/run_real_stack.py --smoke-only
```

第一条命令构建 gateway、admin、mockllm、auditverify。第二条命令验证 mock 上游。最后一条启动临时真实网关、Admin、国密适配器和合成上游，执行 SM2 握手、非流式请求和 SSE 请求。详细的本地服务、容器及离线包命令见 [BUILD.md](BUILD.md)。

## 当前实现

- 虚拟密钥通过 Admin 签发和撤销，网关按会话签名客户端对应的应用、用户及模型授权。虚拟密钥的 QPS 与日配额限制由网关执行。
- L1 在转发前检查输入。PII 默认阻断，可设置 `GM_PII_ACTION=mask` 替换命中字段。上游凭据按配置和目标地址注入。
- Admin 与数据面写入独立的哈希链审计文件，供 `auditverify` 检查。审计记录保留有限元数据。
- L2 异步检测、熔断与独立指标端口仍有运行集成限制。Admin 策略管理与网关的跨进程策略更新边界见 [BUILD.md](BUILD.md)。

## 已验证

- Linux amd64（WSL2）构建、25 个 Go 包的测试和 go vet 通过。
- SM2 握手、加密 JSON 和 SSE 对话、模型授权、PII 掩码及虚拟密钥配额通过端到端验证。
- 数据面和管理面的审计日志均通过 auditverify 校验。

## 部署边界

默认服务绑定回环。非回环明文监听会被拒绝，外部访问需配置服务端 TLS。Admin 使用独立身份，客户端需从可信渠道取得固定的网关 SM2 公钥。请在运行时提供密钥材料和凭据。

详见 [协议格式](docs/wire-format.md)、[安全策略](SECURITY.md) 和 [构建与运行](BUILD.md)。项目采用 [Apache License 2.0](LICENSE)，原生依赖来源和校验值见 [构建与运行](BUILD.md)。
