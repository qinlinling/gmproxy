# Linux amd64 离线运行包

发布工作流产出 `gmproxy-linux-amd64.tar.gz` 和 `SHA256SUMS`。在下载目录验证并解包。

```bash
sha256sum -c SHA256SUMS
tar -xzf gmproxy-linux-amd64.tar.gz
cd gmproxy-linux-amd64
ldd ./gateway
```

目录内的 `manifest.json` 记录来源提交、工作树状态、生成信息与每个文件的 SHA-256。四个程序随附原生动态库、Tongsuo 上游许可证和源码来源记录和默认策略。运行需要glibc 兼容构建机的 Linux amd64 系统。将程序与相邻的 `lib/` 目录一起保留。

在三个终端分别运行以下命令。先从受保护的环境注入 `GM_MASTER_KEK`、`GM_AUDIT_USER_SALT`、`GM_ADMIN_BASIC_USER` 和 `GM_ADMIN_BASIC_PASSWORD` 或 `GM_ADMIN_BASIC_PASSWORD_FILE`。共享配置和状态路径请使用同一组值。

```bash
./mockllm -addr 127.0.0.1:9001
./admin
./gateway
```

```bash
curl -fsS http://127.0.0.1:8443/healthz
./auditverify -file runtime/audit/audit.jsonl
```

注册客户端、配置策略和 TLS 的步骤见源码仓库的 `BUILD.md`。如需执行真实链路冒烟，请在源码树运行 `TONGSUO_ROOT="$PWD/bin/tongsuo-linux-amd64" python3 -B tests/acceptance/run_real_stack.py --smoke-only`。离线包工作流运行 Go 测试、静态检查与 mock 冒烟。
