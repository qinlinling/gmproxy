# 构建与运行

## Linux amd64 / WSL2

在 Linux 文件系统上检出源码，确认 `go version` 为 1.27，并安装 GCC、make、Perl、curl、Python 3.10+ 和 flock。脚本根据固定源码构建 Tongsuo/BabaSSL，在 `bin/tongsuo-linux-amd64` 保留产物与 SHA-256 清单，并在 `bin/.tongsuo-link` 生成 SDK 链接别名。Go 模块或原生源码尚未缓存时需要联网。

- 源码基于 Tongsuo `8.3-stable` 的提交 `5013daac8c892539312a8e40e3d874c170ac63f0`。 [上游提交](https://github.com/Tongsuo-Project/Tongsuo/commit/5013daac8c892539312a8e40e3d874c170ac63f0)
- 源码压缩包 SHA-256 为 `2c094773a2aed91373679060a705616d31ddf170628cf528fb48e702f095b1ca`。可用 `GMPROXY_TONGSUO_SOURCE_ARCHIVE` 提供已下载的包。 [上游压缩包](https://codeload.github.com/Tongsuo-Project/Tongsuo/tar.gz/5013daac8c892539312a8e40e3d874c170ac63f0)
- 随包保留上游 `LICENSE`、`LICENSE.original` 和 `SOURCE`。开发测试可通过 `TONGSUO_ROOT` 选择 API 兼容的自有安装，发布包始终使用固定源码构建。

```bash
bash deploy/wsl2-build.sh all
bash deploy/wsl2-test.sh
bash deploy/wsl2-demo.sh
TONGSUO_ROOT="$PWD/bin/tongsuo-linux-amd64" python3 -B tests/acceptance/run_real_stack.py --smoke-only
```

测试脚本运行 Go 单测与 vet。mock 脚本使用回环端口 `19001`，可通过 `MOCK_DEMO_PORT` 覆盖。真实链路冒烟使用本地合成数据，启动网关、Admin、国密适配器和合成上游后自动清理进程。安全验收与性能验收另行执行。

## 本地演示栈

在仅用于演示的 shell 生成临时值，然后启动服务。保留同一组值用于该测试实例的重启与 Admin 操作。

```bash
export GM_MASTER_KEK="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
export GM_AUDIT_USER_SALT="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
export GM_ADMIN_BASIC_USER=demo
export GM_ADMIN_BASIC_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
bash deploy/wsl2-up.sh
# 停止演示栈
bash deploy/wsl2-down.sh
```

监听端口为 Gateway `127.0.0.1:8443`、Admin `127.0.0.1:9090`、mock 上游 `127.0.0.1:9001`。Admin 和 Gateway 使用同一 SQLite 虚拟密钥库与撤销事件文件。环境变量可覆盖如下配置。

| 变量 | 用途 |
| --- | --- |
| `GM_VKEY_STORE`、`GM_VKEY_INVALIDATION_FILE` | 两个进程共用的数据库与撤销事件路径 |
| `GM_AUDIT_DIR`、`GM_AUDIT_USER_SALT` | 审计目录和运行期用户散列盐。Admin 写 `audit.jsonl`，网关写 `data.jsonl` |
| `GM_POLICY`、`GM_UPSTREAM_URL` | YAML 策略及本地默认上游。策略定义的模型路由使用对应策略端点 |
| `GM_CLIENT_KEYS_FILE` | 客户端 ID 到已登记 SM2 公钥的 JSON 映射 |
| `GM_CLIENT_IDENTITIES_FILE` | 可选 JSON 对象，形如 `{"demo-client":{"app":"demo-app","user":"demo-user"}}`。缺少映射时使用已签名的客户端 ID 作为应用与用户 |
| `GM_SERVER_PUBLIC_KEY_FILE` | 网关写出的 SM2 公钥路径。正式客户应通过可信渠道获得并固定公钥 |
| `GM_PII_ACTION` | `block`（默认）或 `mask` |
| `GM_UPSTREAM_AUTH_FILE` | 权限受限的运行时 JSON 文件，按名称和端点绑定专用认证值。格式为 `{"上游名":{"endpoint":"https://upstream.example","authorization":"Bearer ..."}}` |
| `GM_DATA_TLS_CERT_FILE`、`GM_DATA_TLS_KEY_FILE` | 网关 TLS 服务端证书和私钥 |
| `GM_ADMIN_TLS_CERT_FILE`、`GM_ADMIN_TLS_KEY_FILE`、`GM_ADMIN_MTLS_CA_FILE` | Admin TLS 证书、私钥及可选客户端 CA |

站点部署应从受保护的运行环境注入凭据，Admin 可用 `GM_ADMIN_BASIC_PASSWORD_FILE` 读取密码。开启 TLS 时为 WSL 脚本提供匹配证书的 `GM_DATA_HEALTH_URL`、`GM_ADMIN_HEALTH_URL` 和相应系统信任链。审计文件可通过 `auditverify -file <路径>` 核验。

Admin 提供策略操作接口。独立网关进程的策略变更请核对已加载版本，使用受控重启确认生效。L2 异步检测、熔断和指标处于部分集成状态。两个链式日志按单写者部署，未提供多副本共享文件的写入协调。此处演示入口面向单机。

## Docker Compose

仅启动 mock 可用 `docker compose up --build mockllm`。完整演示使用 Linux Docker Engine 的 host 网络，数据面和管理面继续绑定主机回环，mock 端口也仅发布到回环。使用上节临时变量后启动。

```bash
docker compose --profile full up --build -d
curl -fsS http://127.0.0.1:8443/healthz
docker compose --profile full down
```

完整演示需 Docker Engine 可用，主机端口 `8443`、`9090`、`9001` 空闲。给容器注册客户端时，设置 `GMPROXY_CLIENT_CONFIG_DIR` 为只含公开登记材料的目录，再将 `GM_CLIENT_KEYS_FILE`、`GM_CLIENT_IDENTITIES_FILE` 指向容器内的 `/clients/<文件>`。共享状态位于具名卷，`down` 后保留。本轮容器运行状态以发布复验记录为准。

## Windows 与离线运行包

Windows 本机编译需要 Go 1.27、MSYS2 MinGW64、独立的 Tongsuo 安装及其 DLL。设置 `TONGSUO_ROOT` 与 `MINGW64_BIN` 后运行 `powershell -File deploy/build.ps1 all`。仅验证 mock 可运行 `powershell -File deploy/run.ps1 demo`。

Linux amd64 在检出的源码树执行 `bash deploy/package-linux.sh` 或 `make release`，输出运行包和 SHA-256 清单。运行包包含四个程序、动态库、许可证、默认策略和带文件散列的 manifest。解包后可在 glibc 与构建环境兼容的 Linux amd64 主机运行，无需 Go 模块缓存或 Tongsuo 安装。步骤见 [离线运行包](release/REPRODUCIBILITY.md)。
