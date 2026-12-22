# CIS 基线扫描器部署手册

## 1 部署主机

安装 Docker Engine 或 Docker Desktop 和 Compose V2。在 Windows 使用 Linux 容器模式。构建机与离线部署机使用相同 CPU 架构。应用端口默认只绑定 `127.0.0.1:8080`，数据库在 Compose 网络内。

## 2 分步在线部署

1. 在项目根目录新建 `.env`。三个密钥分别独立生成，使用十六进制值。限制文件仅部署管理员可读。下面的示例值是变量说明。

   ```dotenv
   CIS_DB_PASSWORD=<至少 32 个十六进制字符>
   CIS_SECRET_KEY=<至少 32 个十六进制字符>
   CIS_BOOTSTRAP_USER=admin
   CIS_BOOTSTRAP_PASSWORD=<至少 12 字符的随机密码>
   CIS_PORT=8080
   CIS_DEMO=0
   CIS_SECURE_COOKIE=0
   CIS_CONCURRENCY=4
   ```

2. 创建以 UTF-8 保存的 `deploy/assets.json`、`deploy/severity.json` 和目录 `deploy/credentials/`。初始文件内容分别为 `[]` 和 `{}`。分级样例见 `deploy/severity.example.json`。每次任务冻结实际分级，修改只影响新扫描。
3. 执行构建和启动命令。

   ```bash
   docker compose pull db
   docker compose build web
   docker compose up -d --wait db
   docker compose run --rm --no-deps init
   docker compose up -d --wait --no-deps --no-build web worker
   docker compose ps
   ```

4. 打开 `http://127.0.0.1:8080`。进入「规则管理」审批启用内置包。独立创建规则维护人、扫描操作员、审计员与审批人。首次引导完成后可从配置文件删除 `CIS_BOOTSTRAP_PASSWORD`，账号仍保存在数据库。

   ```bash
   docker compose run --rm --no-deps init python -m scanner user auditor --roles auditor
   docker compose run --rm --no-deps init python -m scanner user approver --roles approver
   ```

   已存在账号使用 `--replace` 更新密码和角色。自己导入的规则、自己提交的映射和自己发起的风险接受由其他审批人处理。

## 3 一键部署和离线部署

| 操作 | Bash | PowerShell |
| --- | --- | --- |
| 构建并上线 | `bash scripts/deploy.sh` | `.\scripts\deploy.ps1` |
| 首次启用模拟资产 | `bash scripts/deploy.sh --demo` | `.\scripts\deploy.ps1 -Demo` |
| 构建离线包 | `bash scripts/package.sh` | `.\scripts\package.ps1` |
| 解包后离线上线 | `bash scripts/deploy.sh --offline` | `.\scripts\deploy.ps1 -Offline` |

分步离线部署可先运行 `docker load -i images.tar`，再执行第 2 节启动命令中的数据库、初始化、Web 和 Worker 步骤，Web 和 Worker 传入 `--pull never`。使用发布方提供的 SHA-256 核对归档。例如 Windows 使用 `Get-FileHash -Algorithm SHA256 <归档>`。镜像制品与采集器按组织发布流程统一签名或登记摘要。

## 4 登记授权目标

平台支持 **Web 页面维护**（推荐）与 **`deploy/assets.json` 文件维护**两种方式，两者可共存：

- **Web 页面维护**：具有 `admin` 或 `operator` 角色的账号可在「资产管理」直接新增/编辑/删除资产、点击「自动获取公钥」探测并固定目标主机公钥、选择 **SSH 密码**或 **SSH 私钥**、可选 **`sudo` / `su root`** 提权方式，并一键测试 SSH 连通性。所有 SSH 密码、私钥和提权密码均使用 `CIS_SECRET_KEY` 派生的 Fernet 密钥加密存入数据库 `assets` 表，接口与页面绝不回传或还原明文。
- **文件维护**：

1. 以 `deploy/assets.example.json` 为字段示例，在 `deploy/assets.json` 维护审批过的目标和实际版本。示例地址保留给文档，请替换为真实授权资产。每个 daemon 使用不同的 `id`，同宿主使用同一 `host_id`。同一个 Kubernetes 或 Swarm 集群共用登记的集群标识。默认情况下同一集群范围分配给首个合格目标。当前传输层由用户预先登记版本和角色，采集阶段还核对目标侧 `asset_id`。
2. 经可信渠道获取 SSH 主机公钥，填写 `host_key`。密钥未知或变更时 Worker 会拒绝连接。私钥与可选 `passphrase_ref` 文件放在 `deploy/credentials/`，文件名与 `key_ref` 相符，Linux 部署只允许 Worker 容器的 UID 10001 读取。可使用外部密钥系统更新该目录。跳板机通过资产的 `bastion` 对象指定，字段与目标的 `host`、`port`、`username`、`host_key`、`key_ref`、`passphrase_ref` 相同。每跳独立验证。
3. 在目标 Linux 安装 Python 3.10+，创建无 Docker 组、无通用 sudo 权限的专用 SSH 用户。将源码目录的 `scanner/collector.py`（离线包为 `deploy/collector.py`）和授权配置分别安装到 `/opt/cis-scanner/collector.py` 与 `/etc/cis-scanner/collector.json`。程序、配置及上级目录由 root 所有，扫描账号只读。按示例填写 `asset_id`、启用操作和实际路径。若资产 ID 与目标端登记不同，在平台资产追加 `collector_id`。已审核且确认为不适用的路径可配置为 `{"absent":true}`。路径别名必须由运维预先审核并登记。
4. 在目标 SSH 服务为专用用户配置固定命令。将密钥仅授权给扫描 Worker，检查配置语法并按目标机变更流程重新加载 SSH 服务。

   ```text
   Match User cis-scan
       ForceCommand /usr/bin/python3 -I /opt/cis-scanner/collector.py /etc/cis-scanner/collector.json
       DisableForwarding yes
       PermitTTY no
       PasswordAuthentication no
       KbdInteractiveAuthentication no
       PermitUserRC no
   ```

5. 需要运行 Kubernetes 组件参数检查时，在目标 `components` 提供组件名、实际 `executables`、已评审的 `argv_is_effective:true`、etcd 成员数量。组件参数优先级无法证实的情况会显示异常。SSH 配置检查要求目标确认有效配置及所有相关 Match 上下文，配置 `sshd_contexts_complete` 和 `sshd_contexts`。逐项启用可取证操作，不给扫描账号 Docker 套接字或宿主写权限。
6. 保持平台与目标时钟同步。更新资产或分级文件后执行 `docker compose up -d --force-recreate web worker`，确保重新绑定文件。启动一个目标的小范围扫描，在结果页检查采集范围和权限原因，再并行增加目标。

## 5 扫描与复核操作

- 在「创建扫描」选择资产及一个或多个已启用规则包的 Profile。预检显示目标兼容性和计划范围。启动后在「扫描结果」查看覆盖、通过率和严重度。
- 在明细中单条确认，或跨页勾选后批量确认。两种入口均核对复核版本。工作簿导出后只编辑 `decision`、`reason`、`valid_until`，日期以文本录入。导入先预览，再提交和下载回执。冲突行重新勾选并导出后处理。
- 在当前结果页选择「继承历史复核」。相同规则或经审批的跨版映射、相同作用域和证据才能继承。当前已有结论、证据变化或来源失效的行保持原状态。
- 可用 `CIS_CLAMAV=host:3310` 和 `CIS_REQUIRE_AV=1` 启用强制检测。ClamAV 需在 Compose 可达的受信内网，并能接收最大导入大小。

## 6 运维

- 日志用 `docker compose logs --tail=100 web worker`。健康检查访问 `/healthz`。实际部署优先使用 TLS 反向代理，保持外部 Host 请求头，并开启 `CIS_SECURE_COOKIE=1`。先确认连接方式再启用安全 Cookie。
- 数据库备份可在 POSIX shell 使用 `docker compose exec -T db pg_dump -U cis -Fc cis > cis-backup.dump`。Windows PowerShell 可让数据库容器生成临时目录中的转储文件，再用 `docker compose cp` 拷贝，避免旧版 PowerShell 文本重定向改写二进制。配置、应用密钥、目标清单和凭据由授权存储单独备份。恢复先在独立实例验证，恢复原应用密钥后核对审计链。
- `docker compose run --rm --no-deps init python -m scanner audit-verify` 校验应用审计链，可将输出检查点送往独立审计存储。
- `docker compose run --rm --no-deps init python -m scanner prune --days 90` 清理到期证据和值摘要并保留判定出处。按项目保留政策用 cron 或计划任务调用。归档与独立事件保留由部署侧执行。
- 停机用 `docker compose down`。数据库卷保留。升级前备份数据库和配置，保留旧镜像与旧包摘要，先用独立实例验证新版本，再切换。

Compose 使用数据库健康检查控制初始化前提。[Docker Compose 启动和关闭顺序](https://docs.docker.com/compose/how-tos/startup-order/)
