# CIS 基线扫描器

[English](README.md) · 简体中文

作者：Ethan Zeng

面向已登记资产的只读配置审计平台。工作区中的四个 CIS 规则包随镜像进入草稿库，管理员审批后可选择版本、Profile 和目标。Web 工作台提供资产管理（支持 SSH 密码/私钥与 `sudo`/`su root` 切换，凭据加密存储不可回显）、覆盖统计、严重度筛选、证据查看、单条和批量复核、Excel 往返和指定历史复核继承。

## 一键启动

需要 Docker Engine（Kali / Ubuntu / Debian 可通过 `sudo apt install -y docker.io docker-compose-plugin` 安装）或 Docker Desktop 的 Linux 容器模式，以及 Docker Compose V2。首次构建需要访问容器镜像仓库和 PyPI。

| 环境 | 正式部署 | 启动演示（含模拟资产） |
| --- | --- | --- |
| Linux / Kali | `bash scripts/deploy.sh` | `bash scripts/deploy.sh --demo` |
| Windows PowerShell | `.\scripts\deploy.ps1` | `.\scripts\deploy.ps1 -Demo` |

首次启动会生成 `.env` 和管理员密码。浏览器打开 `http://127.0.0.1:8080`，用 `.env` 中的 `CIS_BOOTSTRAP_USER` 和 `CIS_BOOTSTRAP_PASSWORD` 登录。进入「规则管理」启用内置包后，在「资产管理」登记目标主机，即可在「创建扫描」发起扫描。演示开关只在首次生成配置时设置，之后在 `.env` 中修改 `CIS_DEMO` 并重新启动应用服务。

更新代码后重新构建并执行数据库迁移：

```bash
git pull origin main
docker compose build web
docker compose run --rm --no-deps init
docker compose up -d --force-recreate web worker
```

## 登记目标资产与目标机配置

### 1. 目标 Linux 主机部署只读采集器

目标机需安装 Python 3.10+，将 `scanner/collector.py` 与按实际路径修改后的 `deploy/collector.example.json` 分别放到 `/opt/cis-scanner/collector.py` 和 `/etc/cis-scanner/collector.json`（由 `root` 所有，权限 `644`），并按使用场景二选一暴露 `cis-read-only-collector`：

- **复用已有测试/运维或 `root` 账号（不限制交互式 SSH）**：创建 `/usr/bin/cis-read-only-collector`（权限 `755`）：
  ```bash
  sudo tee /usr/bin/cis-read-only-collector > /dev/null <<'EOF'
  #!/bin/sh
  exec /usr/bin/python3 -I /opt/cis-scanner/collector.py /etc/cis-scanner/collector.json
  EOF
  sudo chmod 755 /usr/bin/cis-read-only-collector
  ```
- **专用只读扫描账号（推荐生产环境）**：在目标机 `sshd_config` 中为专用用户配置 `ForceCommand /usr/bin/python3 -I /opt/cis-scanner/collector.py /etc/cis-scanner/collector.json`（详见 [部署文档](DEPLOY.md)）。

### 2. 在平台登记资产

- **Web 页面维护（推荐）**：登录后进入 **「资产管理」→「新增资产」**，输入目标机 IP、SSH 端口与用户名，点击 **「自动获取公钥」** 获取并核对 SSH 主机公钥；支持 **SSH 密码** 或 **SSH 私钥（含可选口令）**，支持直接以 `root` 登录或通过 **`sudo` / `su root`** 切换 root 执行采集，并可一键 **「测试 SSH 连接」**。所有密码与私钥均基于 `CIS_SECRET_KEY` 使用 Fernet 加密落库，API 与页面绝不回传或还原明文凭据。
- **配置文件维护**：也可沿用 `deploy/assets.json` 与 `deploy/credentials/`（详见 [部署文档](DEPLOY.md)），两种来源可共存。

## 构建部署包

| 环境 | 构建离线部署包 |
| --- | --- |
| Linux | `bash scripts/package.sh` |
| Windows PowerShell | `.\scripts\package.ps1` |

脚本将应用镜像、PostgreSQL 镜像、Compose、部署脚本和目标侧采集器归档到 `dist/cis-scanner-1.1-linux-<arch>.tar.gz`。在同架构的目标机解包后运行 `bash scripts/deploy.sh --offline` 或 `.\scripts\deploy.ps1 -Offline`。目标机仅需 Docker 和 Compose。

分步配置、授权目标、账号、备份和回滚见 [部署文档](DEPLOY.md)。主要 HTTP 接口见 [OpenAPI](openapi.yaml)。

## 工程结构

| 路径 | 职责 |
| --- | --- |
| `scanner/web.py`、`scanner/static/` | Flask API 和 Web 工作台 |
| `scanner/scans.py`、`scanner/db.py` | 队列、并行 Worker、租约防护、历史快照和持久化 |
| `scanner/packs.py`、`scanner/collector.py` | 规则包校验与目标侧读操作 |
| `scanner/reviews.py` | 复核、风险审批、离线表格和结果继承 |
| `requirements.lock`、`Dockerfile`、`compose.yaml` | 统一依赖、镜像构建、应用与数据库编排 |

Compose 部署使用 PostgreSQL，SQLite 仅用于本机开发与冒烟测试。界面使用浏览器原生模块，构建无需 Node.js。

## 规格覆盖

四个版本的规则包共 672 条，含 159 条已定义探针、241 条待适配自动规则和 272 条人工规则。Worker 对待适配条款记录「未评估」。现有采集器覆盖七类已定义的目标端操作，实际支持范围取决于部署方式、权限、配置来源和规则适用条件。手工条款核验依据和整改页码可在结果详情查看。

当前源码聚焦单项目部署和扫描复核闭环。目标登记支持在 Web 页面加密维护或由运维维护 `deploy/assets.json` 文件。v1.1 中的企业 OIDC、Vault 动态签发、独立特权代理、Swarm 管理节点故障转移、独立不可变审计归档、人工附件存储和 Manual 辅助取证需要后续集成。百万条性能指标待压测。上传可接入 ClamAV，并支持缺失时拒绝导入。Docker 规则中的日志审计探针需要目标机授予适当读取能力，受限账号下遇到权限拒绝会显示采集异常。

## 本机验证

```bash
python -m pip install -r requirements.lock
python -m unittest discover -s tests -v
```

用项目自带的 Python 环境启动时，至少设置 `CIS_SECRET_KEY`（32 字符）、`CIS_BOOTSTRAP_PASSWORD`（12 字符），演示再设置 `CIS_DEMO=1`。依次运行 `python -m scanner init`，在一个终端运行 `python -m scanner worker`，在另一个终端运行 `python -m scanner serve`。开发服务器绑定本机回环地址。
