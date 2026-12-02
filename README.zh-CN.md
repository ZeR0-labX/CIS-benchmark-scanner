# CIS 基线扫描器

[English](README.md) · 简体中文

作者：Ethan Zeng

面向已登记资产的只读配置审计平台。工作区中的四个 CIS 规则包随镜像进入草稿库，管理员审批后可选择版本、Profile 和目标。Web 工作台提供覆盖统计、严重度筛选、证据查看、单条和批量复核、Excel 往返和指定历史复核继承。

## 一键启动

需要 Docker Engine 或 Docker Desktop 的 Linux 容器模式，以及 Docker Compose V2。首次构建需要访问容器镜像仓库和 PyPI。

| 环境 | 启动演示 |
| --- | --- |
| Linux | `bash scripts/deploy.sh --demo` |
| Windows PowerShell | `.\scripts\deploy.ps1 -Demo` |

首次启动会生成 `.env` 和管理员密码。浏览器打开 `http://127.0.0.1:8080`，用 `.env` 中的 `CIS_BOOTSTRAP_USER` 和 `CIS_BOOTSTRAP_PASSWORD` 登录。启用一个内置包后，从「创建扫描」选择对应模拟资产和 Profile。普通部署省略 `--demo` 或 `-Demo`。演示开关只在首次生成配置时设置，之后在 `.env` 中修改 `CIS_DEMO` 并重新启动应用服务。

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

当前源码聚焦单项目部署和扫描复核闭环。目标登记由授权运维维护文件。v1.1 中的企业 OIDC、Vault 动态签发、独立特权代理、Swarm 管理节点故障转移、独立不可变审计归档、人工附件存储和 Manual 辅助取证需要后续集成。百万条性能指标待压测。上传可接入 ClamAV，并支持缺失时拒绝导入。Docker 规则中的日志审计探针需要目标机授予适当读取能力，受限账号下遇到权限拒绝会显示采集异常。

## 本机验证

```bash
python -m pip install -r requirements.lock
python -m unittest discover -s tests -v
```

用项目自带的 Python 环境启动时，至少设置 `CIS_SECRET_KEY`（32 字符）、`CIS_BOOTSTRAP_PASSWORD`（12 字符），演示再设置 `CIS_DEMO=1`。依次运行 `python -m scanner init`，在一个终端运行 `python -m scanner worker`，在另一个终端运行 `python -m scanner serve`。开发服务器绑定本机回环地址。
