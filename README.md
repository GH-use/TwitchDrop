# TwitchDrop

TwitchDrop 是一个面向自托管 Linux 服务器的 Twitch 掉宝管理工具，采用 `twitchdrop-core`（Rust 单二进制）与 `twitchdrop-browser`（Node.js 22 + Firefox/Playwright）双容器解耦架构，仅支持 `linux/amd64` 部署。

## 核心特性

- **双容器低内存架构**：主服务常驻内存占用低，浏览器侧车仅在交互登录或静默 Integrity 续期时按需拉起，空闲自动退出。
- **单端口路径隔离**：对外仅暴露 `:8080`，内嵌零构建管理后台（`/admin`）、单号视图（`/accounts/{id}`）与同端口 noVNC 反代，原生适配 Cloudflare Tunnels 与可选子路径。
- **多人协作管理**：单管理员口令 + 多并发会话不互踢，账号配置使用 `version` 乐观锁防止并发覆盖，并记录操作审计日志。
- **加密 SQLite WAL 存储**：OAuth Token、Integrity Token、Cookie 与代理密码均使用 AES-256-GCM 加密落盘；读写连接池隔离并开启 WAL，避免高频心跳写库。
- **自动掉宝调度**：GQL 掉宝发现与优先级队列、频道择优、无视频流 Spade 心跳、自动领奖与 `DashMap` 内存热态。
- **三种登录方式**：内嵌浏览器 noVNC 交互登录、直接导入 `auth-token`、一次性 Helper 上报口令。
- **单号独立代理**：每个账号可配置 HTTP/HTTPS/SOCKS5 代理；未配置时直连。
- **一键无敏诊断**：管理后台可生成不含任何令牌、Cookie 与密码的紧凑诊断文本，便于远程排障。

## 快速开始（Docker Compose）

前置条件：服务器为 `linux/amd64`，已安装 Docker Engine 与 Docker Compose 插件。

```bash
git clone <仓库地址> TwitchDrop
cd TwitchDrop
cp deploy/.env.example deploy/.env
# 编辑 deploy/.env，至少替换主密钥、管理员口令与内部共享密钥
```

### 方式一：直接拉取 GHCR 预构建镜像（推荐，零编译）

```bash
docker compose -f deploy/docker-compose.yml --env-file deploy/.env pull
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d
```

预构建镜像位于 `ghcr.io/gh-use/twitchdrop-core` 与 `ghcr.io/gh-use/twitchdrop-browser`，默认标签由 `TWITCHDROP_IMAGE_TAG=latest` 控制；如需测试预发布镜像，可在 `deploy/.env` 中改为 `TWITCHDROP_IMAGE_TAG=dev-latest`。

### 方式二：本地源码构建

```bash
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d --build
```

启动后访问：

- 管理后台：`http://<服务器地址>:8080/admin`
- 健康探针：`http://<服务器地址>:8080/healthz`

`twitchdrop-browser` 不暴露任何宿主机端口，仅通过 Compose 私有内网与 `twitchdrop-core` 通信。

## 云端镜像构建与正式发版

- **手动打包测试镜像**：在 GitHub Actions 中手动触发 `Release Docker` 工作流，使用默认标签 `dev-latest`（不会覆盖 `latest`）。
- **正式语义化发版**：推送形如 `v0.1.0` 的标签（`git tag v0.1.0 && git push origin v0.1.0`），工作流会自动构建并推送 `v0.1.0`、`v0.1` 与 `latest` 三个标签，并创建附带部署清单附件的 GitHub Release。
- **首次发版提示**：首次推送镜像后，请在 GitHub Packages 中确认 `twitchdrop-core` 与 `twitchdrop-browser` 两个包的可见性为 Public，以便服务器无需登录即可拉取。

## 环境变量

| 变量 | 必填 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `TWITCHDROP_HOST_PORT` | 否 | `8080` | Compose 映射到宿主机的端口 |
| `TWITCHDROP_IMAGE_TAG` | 否 | `latest` | Compose 拉取的 GHCR 镜像标签，测试可改为 `dev-latest` |
| `TWITCHDROP_BIND` | 否 | `0.0.0.0:8080` | 主服务容器内监听地址 |
| `TWITCHDROP_BASE_PATH` | 否 | 空 | 统一路径前缀（如 `/ops`），空表示根路径挂载 |
| `TWITCHDROP_DATA_DIR` | 否 | `/data` | 数据目录，SQLite 文件位于 `$DATA_DIR/twitchdrop.db` |
| `TWITCHDROP_MASTER_KEY` | 是 | 无 | 32 字节主密钥，需为 64 位 Hex 或 32 字节 Base64 |
| `TWITCHDROP_ADMIN_PASSWORD` | 首次必填 | 无 | 首次启动写入 Argon2id 哈希的管理员口令 |
| `TWITCHDROP_RESET_ADMIN_PASSWORD` | 否 | `false` | 配合管理员口令可显式重置口令并撤销全部旧会话 |
| `TWITCHDROP_TRUST_PROXY_HEADERS` | 否 | `false` | 是否信任 `X-Forwarded-*` 与 Cloudflare 头部 |
| `TWITCHDROP_CF_ACCESS_HEADER` | 否 | 空 | 可选 Cloudflare Access 身份头名称，用于标记协作操作者 |
| `TWITCHDROP_BROWSER_WORKER_URL` | 否 | `http://twitchdrop-browser:9090` | 浏览器侧车内网地址 |
| `TWITCHDROP_INTERNAL_SECRET` | 是 | 无 | 主服务与浏览器侧车共享的内部通信密钥 |
| `TWITCHDROP_WORKER_BIND` | 否 | `0.0.0.0:9090` | 浏览器侧车内网监听地址（容器内固定） |

生成强随机密钥示例：

```bash
openssl rand -hex 32
openssl rand -base64 48
```

## Cloudflare Tunnels 与子路径部署

1. 参考 `deploy/cloudflare-tunnel.example.yml` 配置隧道，将 `drop.example.com` 指向 `http://twitchdrop-core:8080`（替换为实际域名与凭据路径）。
2. 若希望挂载在子路径（如 `https://drop.example.com/ops/admin`），在 `deploy/.env` 中设置 `TWITCHDROP_BASE_PATH=/ops` 并重启容器。
3. 经反向代理或隧道访问时，建议设置 `TWITCHDROP_TRUST_PROXY_HEADERS=true`。
4. 启用 Cloudflare Access 后，可设置 `TWITCHDROP_CF_ACCESS_HEADER=Cf-Access-Authenticated-User-Email`，管理后台会记录对应身份标记。
5. Cloudflare Tunnel 原生支持 WebSocket 与 SSE，可直接使用内嵌 noVNC 登录与单号实时事件流。

## 登录与掉宝说明

- **内嵌浏览器登录**：在账号列表点击“登录”，通过同端口 noVNC 在服务端 Firefox 中完成 Twitch 登录，完成后自动回传并加密保存凭据。
- **`auth-token` 导入**：直接粘贴 `auth-token` 并触发后台 Integrity 引导。
- **一次性 Helper 口令**：签发短时口令后，可在本地 Helper 中提交凭据，无需暴露管理员会话。
- **调度**：账号启用后，主服务按优先级挑选举行活动、选择开播频道发送 Spade 心跳并在条件满足时自动领奖。

## 本地验证

```bash
cargo test --workspace
node --test browser-worker/tests/*.test.mjs
```

运行环境默认为本地 Mock 与动态端口，零公网依赖。

## 许可证

本项目基于 AGPL-3.0-only 许可证开源，详见 `LICENSE`。
