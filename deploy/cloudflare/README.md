# ConnKit on Cloudflare Containers (No Admin + R2 Config)

单镜像无状态部署方案：去掉 `connkit-admin` 与外部 PostgreSQL/SQLite 强依赖，仅在 Cloudflare Containers 中运行全功能 `connkit-mcp`（含 FreeRDP `connkit-rdp`），加密配置托管在 Cloudflare R2，闲置 5 分钟自动 Scale to Zero，适配 **$5/月 Workers Paid** 套餐。

## 架构概览

```
MCP Client (Bearer Token)
        │  HTTPS (Streamable HTTP / SSE)
        ▼
Cloudflare Worker (src/index.ts)
  ├─ 边缘校验 Authorization: Bearer <token>（无 Token 直接 401，不唤醒容器）
  ├─ 路由至单例 Durable Object Container ("primary")，冷启动自动唤醒
  └─ 闲置 5m 自动休眠 (sleepAfter: "5m")
        │
        ▼
Cloudflare Container (lite: 1/16 vCPU / 256 MiB RAM)
  └─ connkit-mcp + connkit-rdp (CONNKIT_DB_DRIVER=r2, GOMEMLIMIT=200MiB)
        │  HTTPS S3 API (If-None-Match ETag + 60s TTL 内存缓存)
        ▼
Cloudflare R2 Bucket (connkit/config.enc.json, AES-256-GCM 密文信封)
```

## 预期费用（Workers Paid $5/月套餐）

Workers Paid 基础月费 **$5/月**，已包含 Cloudflare Containers 免费额度：
- **CPU**：375 vCPU-分钟/月（`lite` 为 1/16 vCPU，相当于 **100 小时/月** 活跃时长）
- **内存**：25 GiB-小时/月（`lite` 为 0.25 GiB，相当于 **100 小时/月** 活跃时长）
- **磁盘**：200 GiB-小时/月（`lite` 为 2 GB，相当于 **100 小时/月** 活跃时长）
- **出口流量**：1 TiB/月
- **R2 免费额度**：10 GB 存储、100 万次 Class A（写）、1000 万次 Class B（读）/月

配合 `sleepAfter: "5m"` 与边缘 401 拦截，个人/AI 日常按需调用通常 **完全落在 $5/月基础套餐内**，无额外超额费用。

---

## 手动部署步骤

### 1. 登录 Wrangler 并确认 Workers Paid 套餐

```bash
cd deploy/cloudflare
npm install
npx wrangler login
npx wrangler whoami
```

> 请确认账号已开通 Workers Paid ($5/月) 及 Cloudflare Containers 权限。

### 2. 创建 R2 配置桶并生成 R2 API Token

```bash
npx wrangler r2 bucket create connkit-config
```

前往 Cloudflare Dashboard → **R2** → **Manage R2 API Tokens** → **Create API Token**：
- 权限：**Object Read & Write**（写权限用于 `connkit-config push` 及 Cloudflare MCP OAuth refresh token 自动回写）
- 作用域：仅限 `connkit-config` 桶
- 记录生成的：
  - `CONNKIT_R2_ENDPOINT`：`https://<YOUR_ACCOUNT_ID>.r2.cloudflarestorage.com`
  - `CONNKIT_R2_ACCESS_KEY_ID`
  - `CONNKIT_R2_SECRET_ACCESS_KEY`

### 3. 导出/整理本地配置并加密推送到 R2

在仓库根目录编译配置管理 CLI：

```bash
go build -o bin/connkit-config ./cmd/connkit-config
```

**方式 A：从现有数据库（PostgreSQL / SQLite）导出**

```bash
export CONNKIT_MASTER_KEY="<现有的 base64 32字节密钥>"
export CONNKIT_DB_DRIVER="postgres"
export CONNKIT_DB_DSN="postgres://..."

# 导出为本地明文 JSON（自动 0600 权限，已被 .gitignore 忽略，严禁提交到 git）
./bin/connkit-config export --out config.local.json
```

**方式 B：全新初始化**

```bash
export CONNKIT_MASTER_KEY="$(openssl rand -base64 32)"
./bin/connkit-config init --out config.local.json
```

**生成或追加公网 Bearer API Key**（公网部署必须使用 Bearer Token，关闭匿名免鉴权）：

```bash
./bin/connkit-config keygen --file config.local.json --name "primary-agent" --connections all
# 妥善保存打印出的 ck_... Bearer Token（配置文件中仅保存 SHA-256 摘要）
```

> **重要迁移核查**：检查 `config.local.json` 中的 `proxies`，确保没有指向局域网 IP（如 `192.168.x.x`）的代理，因为 Cloudflare Containers 运行在公网无法访问局域网代理。

**校验并加密上传至 R2**：

```bash
export CONNKIT_R2_ENDPOINT="https://<YOUR_ACCOUNT_ID>.r2.cloudflarestorage.com"
export CONNKIT_R2_BUCKET="connkit-config"
export CONNKIT_R2_KEY="connkit/config.enc.json"
export CONNKIT_R2_ACCESS_KEY_ID="<R2 Access Key ID>"
export CONNKIT_R2_SECRET_ACCESS_KEY="<R2 Secret Access Key>"

./bin/connkit-config validate --in config.local.json
./bin/connkit-config push --in config.local.json
```

后续更新配置只需：
```bash
./bin/connkit-config pull --out config.local.json
# 编辑 config.local.json
./bin/connkit-config push --in config.local.json
# 可选：立即触发运行中容器热刷新（不等 60s TTL）
curl -X POST https://<your-worker-domain>/mcp/reload \
  -H "Authorization: Bearer ck_..."
```

### 4. 配置 Worker Secrets 并部署

```bash
cd deploy/cloudflare

npx wrangler secret put CONNKIT_MASTER_KEY
npx wrangler secret put CONNKIT_R2_ENDPOINT
npx wrangler secret put CONNKIT_R2_ACCESS_KEY_ID
npx wrangler secret put CONNKIT_R2_SECRET_ACCESS_KEY

# 构建容器镜像并部署 Worker + Container（需要本机 Docker 运行中）
npx wrangler deploy
```

> 如需绑定自定义域名，可在 `wrangler.jsonc` 中添加 `routes`：
> ```jsonc
> "routes": [{ "pattern": "mcp.example.com", "custom_domain": true }]
> ```

### 5. 验收测试命令

```bash
export MCP_URL="https://<your-worker-domain>"
export MCP_TOKEN="ck_..."

# 1) 边缘健康检查（不唤醒容器）
curl -sf "$MCP_URL/worker-healthz"

# 2) 容器健康检查（首次会冷启动唤醒并从 R2 拉取加密配置）
curl -sf "$MCP_URL/healthz"

# 3) 验证无 Token 被边缘直接 401 拒绝
curl -i "$MCP_URL/mcp" -X POST \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

# 4) 验证 Bearer Token 调用 connections_list
curl -sf "$MCP_URL/mcp" -X POST \
  -H "Authorization: Bearer $MCP_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H "MCP-Protocol-Version: 2025-11-25" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"connections_list","arguments":{}}}'

# 5) 验证热刷新接口
curl -sf "$MCP_URL/mcp/reload" -X POST \
  -H "Authorization: Bearer $MCP_TOKEN"
```
