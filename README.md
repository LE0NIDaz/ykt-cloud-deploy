# 雨课堂自动签到 · Cloudflare Worker

免费、常驻、不用开电脑。部署一次，之后每分钟自动检查有没有课，有就签到。

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/LE0NIDaz/ykt-cloud-deploy)

## 一键部署

点上面的按钮 → 用 GitHub 登录 → 授权 Cloudflare → 一路确认。

部署完要设置**两把钥匙**（Cloudflare 不允许按钮代办）：

进入 Worker → **Settings → Variables and Secrets**，添加两个 **Secret**：

| 名称 | 值 | 作用 |
|---|---|---|
| `YKT_TOKEN` | 自己定，例如 `123456` | App 连服务用的访问口令 |
| `DATA_KEY` | **64 位十六进制**（见下面生成方法） | AES-256-GCM 加密存储的 cookie |

生成 `DATA_KEY`（任选一种）：

```bash
# 有 Node
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

```text
# 没有 Node：随便找个在线 SHA-512 工具，把一句话哈希后取前 64 位十六进制
# 或者用浏览器控制台：crypto.randomUUID().replace(/-/g,'') + crypto.randomUUID().replace(/-/g,'')
```

**这个密钥要自己存好。** 丢了的话之前存的 cookie 解不开，需要重新在 App 里上传凭据。

再确认 **Settings → Triggers** 里有 Cron `* * * * *`（`wrangler.toml` 已声明，通常自动生效）。

## 手机连上

App「雨课堂助手」→ 设置 → 其他 → 云端签到：

- 服务器地址：`https://<你的子域>.workers.dev`
- 口令：上面设的 `YKT_TOKEN`

点「连接并自检」，通过后点「上传凭据」即可。App 里还会显示当前是否加密存储。

## 为什么两把钥匙

- `YKT_TOKEN` 泄露：别人能调用你的服务、看状态，但看不到 cookie
- `DATA_KEY` 泄露：才能解出 cookie

分开的意义是**降低泄露面**：口令给朋友看得到问题也不大，真正敏感的数据另有加密。

## 接口

所有请求都要带 `X-Token` 头。

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/api/status` | 账号列表、是否加密、最近事件 |
| GET | `/api/health` | 连通性 + 签到演练 |
| POST | `/api/register` | 上传账号 `{accounts:[{name,cookie}]}`，按名字合并 |
| GET | `/api/run` | 立即执行一次轮询（测试用） |

## 它怎么工作

- Cron 每分钟触发一次
- 对每个账号请求 `/api/v3/classroom/on-lesson-upcoming-exam`
- 发现有正在进行、且这堂课还没签过的课 → `POST /api/v3/lesson/checkin`
- 签到过的 lessonId 记在 KV，不会重复提交

## 免费额度

- 请求：10 万次/天（每分钟一次 cron ≈ 1440 次/天）
- KV：10 万读 / 1000 写每天，正常使用够

## 注意

- 只做签到，不做自动答题
- cookie 大约两周过期，App 里自检会提示 `code=50000`，重新上传即可
- 没有 `DATA_KEY` 时会退回明文存储（`/api/status` 里的 `encrypted` 会是 `false`）
