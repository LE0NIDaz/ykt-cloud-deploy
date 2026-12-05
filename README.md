# 雨课堂自动签到 · Cloudflare Worker

免费、常驻、不用开电脑。部署一次，之后每分钟自动检查有没有课，有就签到。

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/LE0NIDaz/ykt-cloud-deploy)

## 一键部署

点上面的按钮 → 用 GitHub 登录 → 授权 Cloudflare → 一路确认。

部署完还有**两件小事**（Cloudflare 不允许按钮代办）：

1. 进入刚创建的 Worker → **Settings → Variables and Secrets**
   添加 **Secret**：名称 `TOKEN`，值填一个口令（比如 `123456`）
2. 确认 **Settings → Triggers** 里有 Cron `* * * * *`（`wrangler.toml` 已声明，通常自动生效）

## 手机连上

App「雨课堂助手」→ 设置 → 其他 → 云端签到：

- 服务器地址：`https://<你的子域>.workers.dev`
- 口令：上面设的 `TOKEN`

点「连接并自检」，通过后点「上传凭据」即可。

## 接口

所有请求都要带 `X-Token` 头。

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/api/status` | 账号列表 + 最近事件 |
| GET | `/api/health` | 连通性 + 签到演练 |
| POST | `/api/register` | 上传账号 `{accounts:[{name,cookie}]}`，按名字合并 |
| GET | `/api/run` | 立即执行一次轮询（测试用） |

## 它怎么工作

- Cron 每分钟触发一次
- 对每个账号请求 `/api/v3/classroom/on-lesson-upcoming-exam`
- 发现有正在上的课，且这堂课还没签过 → `POST /api/v3/lesson/checkin`
- 签到过的 lessonId 记录在 KV 里，不会重复提交

## 免费额度

- 请求：10 万次/天（每分钟一次 cron ≈ 1440 次/天，远低于上限）
- KV：10 万读 / 1000 写每天，正常使用够

## 注意

- 账号 cookie 存在**你自己**的 Cloudflare KV 里，不经过任何第三方
- cookie 大约两周过期，App 里自检会提示 `code=50000`，重新上传即可
- 只做签到，不做自动答题
