# 雨课堂自动签到 + 云端答题 · Cloudflare Worker

免费、常驻、不用开电脑。部署一次，之后自动检查有没有课并签到；也可以开启云端答题（实验）。

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/LE0NIDaz/ykt-cloud-deploy)

## 它能做什么

- **自动签到**：定时检查 `on-lesson`，发现正在上的课就自动签到（来源 21 → 91 → 92 回退）
- **多账号**：一台 Worker 管多个账号，各用各的凭据，账号之间并发处理
- **云端答题（可选，实验）**：提前分析课件题目、开题后自动提交；主观题各账号独立作答
- **时间表（可选）**：可以配每周的签到时段和课程范围；不配就按 60 秒一次全天检查
- **App 端管理**：云端签到页管凭据、模式、答题开关和最近记录；AI 配置从 App 自动同步

## 准备工作

- 一个 Cloudflare 账号（免费版就够）
- 一个 GitHub 账号
- App「雨课堂助手」 1.0.80 或更新版本（在 GitHub Releases 下载）

---

## 第一步：部署 Worker

1. 点上面的 **Deploy to Cloudflare** 按钮
2. 用 GitHub 登录并授权 Cloudflare 访问这个仓库
3. 按提示确认：项目名随意、分支选 `main`，点 **Deploy**
4. 等 1 分钟左右部署完成，记下地址：`https://<项目名>.<你的子域>.workers.dev`

> 数据都放在 Worker 自带的 Durable Object storage 里（账号、设置、签到记录、答题配置、自动生成的密钥和访问口令），
> 部署时会自动创建。**不需要手动建 KV，也不用手动绑 Durable Object。**

## 第二步：打开地址，设置访问口令

用浏览器打开刚得到的地址（例如 `https://ykt-cloud.xxx.workers.dev`）：

- 第一次打开是「初始化」页面，填一个访问口令（至少 6 位）提交
- 成功后页面会显示「已就绪」和服务器地址
- 这个口令就是 App 连接用的“钥匙”，之后一直用它
- 谁先打开这个地址谁就能设置口令，**部署完尽快打开设置**

> 口令只存在你自己的 Worker 里。旧部署的 Secret `YKT_TOKEN` 仍然有效（设了就直接用它，不用页面设置）；
> 加密用的 Secret `DATA_KEY` 也仍然有效，不设时会自动生成一把并存进 DO storage，不需要手动配置。

## 第三步：确认定时触发（一般已自动）

Worker → **Settings → Triggers** → Cron Triggers 里应该有 `* * * * *`（`wrangler.toml` 已声明）。
没有的话点 Add Cron Trigger，填 `* * * * *`。

## 第四步：手机 App 连接

1. 打开 App → **我的 → 云端签到**
2. 填「服务器地址」（上面那个 `workers.dev` 地址，或你自己的自定义域名）和「口令」（第二步设的）
3. 点 **连接并自检**：看到「课程接口」「签到演练」都通过即可
4. 点 **上传凭据**：可以多选账号，一次把几个账号一起传上去
5. 选模式：
   - **自动检测**（推荐）：自动检查课程并签到
   - **扫码同步**：只在 App 扫动态二维码时统一签到
   - **关闭**：全部停
6. 点底部的 **保存设置**

## 第五步（可选）：云端答题

1. 先在 App 的 **我的 → AI 答题配置** 里填好并保存（OpenAI 兼容接口、模型、Key），保存时会自动同步到云端
2. 在「云端签到」页打开 **云端答题（实验）** 开关
3. 它会怎么工作：
   - 签到成功、拿到这堂课的 bearer 之后才会开始答题相关轮询
   - 用课堂 WebSocket 同步课件和已开放题目；每轮都会重新拉课件，老师中途加题也能看到
   - 课件里没题目：保持 60 秒慢速检查；有题目：4 秒一轮，开题事件会立即唤醒
   - 没开的题会提前分析并缓存，开题后直接用缓存答案提交
   - 主观题按账号分别生成（随机表达风格），不同账号的答案不会一模一样
   - 账号之间并发提交
4. 结果看「最近记录」：`已提交`、`提前分析`、`AI 失败原因`（HTTP 错误/校验未通过）等

## 接口

所有 `/api/*` 请求都要带 `X-Token` 头（值就是访问口令）。

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/` | 首次访问设置口令；之后显示“已就绪” |
| POST | `/setup` | 提交口令（表单，仅未设置时可用） |
| GET | `/api/status` | 账号列表、模式、答题配置摘要、最近事件 |
| GET | `/api/health` | 连通性 + 签到演练 |
| POST | `/api/register` | 上传账号：`{accounts:[{name,cookie,domain,uid}]}`，按名字合并 |
| POST | `/api/remove` | 删除账号凭据：`{name}` |
| POST | `/api/settings` | 改模式/延时/时段/时间表/账号开关 |
| POST | `/api/qr` | 提交扫到的二维码原文，所有账号统一签到 |
| GET | `/api/run` | 立即执行一次课程检查（测试用） |
| GET | `/api/answer/config` | 查看云端答题配置（不含 Key） |
| POST | `/api/answer/config` | 设置云端答题：`{enabled, endpoint, model, apiKey, prefetch}` |

## 它怎么工作

- Cron 每分钟兜底唤醒 Durable Object 里的闹钟（`FastPoll`）
- 没有时间表时，每 60 秒检查一次 `on-lesson`；发现有课且没签过 → 签到拿 bearer/lessonToken
- 答题开启、有已签到课堂且课件里有题目 → 答题轮询加快到 4 秒；WebSocket 收到开题事件会立刻唤醒
- 有两条答题判断依据：WS `unlockproblem` 的 dt/limit，以及 `hello` 返回的已开放题目列表
- 所有数据都在 DO storage：账号、设置、签到/跳过记录、待签到、答题配置、加密密钥、访问口令
- 多账号并发处理，各用各的凭据

## 免费额度

- Workers 请求：10 万次/天
- Durable Object：10 万请求/天、13k GB·s/天，storage 5GB

已经不用 KV，个人用（几个账号、每天几节课）都在免费额度内。

## 常见问题

- **`workers.dev` 连不上**：国内网络可能需要代理；也可以给 Worker 绑一个自己的域名（自定义域名一般可直连），App 里填自定义域名地址
- **App 说“未初始化”**：先用浏览器打开 Worker 地址，在页面里设置访问口令
- **日志里出现 `50000`**：多是接口临时抖动，下一轮会自动重试；某个账号持续很久都恢复不了，再在 App 里重新登录后上传凭据
- **某个账号一直失效**：`sessionid` 过期或被清掉了，App 里重新登录该账号后重新上传凭据
- **答题没提交**：看「最近记录」——AI 返回 uncertain / 校验没过 / 题未开放 / 账号失效都会记原因
- **安全**：访问口令泄露别人能查状态、触发签到（看不到 cookie 明文）；加密密钥自动存在你的 Worker 里。别把口令发公开

## 本地开发 / 手动部署（可选）

```bash
npm i -g wrangler
wrangler login
wrangler deploy
```

部署后在浏览器打开 Worker 地址设置访问口令即可（可选：`wrangler secret put YKT_TOKEN` / `wrangler secret put DATA_KEY` 用固定值覆盖）。

## 注意

非官方个人工具，与雨课堂、学堂在线及其关联方无关；使用第三方接口存在账号被风控、限制或封禁的风险，后果由使用者自行承担。仅供个人学习与技术交流。
