# 雨课堂自动签到 + 云端答题 · Cloudflare Worker

免费、常驻、不用开电脑。部署一次，之后自动检查有没有课并签到；也可以开启云端答题（实验）。

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/LE0NIDaz/ykt-cloud-deploy)

## 它能做什么

- **自动签到**：定时检查 `on-lesson`，发现正在上的课就自动签到（来源 21 → 91 → 92 回退，普通课和动态二维码课都覆盖）
- **多账号**：一台 Worker 可以管多个账号，各用各的凭据，账号之间并发处理
- **云端答题（可选，实验）**：提前分析课件题目、开题后自动提交；主观题各账号独立作答
- **时间表（可选）**：可以配每周的签到时段和课程范围；不配就按 60 秒一次全天检查
- **App 端管理**：云端签到页管凭据、模式、答题开关和最近记录；AI 配置从 App 自动同步
- **省额度**：事件记录、提前分析缓存、已答标记都放在 Durable Object 的 storage 里，KV 只在改账号/设置时写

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

> 部署过程中如果提示创建 **KV namespace**、**Durable Object**，直接按提示创建即可。
> 没有提示、或部署后运行报错，就按下面的「手动补绑定」处理。

### 手动补绑定（部署时没提示才需要）

到 Cloudflare 控制台 → Workers & Pages：

1. **KV**：Storage & Databases → KV → Create a namespace（名字随便，例如 `ykt-kv`）
2. 打开刚创建的 Worker → **Settings → Bindings** → Add → **KV namespace**：
   - Variable name：`YKT_KV`
   - KV namespace：选刚才建的
3. 再 Add → **Durable Object**：
   - Variable name：`FAST_POLL`
   - Class name：`FastPoll`
4. 点 **Save and deploy**

## 第二步：配置两个 Secret

进入 Worker → **Settings → Variables and Secrets** → Add → **Secret**，添加两个：

| 名称 | 值 | 作用 |
|---|---|---|
| `YKT_TOKEN` | 自己定的一串口令（例如随机字母数字） | App 连 Worker 用的口令 |
| `DATA_KEY` | 64 位十六进制（见下） | 加密存储账号 cookie 的密钥 |

生成 `DATA_KEY`（任选一种）：

```bash
# 有 Node
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

或者浏览器控制台里：

```js
crypto.getRandomValues(new Uint8Array(32)).reduce((s, b) => s + b.toString(16).padStart(2, '0'), '')
```

**把 DATA_KEY 自己存好。** 弄丢后之前存的 cookie 解不开，只能在 App 里重新上传凭据。

> 没有 DATA_KEY 时会退回明文存储（`/api/status` 里的 `encrypted` 会是 `false`），不建议。

## 第三步：确认定时触发

Worker → **Settings → Triggers** → Cron Triggers 里应该有 `* * * * *`（wrangler.toml 里已声明）。

没有的话点 Add Cron Trigger，填 `* * * * *`。它只是每分钟的兜底，实际节奏由 Worker 内部的闹钟控制。

## 第四步：手机 App 连接

1. 打开 App → **我的 → 云端签到**
2. 填「服务器地址」（上面记下的 `workers.dev` 地址）和「口令」（`YKT_TOKEN`）
3. 点 **连接并自检**：看到「课程接口」「签到演练」都通过即可
4. 点 **上传凭据**：可以多选账号，一次把几个账号一起传上去
   - App 会上传账号名、cookie、uid
   - 之后账号会话失效了再上传一次即可
5. 选模式：
   - **自动检测**（推荐）：自动检查课程并签到
   - **扫码同步**：只在 App 扫动态二维码时统一签到
   - **关闭**：全部停
6. 点底部的 **保存设置**

## 第五步（可选）：云端答题

1. 先在 App 的 **我的 → AI 答题配置** 里填好并保存（OpenAI 兼容接口、模型、Key），保存时会自动同步到云端；
   也可以在打开云端答题开关时自动同步本机配置
2. 在「云端签到」页打开 **云端答题（实验）** 开关
3. 它会怎么工作：
   - 要先签到成功、拿到这堂课的 bearer，才会开始答题相关轮询
   - 用课堂 WebSocket 同步课件和已开放题目；每轮都会重新拉课件，老师中途加题也能看到
   - 课件里没题目：保持 60 秒慢速检查；有题目：4 秒一轮，开题事件会立即唤醒
   - 没开的题会提前分析并缓存，开题后直接用缓存答案提交
   - 主观题按账号分别生成（随机表达风格），不同账号的答案不会一模一样
   - 账号之间并发提交
4. 结果看「最近记录」：`已提交`、`提前分析`、`AI 失败原因`（HTTP 错误/校验未通过）等

## 接口

所有请求都要带 `X-Token` 头。

| 方法 | 路径 | 作用 |
|---|---|---|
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

- Cron 每分钟兜底唤醒 Durable Object 里的闹钟
- 没有时间表时，每 60 秒检查一次 `on-lesson`；发现有课且没签过 → 签到拿 bearer/lessonToken
- 答题开启、有已签到课堂且课件里有题目 → 答题轮询加快到 4 秒；WebSocket 收到开题事件会立刻唤醒
- 有两条答题判断依据：WS `unlockproblem` 的 dt/limit，以及 `hello` 返回的已开放题目列表
- 事件、提前分析缓存、已答标记放 DO storage；账号、设置、签到记录放 KV（cookie 用 DATA_KEY 加密）
- 多账号并发处理，各用各的凭据

## 免费额度

- Workers 请求：10 万次/天
- KV：10 万读 / 1000 写每天（现在只在改账号、设置等时写，答题用的缓存和事件已经挪到 DO storage）
- Durable Object：10 万请求/天、13k GB·s/天

个人用（几个账号、每天几节课）都在免费额度内。

## 常见问题

- **`workers.dev` 连不上**：国内网络可能需要代理；也可以给 Worker 绑一个自己的域名（自定义域名一般可直连），App 里填自定义域名地址
- **日志里出现 `50000`**：多是接口临时抖动，下一轮会自动重试；某个账号持续很久都恢复不了，再在 App 里重新登录后上传凭据
- **某个账号一直失效**：`sessionid` 过期或被清掉了，App 里重新登录该账号后重新上传凭据
- **答题没提交**：看「最近记录」——AI 返回 uncertain / 校验没过 / 题未开放 / 账号失效都会记原因
- **安全**：`YKT_TOKEN` 泄露别人能查状态、触发签到；`DATA_KEY` 泄露才能解开 cookie。两个都不要公开

## 本地开发 / 手动部署（可选）

```bash
npm i -g wrangler
wrangler login
wrangler kv namespace create YKT_KV   # 把 id 填进 wrangler.toml
wrangler secret put YKT_TOKEN
wrangler secret put DATA_KEY
wrangler deploy
```

## 注意

非官方个人工具，与雨课堂、学堂在线及其关联方无关；使用第三方接口存在账号被风控、限制或封禁的风险，后果由使用者自行承担。仅供个人学习与技术交流。
