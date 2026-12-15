/**
 * 雨课堂云端签到 - Cloudflare Worker 版
 *
 * 两把钥匙（都在 Cloudflare 后台设置成 Secret）：
 *   YKT_TOKEN  访问口令：App 连服务用
 *   DATA_KEY   64 位十六进制：AES-256-GCM 加密存储的 cookie
 *
 * 这样即使 KV 内容或后台账号泄露，没有 DATA_KEY 也解不出 cookie。
 *
 * 另有 KV 绑定：YKT_KV
 */

// 注意：正在上课的列表用 on-lesson（和 App 一致）。
// on-lesson-upcoming-exam 是预告/考试场景，拿它的 id 去 checkin 会被判 50070。
const UA =
  'Mozilla/5.0 (Linux; Android 14; Pixel 6) AppleWebKit/537.36 ' +
  '(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36 RainClassroom/6.6.0';

const DEFAULT_DOMAIN = 'www.yuketang.cn';

// 没有显式域名时依次尝试（长江雨课堂是 changjiang）
const CANDIDATE_DOMAINS = ['www.yuketang.cn', 'changjiang.yuketang.cn'];

// ---------------------------------------------------------------- 加密

function b64encode(bytes) {
  let binary = '';
  for (const b of new Uint8Array(bytes)) binary += String.fromCharCode(b);
  return btoa(binary);
}

function b64decode(text) {
  const binary = atob(text);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

function hexToBytes(hex) {
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function dataKey(env) {
  const raw = (env.DATA_KEY || '').trim();
  if (!raw) return null;
  const bytes = hexToBytes(raw);
  if (!bytes) throw new Error('DATA_KEY 必须是 64 位十六进制字符');
  return crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function seal(key, plain) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(plain),
  );
  return { iv: b64encode(iv), ct: b64encode(cipher) };
}

async function unseal(key, box) {
  if (!box || !box.iv || !box.ct) return null;
  try {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64decode(box.iv) },
      key,
      b64decode(box.ct),
    );
    return new TextDecoder().decode(plain);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- 存取

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}

// 和 App 端保持一致的客户端标识：缺了 xtbz / x-client 会被当成非 App 客户端，
// 服务端就会要求扫码签到（code=50070 DYNAMIC_QR_CHECK_IN_REFUSED）。
const CLIENT_HEADERS = {
  brand: 'google Pixel 9 Pro',
  buildnumber: '1610',
  xtua: 'client=app&tag=1.3.7&platform=Android',
  systemversion: '16',
  incremental: '14624737',
  isphysicaldevice: 'true',
  xtbz: 'ykt',
  'x-client': 'app',
  'x-app-flow': 'v3',
  version: '1.3.7',
};

function headers(cookie, domain, auth) {
  const host = domain || DEFAULT_DOMAIN;
  const h = {
    'User-Agent': UA,
    Cookie: cookie,
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'X-Requested-With': 'XMLHttpRequest',
    Referer: `https://${host}/`,
    ...CLIENT_HEADERS,
  };
  if (auth) h.Authorization = `Bearer ${auth}`;
  return h;
}

/** 读出账号并把 cookie 解密；返回 [{name, cookie, enc}]。 */
async function readAccounts(env) {
  const raw = await env.YKT_KV.get('accounts');
  if (!raw) return [];
  let stored;
  try {
    stored = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(stored)) return [];
  const key = await dataKey(env);
  const accounts = [];
  for (const item of stored) {
    if (!item || !item.name) continue;
    let cookie = item.cookie || '';
    if (item.enc) {
      const plain = key ? await unseal(key, item.enc) : null;
      if (!plain) continue; // 没有密钥或解密失败：跳过，避免用坏数据签到
      cookie = plain;
    }
    if (!cookie) continue;
    accounts.push({
      name: item.name,
      cookie,
      domain: item.domain || DEFAULT_DOMAIN,
      enc: item.enc || null,
    });
  }
  return accounts;
}

async function writeAccounts(env, accounts) {
  const key = await dataKey(env);
  const stored = [];
  for (const acc of accounts) {
    if (!acc.cookie) continue;
    const domain = acc.domain || DEFAULT_DOMAIN;
    if (key) {
      stored.push({ name: acc.name, domain, enc: await seal(key, acc.cookie) });
    } else {
      stored.push({ name: acc.name, domain, cookie: acc.cookie });
    }
  }
  await env.YKT_KV.put('accounts', JSON.stringify(stored));
}

async function readSettings(env) {
  const raw = await env.YKT_KV.get('settings');
  let value = {};
  try {
    value = raw ? JSON.parse(raw) : {};
  } catch {
    value = {};
  }
  const window = value.window && typeof value.window === 'object' ? value.window : {};
  // 三种模式：auto=定时自动检测签到；qr=只接受上传二维码（不做轮询）；off=全停
  const mode = ['auto', 'qr', 'off'].includes(value.mode)
    ? value.mode
    : value.enabled === false
      ? 'off'
      : 'auto';
  return {
    mode,
    enabled: mode !== 'off',
    // 发现开课后等待多久再签（秒）；0 表示下一次轮询就签
    delaySeconds: Math.max(0, Math.min(3600, Number(value.delaySeconds) || 0)),
    // 只在某个时段内签到（按 UTC+8 计算）
    window: {
      enabled: window.enabled === true,
      start: /^\d{2}:\d{2}$/.test(window.start || '') ? window.start : '08:00',
      end: /^\d{2}:\d{2}$/.test(window.end || '') ? window.end : '22:00',
      tzOffset: Number.isFinite(Number(window.tzOffset)) ? Number(window.tzOffset) : 8,
    },
    accounts: value.accounts && typeof value.accounts === 'object' ? value.accounts : {},
    tasks: Array.isArray(value.tasks) ? value.tasks.filter((x) => x && x.time) : [],

  };
}

async function writeSettings(env, settings) {
  await env.YKT_KV.put('settings', JSON.stringify(settings));
}

function minutesOfDay(value) {
  const [h, m] = value.split(':').map(Number);
  return (h % 24) * 60 + (m % 60);
}

/** 当前是否在允许签到的时段内。 */
function inWindow(settings) {
  const w = settings.window;
  if (!w || !w.enabled) return true;
  const now = new Date(Date.now() + (w.tzOffset || 8) * 3600 * 1000);
  const minutes = now.getUTCHours() * 60 + now.getUTCMinutes();
  const start = minutesOfDay(w.start);
  const end = minutesOfDay(w.end);
  if (start === end) return true;
  if (start < end) return minutes >= start && minutes < end;
  // 跨午夜，例如 22:00 - 02:00
  return minutes >= start || minutes < end;
}

function taskMatches(task, nowUtcMs, tzOffset = 8) {
  const now = new Date(nowUtcMs + tzOffset * 3600 * 1000);
  const weekday = now.getUTCDay() === 0 ? 7 : now.getUTCDay(); // 1=周一 … 7=周日
  const weekdays = Array.isArray(task.weekdays) && task.weekdays.length ? task.weekdays : [1, 2, 3, 4, 5, 6, 7];
  if (!weekdays.map(Number).includes(weekday)) return null;

  const minutes = now.getUTCHours() * 60 + now.getUTCMinutes();
  const start = minutesOfDay(task.time);
  const lead = Math.max(0, Number(task.leadMinutes ?? 5));
  const lag = Math.max(0, Number(task.lagMinutes ?? 5));
  if (minutes < start - lead || minutes > start + lag) return null;
  return task;
}

/** 当前命中的任务；没配时间表时返回 null（表示全天都签）。 */
function activeTask(settings, nowMs) {
  if (!settings.tasks || !settings.tasks.length) return null;
  for (const task of settings.tasks) {
    if (task.enabled === false) continue;
    const hit = taskMatches(task, nowMs, settings.window?.tzOffset ?? 8);
    if (hit) return hit;
  }
  return { __none: true }; // 有时间表但当前没命中
}

/// 二维码如果本身就是 dynamic-qr-code 接口链接，直接用会话 GET 一次。
async function fetchDynamicQrUrl(account, qrUrl) {
  try {
    const res = await fetch(qrUrl, {
      headers: headers(account.cookie, account.domain, account.bearer),
    });
    const text = await res.text();
    let code = null;
    let msg = '';
    let data = null;
    try {
      const parsed = JSON.parse(text);
      code = parsed.code;
      msg = parsed.msg || '';
      data = parsed.data;
    } catch {
      // 不是 JSON，保留原文
    }
    return {
      ok: res.status < 400 && code === 0,
      status: res.status,
      code,
      msg,
      body: text.slice(0, 300),
      data,
    };
  } catch (e) {
    return { ok: false, status: 0, code: null, msg: String(e), body: '' };
  }
}


function csrfFromCookie(cookie) {
  const m = /csrftoken=([^;]+)/.exec(cookie || '');
  return m ? m[1] : '';
}

function isDynamicQrUrl(s) {
  return /dynamic-qr-code/i.test(s) && /^https?:\/\//i.test(s);
}

async function scanLessonByQr(account, qrContent) {
  const res = await fetch(`https://${account.domain}/api/v3/app/scan`, {
    method: 'POST',
    headers: headers(account.cookie, account.domain, account.bearer),
    body: JSON.stringify({ scan_url: qrContent, url: qrContent }),
  });
  const data = await res.json().catch(() => ({}));
  const value = String(
    (data.data && (data.data.value || data.data.lessonId || data.data.lesson_id)) || '',
  );
  return { ok: Boolean(value), lessonId: value, code: data.code, msg: data.msg || '' };
}

async function verifyQrTicket(account, qrContent) {
  const res = await fetch(`https://${account.domain}/api/v3/app/qr-code/verify`, {
    method: 'POST',
    headers: { ...headers(account.cookie, account.domain, account.bearer), 'X-App-Flow': 'v3' },
    body: JSON.stringify({ qrContent, qrTime: Date.now() }),
  });
  const data = await res.json().catch(() => ({}));
  const d = data.data || {};
  const bean = d.ScanBean || d.scanBean || d.scan || {};
  const ticket = String(d.ticket || bean.ticket || '');
  return { ok: Boolean(ticket), ticket, code: data.code, msg: data.msg || '' };
}

/// 一人现场扫码 → 原文上传 → 所有账号用各自会话换 ticket 并签到。
async function signAllWithQr(env, qrContent) {
  const settings = await readSettings(env);
  const accounts = await readAccounts(env);
  const results = [];

  for (const account of accounts) {
    if (settings.accounts[account.name] === false) {
      results.push({ name: account.name, ok: false, detail: '已关闭该账号' });
      continue;
    }
    try {
      if (isDynamicQrUrl(qrContent)) {
        const direct = await fetchDynamicQrUrl(account, qrContent);
        if (direct.ok) {
          results.push({
            name: account.name,
            ok: true,
            detail: `直接打卡成功（HTTP ${direct.status}）`,
          });
          continue;
        }
        results.push({
          name: account.name,
          ok: false,
          detail: `直连失败：HTTP ${direct.status} code=${direct.code} ${direct.msg} ${direct.body}`.slice(0, 200),
        });
        continue;
      }
      let scanned = await scanLessonByQr(account, qrContent);
      if (!scanned.ok) {
        // 签到码可能解析不出课堂号：改用"正在上课"的第一节
        const listing = await lessonsOn(account.domain || DEFAULT_DOMAIN, account);
        const first = listing.lessons && listing.lessons[0];
        if (first && first.lessonId) {
          scanned = { ok: true, lessonId: first.lessonId, code: 0, msg: '用当前课堂兜底' };
        }
      }
      if (!scanned.ok) {
        results.push({
          name: account.name,
          ok: false,
          detail: `解析二维码失败：code=${scanned.code} ${scanned.msg}`,
        });
        continue;
      }
      const verified = await verifyQrTicket(account, qrContent);
      if (!verified.ok) {
        results.push({
          name: account.name,
          ok: false,
          detail: `换票失败：code=${verified.code} ${verified.msg}`,
        });
        continue;
      }
      const result = await doCheckin(
        { ...account, bearer: account.bearer },
        scanned.lessonId,
        verified.ticket,
      );
      results.push({
        name: account.name,
        ok: result.ok,
        detail: result.ok ? `已签到 课堂 ${scanned.lessonId}` : result.detail,
      });
    } catch (e) {
      results.push({ name: account.name, ok: false, detail: String(e) });
    }
  }

  const summary = results.map((r) => `${r.name}: ${r.ok ? '成功' : r.detail}`).join('；');
  await record(env, `二维码签到：${summary}`.slice(0, 180));
  return results;
}



/// 临时探测：APP 之外可能漏校验的入口。
/// 只做只读/无副作用的调用；上课时再跑一次看有没有返回内容。

async function pptProbe(env, lessonId, accountName) {
  const accounts = await readAccounts(env);
  const account = accountName ? accounts.find((a) => a.name === accountName) || accounts[0] : accounts[0];
  if (!account) return { error: '没有账号' };
  const host = account.domain || DEFAULT_DOMAIN;
  const h = headers(account.cookie, host);
  const out = { account: account.name, lessonId };
  try {
    const r = await fetch(
      `https://${host}/api/v3/classroom-report/student/detail?lesson_id=${encodeURIComponent(lessonId)}&front_time=${Date.now()}`,
      { headers: h },
    );
    const j = await r.json().catch(() => null);
    out.detailStatus = r.status;
    const d = (j && j.data) || {};
    out.detailMsg = (j && j.msg) || '';
    out.detailKeys = Object.keys(d);
    out.dataTypes = Object.keys(d).reduce((acc, k) => {
      const v = d[k];
      acc[k] = Array.isArray(v) ? `array(${v.length})` : (v && typeof v === 'object' ? `object(${Object.keys(v).slice(0, 8).join(',')})` : typeof v);
      return acc;
    }, {});
    for (const k of ['problem', 'quiz', 'presentation', 'detail']) {
      const v = d[k];
      if (v != null) out['sample_' + k] = JSON.stringify(v).slice(0, 600);
    }
    const plist = d.presentation || d.presentations || [];
    out.presentations = Array.isArray(plist) ? plist.slice(0, 3) : plist;
    const pid = Array.isArray(plist) && plist[0]
      ? plist[0].presentationId || plist[0].presentation_id || plist[0].id || null
      : null;
    if (pid) {
      const r2 = await fetch(
        `https://${host}/api/v3/classroom-report/student/ppt?lesson_id=${encodeURIComponent(lessonId)}&presentationId=${encodeURIComponent(pid)}`,
        { headers: h },
      );
      const j2 = await r2.json().catch(() => null);
      out.pptStatus = r2.status;
      out.pptCode = j2 && j2.code;
      const data = (j2 && j2.data) || {};
      out.pptDataKeys = Object.keys(data);
      out.pptDataTypes = Object.keys(data).reduce((acc, k) => {
        acc[k] = Array.isArray(data[k]) ? `array(${data[k].length})` : typeof data[k];
        return acc;
      }, {});
      const slides = data.slideList || [];
      out.slideCount = slides.length;
      out.firstSlideKeys = slides[0] ? Object.keys(slides[0]).slice(0, 30) : null;
      const withProblem = slides.filter((s) => s && s.problem != null);
      out.withProblemCount = withProblem.length;
      if (withProblem[0]) {
        const p0 = withProblem[0].problem;
        out.problemSampleKeys = Object.keys(p0);
        out.problemSampleType = p0.problemType;
        out.problemSampleBodyLen = (p0.body || '').length;
        out.problemSampleIndex = withProblem[0].index;
      }
    }
  } catch (e) {
    out.error = String(e);
  }
  return out;
}


async function pptScan(env, accountName) {
  const accounts = await readAccounts(env);
  const account = accountName ? accounts.find((a) => a.name === accountName) || accounts[0] : accounts[0];
  if (!account) return { error: '没有账号' };
  const host = account.domain || DEFAULT_DOMAIN;
  const h = headers(account.cookie, host);
  const out = { account: account.name, tried: [], hit: null };

  let items = [];
  try {
    const r = await fetch(`https://${host}/api/v3/activities/received/`, {
      method: 'POST',
      headers: { ...h, 'Content-Type': 'application/json' },
      body: JSON.stringify({ size: 30, type: [14], beginTime: null, endTime: null }),
    });
    const raw = await r.text();
    // 课件 id 是 19 位数字，直接 JSON.parse 会丢精度，先给数字值加引号
    const fixed = raw.replace(/("coursewareId"\s*:\s*)(\d+)/g, '$1"$2"');
    const j = JSON.parse(fixed || '{}');
    const data = j.data;
    if (Array.isArray(data)) items = data;
    else if (data && Array.isArray(data.list)) items = data.list;
    else if (data && Array.isArray(data.items)) items = data.items;
  } catch (e) {
    return { error: String(e) };
  }

  for (const item of items.slice(0, 10)) {
    const lessonId = String(item.coursewareId || '');
    if (!lessonId) continue;
    try {
      const r = await fetch(
        `https://${host}/api/v3/classroom-report/student/detail?lesson_id=${encodeURIComponent(lessonId)}&front_time=${Date.now()}`,
        { headers: h },
      );
      const j = await r.json().catch(() => ({}));
      const d = j.data || {};
      const plist = d.presentation || [];
      out.tried.push({ lessonId, title: item.coursewareTitle, pres: Array.isArray(plist) ? plist.length : -1 });
      if (!Array.isArray(plist) || !plist.length) continue;

      for (const pres of plist.slice(0, 2)) {
        const pid = pres.presentationId || pres.presentation_id || pres.id;
        if (!pid) continue;
        const r2 = await fetch(
          `https://${host}/api/v3/classroom-report/student/ppt?lesson_id=${encodeURIComponent(lessonId)}&presentationId=${encodeURIComponent(pid)}`,
          { headers: h },
        );
        const j2 = await r2.json().catch(() => ({}));
        const data = j2.data || {};
        const slides = data.slideList || [];
        const withProblem = slides.filter((s) => s && s.problem != null);
        out.hit = {
          lessonId,
          presentationId: pid,
          pptStatus: r2.status,
          code: j2.code,
          dataKeys: Object.keys(data),
          dataTypes: Object.keys(data).reduce((a, k) => {
            a[k] = Array.isArray(data[k]) ? `array(${data[k].length})` : typeof data[k];
            return a;
          }, {}),
          slideCount: slides.length,
          firstSlideKeys: slides[0] ? Object.keys(slides[0]).slice(0, 40) : null,
          withProblemCount: withProblem.length,
          problemSample: withProblem[0] ? JSON.stringify(withProblem[0].problem).slice(0, 500) : null,
          slideProblemSample: slides[0] && slides[0].problem ? Object.keys(slides[0].problem) : null,
        };
        if (withProblem.length) return out;
      }
    } catch (e) {
      out.tried.push({ lessonId, error: String(e) });
    }
  }
  return out;
}

async function xprobe(env, lessonId, accountName) {
  const accounts = await readAccounts(env);
  const account = accountName
    ? accounts.find((a) => a.name === accountName) || accounts[0]
    : accounts[0];
  if (!account) return { error: '没有账号' };

  const out = [];
  const host = account.domain || DEFAULT_DOMAIN;
  const csrf = csrfFromCookie(account.cookie);

  let classroomId = '';
  if (!lessonId) {
    const listing = await lessonsOn(host, account);
    const first = (listing.lessons && listing.lessons[0]) || {};
    lessonId = first.lessonId || '';
    classroomId = first.classroomId || '';
    out.push({
      step: '取当前课堂',
      lessonId,
      classroomId,
      keys: Object.keys(first),
      sample: JSON.stringify(first).slice(0, 200),
      error: listing.error || '',
    });
  }

  // 网页端（PC Web）风格的头
  const webHeaders = {
    Cookie: account.cookie,
    'User-Agent':
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    Accept: 'application/json, text/plain, */*',
    'Accept-Language': 'zh-CN,zh;q=0.9',
    Origin: `https://${host}`,
    Referer: `https://${host}/`,
    'X-CSRFToken': csrf,
    'X-Requested-With': 'XMLHttpRequest',
  };

  async function hit(step, path, init, headersOverride) {
    try {
      const res = await fetch(`https://${host}${path}`, {
        ...init,
        headers: headersOverride || headers(account.cookie, host, account.bearer),
      });
      const text = await res.text();
      let code = null;
      let msg = '';
      try {
        const j = JSON.parse(text);
        code = j.code ?? j.errorcode ?? null;
        msg = j.msg || j.errormsg || '';
      } catch {}
      out.push({ step, status: res.status, code, msg, body: text.slice(0, 260) });
    } catch (e) {
      out.push({ step, error: String(e) });
    }
  }

  // —— App 头 ——
  await hit('A1. current (app)', '/api/v3/lesson/checkin/dynamic-qr-code/current');
  await hit('A2. web_check_in (app 头 + csrf)', '/api/lesson/web_check_in', {
    method: 'POST',
    body: JSON.stringify({ lessonId }),
  }, { ...headers(account.cookie, host, account.bearer), 'X-CSRFToken': csrf });

  // —— PC Web 头 ——
  await hit('W1. current (web)', '/api/v3/lesson/checkin/dynamic-qr-code/current', undefined, webHeaders);
  await hit(
    'W2. current?lessonId (web)',
    `/api/v3/lesson/checkin/dynamic-qr-code/current?lessonId=${encodeURIComponent(lessonId || '')}`,
    undefined,
    webHeaders,
  );
  await hit('W3. web_check_in (web, lessonId)', '/api/lesson/web_check_in', {
    method: 'POST',
    body: JSON.stringify({ lessonId }),
  }, webHeaders);
  await hit('W4. web_check_in (web, lesson_id)', '/api/lesson/web_check_in', {
    method: 'POST',
    body: JSON.stringify({ lesson_id: lessonId }),
  }, webHeaders);
  await hit('W5. web_check_in (web, 空 body)', '/api/lesson/web_check_in', {
    method: 'POST',
    body: JSON.stringify({}),
  }, webHeaders);
  await hit('W6. web_check_in {lesson_id: classroomId}', '/api/lesson/web_check_in', {
    method: 'POST',
    body: JSON.stringify({ lesson_id: classroomId }),
  }, webHeaders);
  await hit('W7. web_check_in {lesson_id, classroomId}', '/api/lesson/web_check_in', {
    method: 'POST',
    body: JSON.stringify({ lesson_id: lessonId, classroom_id: classroomId }),
  }, webHeaders);
  await hit('W8. web_check_in {lesson_id, source:21}', '/api/lesson/web_check_in', {
    method: 'POST',
    body: JSON.stringify({ lesson_id: lessonId, source: 21 }),
  }, webHeaders);
  await hit('W9. web_check_in {lesson_id, lessonId, classroomId}', '/api/lesson/web_check_in', {
    method: 'POST',
    body: JSON.stringify({ lesson_id: lessonId, lessonId, classroomId }),
  }, webHeaders);
  await hit('T1. legacy get-token (GET)', `/api/legacy/lesson/get-token?lesson_id=${encodeURIComponent(lessonId || '')}`, undefined, webHeaders);
  await hit('T2. legacy get-token (POST)', '/api/legacy/lesson/get-token', {
    method: 'POST',
    body: JSON.stringify({ lesson_id: lessonId }),
  }, webHeaders);
  await hit('T3. checkin app-style', '/api/v3/lesson/checkin', {
    method: 'POST',
    body: JSON.stringify({ source: 21, lessonId, joinIfNotIn: true }),
  }, headers(account.cookie, host));

  // 取 UserID：用 T3 的 lessonToken（JWT）payload 或 basic-info
  let userId = '';
  try {
    const infoRes = await fetch(`https://${host}/api/v3/user/basic-info`, {
      headers: headers(account.cookie, host),
    });
    const info = await infoRes.json().catch(() => ({}));
    const d = info.data || {};
    userId = String(d.userId || d.user_id || d.id || '');
  } catch {}
  out.push({ step: '取 UserID', userId });
  const cookieNames = String(account.cookie || '')
    .split(';')
    .map((x) => x.split('=')[0].trim())
    .filter(Boolean);
  out.push({ step: 'cookie 名称', cookieNames });

  // 先拿一个真实的 lessonToken（普通 checkin 会返回 JWT）
  let lessonToken = '';
  try {
    const res = await fetch(`https://${host}/api/v3/lesson/checkin`, {
      method: 'POST',
      headers: headers(account.cookie, host),
      body: JSON.stringify({ source: 21, lessonId, joinIfNotIn: true }),
    });
    const j = await res.json().catch(() => ({}));
    lessonToken = String((j.data && j.data.lessonToken) || '');
    out.push({ step: '取 lessonToken', len: lessonToken.length });
  } catch (e) {
    out.push({ step: '取 lessonToken', error: String(e) });
  }

  const q = encodeURIComponent;
  const variants = [
    ['T4. GET UserID+lesson_id (web头)', `/api/legacy/lesson/get-token?UserID=${q(userId)}&lesson_id=${q(lessonId || '')}`, undefined, webHeaders],
    ['T5. GET UserID+lessonId (web头)', `/api/legacy/lesson/get-token?UserID=${q(userId)}&lessonId=${q(lessonId || '')}`, undefined, webHeaders],
    ['T6. GET UserID only (web头)', `/api/legacy/lesson/get-token?UserID=${q(userId)}`, undefined, webHeaders],
    ['T7. POST UserID+lesson_id (web头)', '/api/legacy/lesson/get-token', {
      method: 'POST', body: JSON.stringify({ UserID: Number(userId) || 0, lesson_id: lessonId }),
    }, webHeaders],
    ['T8. GET + Bearer lessonToken', `/api/legacy/lesson/get-token?UserID=${q(userId)}&lesson_id=${q(lessonId || '')}`, undefined,
      { ...webHeaders, Authorization: `Bearer ${lessonToken}` }],
    ['T9. GET + Authorization token', `/api/legacy/lesson/get-token?UserID=${q(userId)}&lesson_id=${q(lessonId || '')}`, undefined,
      { ...webHeaders, Authorization: lessonToken }],
    ['T10. GET + App 头', `/api/legacy/lesson/get-token?UserID=${q(userId)}&lesson_id=${q(lessonId || '')}`, undefined,
      headers(account.cookie, host)],
    ['T11. GET userid 小写', `/api/legacy/lesson/get-token?userid=${q(userId)}&lesson_id=${q(lessonId || '')}`, undefined, webHeaders],
    ['T12. GET user_id', `/api/legacy/lesson/get-token?user_id=${q(userId)}&lesson_id=${q(lessonId || '')}`, undefined, webHeaders],
    ['T13. GET x-user-id 头', `/api/legacy/lesson/get-token?lesson_id=${q(lessonId || '')}`, undefined,
      { ...webHeaders, 'X-User-Id': userId }],
    ['T14. GET token=lessonToken', `/api/legacy/lesson/get-token?UserID=${q(userId)}&lesson_id=${q(lessonId || '')}&token=${q(lessonToken)}`, undefined, webHeaders],
  ];

  for (const [label, path, init, hdr] of variants) {
    await hit(label, path, init, hdr);
  }

  // 额外：legacy 接口可能读的是长江专属 cookie 名（sessionid_cj / sessionid_cjdx）
  const sidMatch = /(?:^|;\s*)sessionid=([^;]+)/.exec(account.cookie || '');
  if (sidMatch) {
    const sidValue = sidMatch[1];
    const cookieWithAliases =
      `${account.cookie}; sessionid_cj=${sidValue}; sessionid_cjdx=${sidValue}`;
    const webHeadersAlias = { ...webHeaders, Cookie: cookieWithAliases };
    await hit(
      'T15. get-token + sessionid_cj 别名 cookie',
      `/api/legacy/lesson/get-token?UserID=${q(userId)}&lesson_id=${q(lessonId || '')}`,
      undefined,
      webHeadersAlias,
    );
  }

  // 教师端/签到相关的全部候选接口扫一遍（只读 GET）
  const sweepPaths = [
    '/api/v3/lesson/checkin/active',
    '/api/v3/lesson/checkin/current',
    '/api/v3/lesson/checkin/detail',
    '/api/v3/lesson/checkin/dynamic',
    '/api/v3/lesson/checkin/dynamic-qr',
    '/api/v3/lesson/checkin/dynamic-qr-code',
    '/api/v3/lesson/checkin/dynamic-qr-code/current',
    '/api/v3/lesson/checkin/info',
    '/api/v3/lesson/checkin/latest',
    '/api/v3/lesson/checkin/list',
    '/api/v3/lesson/checkin/qr',
    '/api/v3/lesson/checkin/status',
  ];
  for (const path of sweepPaths) {
    await hit('S ' + path.replace('/api/v3/lesson/checkin', 'ck'), `${path}?lessonId=${q(lessonId || '')}`, undefined,
      { ...headers(account.cookie, host), Authorization: `Bearer ${lessonToken}` });
  }

  return { account: account.name, lessonId: lessonId || '', results: out };
}


/// 关键实验：同样的 cookie，只改 source 调 checkin，看哪些 source 能过动态码校验。
async function sourceProbe(env, lessonId, accountName) {
  const accounts = await readAccounts(env);
  const account = accountName
    ? accounts.find((a) => a.name === accountName) || accounts[0]
    : accounts[0];
  if (!account) return { error: '没有账号' };

  const host = account.domain || DEFAULT_DOMAIN;
  if (!lessonId) {
    const listing = await lessonsOn(host, account);
    lessonId = (listing.lessons && listing.lessons[0] && listing.lessons[0].lessonId) || '';
  }
  if (!lessonId) return { error: '没有正在进行的课堂' };

  const out = [];
  const cases = [
    ['s21 + joinIfNotIn (App 现行)', { source: 21, lessonId, joinIfNotIn: true }],
    ['s5 (网页 fullscreen)', { source: 5, lessonId }],
    ['s1 (开课端)', { source: 1, lessonId }],
    ['s14 (邀请码)', { source: 14, lessonId }],
    ['s21 不带 joinIfNotIn', { source: 21, lessonId }],
  ];

  for (const [label, body] of cases) {
    try {
      const res = await fetch(`https://${host}/api/v3/lesson/checkin`, {
        method: 'POST',
        headers: headers(account.cookie, host),
        body: JSON.stringify(body),
      });
      const text = await res.text();
      let code = null;
      let msg = '';
      try {
        const j = JSON.parse(text);
        code = j.code ?? null;
        msg = j.msg || '';
      } catch {}
      out.push({ case: label, status: res.status, code, msg, body: text.slice(0, 200) });
    } catch (e) {
      out.push({ case: label, error: String(e) });
    }
  }
  return { account: account.name, lessonId, results: out };
}

async function record(env, detail) {
  const raw = await env.YKT_KV.get('events');
  let events = [];
  try {
    events = raw ? JSON.parse(raw) : [];
  } catch {
    events = [];
  }
  // 同一条消息 30 分钟内只记一次：cookie 过期时每分钟都会失败，
  // 不限流的话一天能写爆 KV 免费额度（1000 次写/天）。
  const top = events[0];
  if (top && top.detail === detail) {
    const age = Date.now() - Date.parse(top.time || 0);
    if (Number.isFinite(age) && age < 30 * 60 * 1000) return;
  }
  events.unshift({ time: new Date().toISOString(), detail });
  await env.YKT_KV.put('events', JSON.stringify(events.slice(0, 20)));
}

// ---------------------------------------------------------------- 雨课堂

async function lessonsOn(host, account) {
  const res = await fetch(`https://${host}/api/v3/classroom/on-lesson`, {
    headers: headers(account.cookie, host),
  });
  if (!res.ok) return { lessons: [], error: `HTTP ${res.status}` };
  let data;
  try {
    data = await res.json();
  } catch {
    return { lessons: [], error: '响应不是 JSON' };
  }
  if (data.code !== 0 && data.code != null) {
    return { lessons: [], error: `code=${data.code} ${data.msg || ''}`.trim() };
  }
  const raw = (data.data && data.data.onLessonClassrooms) || [];
  const lessons = raw
    .filter((x) => x && (x.lessonId || x.lessonid))
    .map((x) => ({
      lessonId: String(x.lessonId || x.lessonid || ''),
      courseId: String(x.courseId || x.course_id || ''),
      courseName: x.courseName || x.course_name || '',
      classroomId: String(x.classroomId || ''),
    }));
  return { lessons, error: null };
}

async function activeLessons(account) {
  // 先试账号自己的域名，失败再把所有候选站点试一遍。
  // 存在 KV 里的域名可能来自旧版本（默认写成了 www），所以不能只信它。
  const hosts = [];
  if (account.domain) hosts.push(account.domain);
  for (const host of CANDIDATE_DOMAINS) {
    if (!hosts.includes(host)) hosts.push(host);
  }

  let last = { lessons: [], error: '没有可用域名' };
  for (const host of hosts) {
    const result = await lessonsOn(host, account);
    result.host = host;
    if (!result.error) {
      if (host !== account.domain) account.discovered = true;
      account.domain = host; // 记住这次成功的站点，后续直接用
      return result;
    }
    // 只有"登录态/域名不对"才继续换站点；其它错误（如 50030）说明站点是对的
    const code = (result.error.match(/code=(\d+)/) || [])[1];
    if (code && code !== '50000' && code !== '401') {
      return result;
    }
    last = result;
  }
  return last;
}

async function doCheckin(account, lessonId, ticket) {
  const host = account.domain || CANDIDATE_DOMAINS[0];
  const res = await fetch(`https://${host}/api/v3/lesson/checkin`, {
    method: 'POST',
    headers: headers(account.cookie, host),
    body: JSON.stringify({
      source: 21,
      lessonId,
      joinIfNotIn: true,
      ...(ticket ? { ticket } : {}),
    }),
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }
  const token = (data.data && data.data.lessonToken) || '';
  const body = JSON.stringify(data).slice(0, 300);
  console.log(
    `[checkin] lesson=${lessonId} status=${res.status} code=${data.code} msg=${data.msg || ''} ` +
      `headers_sent=${JSON.stringify({ xtbz: 'ykt', client: 'app' })} body=${body}`,
  );
  return {
    ok: res.ok && !!token,
    code: data.code,
    message: data.msg || '',
    detail: res.ok ? (token ? '拿到 lessonToken' : `code=${data.code} ${data.msg || ''}`) : `HTTP ${res.status}`,
  };
}

async function signedSet(env, name) {
  const raw = await env.YKT_KV.get(`signed:${name}`);
  try {
    return new Set(raw ? JSON.parse(raw) : []);
  } catch {
    return new Set();
  }
}

async function skippedSet(env, name) {
  const raw = await env.YKT_KV.get(`skipped:${name}`);
  try {
    return new Set(raw ? JSON.parse(raw) : []);
  } catch {
    return new Set();
  }
}

async function saveSkipped(env, name, set) {
  await env.YKT_KV.put(`skipped:${name}`, JSON.stringify(Array.from(set).slice(-50)), {
    expirationTtl: 21600, // 6 小时后自动清空，避免课堂重开时被永久跳过
  });
}

async function saveSigned(env, name, set) {
  await env.YKT_KV.put(`signed:${name}`, JSON.stringify(Array.from(set).slice(-50)));
}

async function pollAll(env) {
  const settings = await readSettings(env);
  if (settings.mode !== 'auto') return { signedCount: 0, failures: [], paused: true };
  if (!inWindow(settings)) return { signedCount: 0, failures: [], outsideWindow: true };

  const accounts = await readAccounts(env);
  let signedCount = 0;
  const failures = [];
  const nowMs = Date.now();

  const task = activeTask(settings, nowMs);
  if (task && task.__none) {
    return { signedCount: 0, failures: [], outsideSchedule: true };
  }
  const wantedCourseIds = task && Array.isArray(task.courseIds) && task.courseIds.length
    ? new Set(task.courseIds.map(String))
    : null;

  for (const account of accounts) {
    if (settings.accounts[account.name] === false) continue;
    const { lessons, error } = await activeLessons(account);
    if (error) {
      failures.push(`${account.name}: ${error}`);
      continue;
    }
    if (!lessons.length) continue;

    const signed = await signedSet(env, account.name);
    const skipped = await skippedSet(env, account.name);
    const signedBefore = signed.size;
    const skippedBefore = skipped.size;
    for (const lesson of lessons) {
      const lessonId = String(lesson.lessonId || lesson.id || '');
      if (!lessonId || signed.has(lessonId)) continue;
      if (wantedCourseIds) {
        const courseId = String(lesson.courseId || lesson.classroomId || '');
        if (!wantedCourseIds.has(courseId)) continue;
      }

      // 延时：先记下"第一次发现"的时间，等够 delaySeconds 再签
      if (settings.delaySeconds > 0) {
        const pendingKey = `pending:${account.name}:${lessonId}`;
        const firstSeen = Number(await env.YKT_KV.get(pendingKey)) || 0;
        if (!firstSeen) {
          await env.YKT_KV.put(pendingKey, String(nowMs), { expirationTtl: 7200 });
          await record(
            env,
            `${account.name} 发现课堂 ${lesson.courseName || lessonId}，${settings.delaySeconds} 秒后签到`,
          );
          continue;
        }
        if (nowMs - firstSeen < settings.delaySeconds * 1000) continue;
      }

      if (skipped.has(lessonId)) continue;

      console.log(`[poll] account=${account.name} lesson=${lessonId} host=${account.domain || '?'} 尝试签到`);
      const result = await doCheckin(account, lessonId);
      if (settings.delaySeconds > 0) {
        await env.YKT_KV.delete(`pending:${account.name}:${lessonId}`);
      }
      if (result.code === 50070) {
        // 动态二维码签到：服务端拿不到码，重试没有意义
        skipped.add(lessonId);
        await record(
          env,
          `${account.name} ${lesson.courseName || lessonId} 需要扫码签到，服务器无法自动完成`,
        );
        continue;
      }
      if (result.ok) {
        signed.add(lessonId);
        signedCount += 1;
        await record(env, `${account.name} 已签到 ${lesson.courseName || lessonId}`);
      } else {
        failures.push(`${account.name} 签到失败: ${result.detail}`);
      }
    }
    // KV 免费额度每天只有 1000 次写：没变化就不写
    if (signed.size !== signedBefore) await saveSigned(env, account.name, signed);
    if (skipped.size !== skippedBefore) await saveSkipped(env, account.name, skipped);
  }

  if (failures.length) await record(env, failures.slice(0, 3).join('；'));
  // 探测到正确站点后回写，避免每次轮询都重新试一遍
  if (accounts.some((a) => a.discovered)) {
    await writeAccounts(env, accounts);
    for (const a of accounts) delete a.discovered;
  }
  return { signedCount, failures };
}

// ---------------------------------------------------------------- 路由

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const token = request.headers.get('X-Token') || '';
    if (!env.YKT_TOKEN || token !== env.YKT_TOKEN) {
      return json({ ok: false, error: '口令错误' }, 401);
    }

    if (url.pathname === '/api/status') {
      const accounts = await readAccounts(env);
      let events = [];
      try {
        events = JSON.parse((await env.YKT_KV.get('events')) || '[]');
      } catch {
        events = [];
      }
      const settings = await readSettings(env);
      return json({
        ok: true,
        running: settings.enabled,
        enabled: settings.enabled,
        mode: settings.mode,
        build: 'v6-schedule',
        tasks: settings.tasks,
        delaySeconds: settings.delaySeconds,
        window: settings.window,
        encrypted: !!(env.DATA_KEY || '').trim(),
        accounts: accounts.map((a) => ({
          name: a.name,
          domain: a.domain || DEFAULT_DOMAIN,
          enabled: settings.accounts[a.name] !== false,
        })),
        events,
      });
    }

    if (url.pathname === '/api/health') {
      const accounts = await readAccounts(env);
      const items = [];
      if (!accounts.length) {
        items.push({ name: '账号', ok: false, detail: '还没有上传账号' });
      } else {
        const account = accounts[0];
        const t0 = Date.now();
        const { lessons, error } = await activeLessons(account);
        // 顺带把"需要扫码"的课堂标出来
        for (const lesson of lessons) {
          const lid = String(lesson.lessonId || lesson.id || '');
          if (!lid) continue;
          const probe = await doCheckin(account, lid);
          if (probe.code === 50070) {
            items.push({
              name: `${lesson.courseName || lid} 签到方式`,
              ok: false,
              detail: '需要扫码签到，服务器无法自动完成（请用 App 手动扫）',
            });
          }
          break;
        }

        items.push({
          name: `${account.name} 课程接口`,
          ok: !error,
          detail:
            (error ? `${error} ` : `正常，正在上课 ${lessons.length} 门 `) +
            `@${account.domain || '未识别'}`,
          ms: Date.now() - t0,
        });
        if (!error && lessons.length) {
          const lessonId = String(lessons[0].lessonId || lessons[0].id || '');
          const t1 = Date.now();
          const result = await doCheckin(account, lessonId);
          items.push({
            name: `签到演练：${lessons[0].courseName || lessonId}`,
            ok: result.ok,
            detail: result.detail,
            ms: Date.now() - t1,
          });
        }
      }
      return json({ ok: items.every((i) => i.ok), items, encrypted: !!(env.DATA_KEY || '').trim() });
    }

    if (url.pathname === '/api/register' && request.method === 'POST') {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ ok: false, error: '请求不是 JSON' }, 400);
      }
      const incoming = (body.accounts || []).filter((a) => a && a.cookie);
      if (!incoming.length) return json({ ok: false, error: '没有有效的 cookie' }, 400);

      const existing = await readAccounts(env);
      const byName = new Map(existing.map((a) => [a.name, a]));
      for (const item of incoming) {
        const name = item.name || 'account';
        byName.set(name, {
          name,
          cookie: item.cookie,
          domain: (item.domain || DEFAULT_DOMAIN).replace(/^https?:\/\//, '').replace(/\/.*$/, ''),
          enc: null,
        });
      }
      await writeAccounts(env, Array.from(byName.values()));
      await record(env, `已更新账号：${incoming.map((a) => a.name || 'account').join(', ')}`);
      return json({ ok: true, count: byName.size });
    }

    if (url.pathname === '/api/settings' && request.method === 'POST') {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ ok: false, error: '请求不是 JSON' }, 400);
      }
      const settings = await readSettings(env);
      if (typeof body.mode === 'string' && ['auto', 'qr', 'off'].includes(body.mode)) {
        settings.mode = body.mode;
        settings.enabled = body.mode !== 'off';
      }
      if (typeof body.enabled === 'boolean') {
        settings.enabled = body.enabled;
        if (!body.enabled) settings.mode = 'off';
        else if (settings.mode === 'off') settings.mode = 'auto';
      }
      if (body.delaySeconds !== undefined) {
        settings.delaySeconds = Math.max(0, Math.min(3600, Number(body.delaySeconds) || 0));
      }
      if (Array.isArray(body.tasks)) {
        settings.tasks = body.tasks
          .filter((x) => x && x.time)
          .slice(0, 60)
          .map((x) => ({
            id: String(x.id || `${x.time}-${Math.random().toString(36).slice(2, 8)}`),
            time: x.time,
            weekdays: (Array.isArray(x.weekdays) ? x.weekdays : []).map(Number).filter((d) => d >= 1 && d <= 7),
            courseIds: (Array.isArray(x.courseIds) ? x.courseIds : []).map(String),
            courseNames: (Array.isArray(x.courseNames) ? x.courseNames : []).map(String),
            leadMinutes: Math.max(0, Math.min(120, Number(x.leadMinutes ?? 5))),
            lagMinutes: Math.max(0, Math.min(120, Number(x.lagMinutes ?? 5))),
            enabled: x.enabled !== false,
          }));
      }
      if (body.window && typeof body.window === 'object') {
        settings.window = {
          enabled: body.window.enabled === true,
          start: /^\d{2}:\d{2}$/.test(body.window.start || '') ? body.window.start : settings.window.start,
          end: /^\d{2}:\d{2}$/.test(body.window.end || '') ? body.window.end : settings.window.end,
          tzOffset: settings.window.tzOffset || 8,
        };
      }
      if (body.account && body.account.name) {
        settings.accounts[body.account.name] = body.account.enabled !== false;
      }
      await writeSettings(env, settings);
      await record(
        env,
        `设置已更新：模式=${{ auto: '自动检测', qr: '扫码同步', off: '已关闭' }[settings.mode]}` +
          `，延时=${settings.delaySeconds}秒` +
          `，时段=${settings.window.enabled ? `${settings.window.start}-${settings.window.end}` : '全天'}` +
          (body.account ? `，${body.account.name}=${body.account.enabled ? '开' : '关'}` : ''),
      );
      return json({ ok: true, enabled: settings.enabled, accounts: settings.accounts });
    }

    if (url.pathname === '/api/events/clear' && request.method === 'POST') {
      await env.YKT_KV.put('events', '[]');
      return json({ ok: true });
    }

    if (url.pathname === '/api/remove' && request.method === 'POST') {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ ok: false, error: '请求不是 JSON' }, 400);
      }
      const name = body.name || '';
      const accounts = (await readAccounts(env)).filter((a) => a.name !== name);
      await writeAccounts(env, accounts);
      await record(env, `已删除账号：${name}`);
      return json({ ok: true, count: accounts.length });
    }

    if (url.pathname === '/api/ppt-scan' && request.method === 'POST') {
      let body = {};
      try {
        body = await request.json();
      } catch {}
      return json(await pptScan(env, body.account || ''));
    }

    if (url.pathname === '/api/ppt-probe' && request.method === 'POST') {
      let body = {};
      try {
        body = await request.json();
      } catch {}
      return json(await pptProbe(env, body.lessonId || '', body.account || ''));
    }

    if (url.pathname === '/api/source-probe' && request.method === 'POST') {
      let body = {};
      try {
        body = await request.json();
      } catch {}
      const result = await sourceProbe(env, body.lessonId || '', body.account || '');
      return json(result);
    }

    if (url.pathname === '/api/xprobe' && request.method === 'POST') {
      let body = {};
      try {
        body = await request.json();
      } catch {}
      const result = await xprobe(env, body.lessonId || '', body.account || '');
      return json(result);
    }

    if (url.pathname === '/api/qr' && request.method === 'POST') {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ ok: false, error: '请求不是 JSON' }, 400);
      }
      const qrContent = String(body.qrContent || '').trim();
      if (!qrContent) return json({ ok: false, error: '缺少 qrContent' }, 400);
      const results = await signAllWithQr(env, qrContent);
      return json({ ok: results.some((r) => r.ok), results });
    }

    if (url.pathname === '/api/run') {
      const result = await pollAll(env);
      return json({ ok: result.failures.length === 0, ...result });
    }

    return json({ ok: false, error: '未知接口' }, 404);
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(pollAll(env));
  },
};
