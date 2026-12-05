/**
 * 雨课堂云端签到 - Cloudflare Worker 版
 *
 * 部署后：
 *   - Cron 每分钟检查一次有没有课，有就自动签到
 *   - App 里填这个 Worker 的地址 + 口令，就能上传凭据、看状态
 *
 * 环境变量与绑定（在 Cloudflare 控制台设置）：
 *   TOKEN  访问口令（必填，随便设置一串）
 *   YKT_KV KV 命名空间绑定（必填，用来存账号和签到记录）
 */

const UA =
  'Mozilla/5.0 (Linux; Android 14; Pixel 6) AppleWebKit/537.36 ' +
  '(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36 RainClassroom/6.6.0';

const DEFAULT_DOMAIN = 'www.yuketang.cn';

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}

function headers(cookie, auth) {
  const h = {
    'User-Agent': UA,
    Cookie: cookie,
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'X-Requested-With': 'XMLHttpRequest',
    Referer: `https://${DEFAULT_DOMAIN}/`,
  };
  if (auth) h.Authorization = `Bearer ${auth}`;
  return h;
}

async function readAccounts(env) {
  const raw = await env.YKT_KV.get('accounts');
  if (!raw) return [];
  try {
    const list = JSON.parse(raw);
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

async function writeAccounts(env, accounts) {
  await env.YKT_KV.put('accounts', JSON.stringify(accounts));
}

async function record(env, detail) {
  const raw = await env.YKT_KV.get('events');
  let events = [];
  try {
    events = raw ? JSON.parse(raw) : [];
  } catch {
    events = [];
  }
  events.unshift({ time: new Date().toISOString(), detail });
  await env.YKT_KV.put('events', JSON.stringify(events.slice(0, 20)));
}

async function activeLessons(account) {
  const res = await fetch(`https://${DEFAULT_DOMAIN}/api/v3/classroom/on-lesson-upcoming-exam`, {
    headers: headers(account.cookie),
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
  return { lessons: (data.data && data.data.onLessonClassrooms) || [], error: null };
}

async function doCheckin(account, lessonId) {
  const res = await fetch(`https://${DEFAULT_DOMAIN}/api/v3/lesson/checkin`, {
    method: 'POST',
    headers: headers(account.cookie),
    body: JSON.stringify({ source: 21, lessonId, joinIfNotIn: true }),
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }
  const token = (data.data && data.data.lessonToken) || '';
  return {
    ok: res.ok && !!token,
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

async function saveSigned(env, name, set) {
  const arr = Array.from(set).slice(-50);
  await env.YKT_KV.put(`signed:${name}`, JSON.stringify(arr));
}

/** 轮询所有账号并签到；返回本次签到数量。 */
async function pollAll(env) {
  const accounts = await readAccounts(env);
  let signedCount = 0;
  const failures = [];

  for (const account of accounts) {
    const { lessons, error } = await activeLessons(account);
    if (error) {
      failures.push(`${account.name}: ${error}`);
      continue;
    }
    if (!lessons.length) continue;

    const signed = await signedSet(env, account.name);
    for (const lesson of lessons) {
      const lessonId = String(lesson.lessonId || lesson.id || '');
      if (!lessonId || signed.has(lessonId)) continue;
      const result = await doCheckin(account, lessonId);
      if (result.ok) {
        signed.add(lessonId);
        signedCount += 1;
        await record(env, `${account.name} 已签到 ${lesson.courseName || lessonId}`);
      } else {
        failures.push(`${account.name} 签到失败: ${result.detail}`);
      }
    }
    await saveSigned(env, account.name, signed);
  }

  if (failures.length) {
    await record(env, failures.slice(0, 3).join('；'));
  }
  return { signedCount, failures };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const token = request.headers.get('X-Token') || '';
    if (!env.TOKEN || token !== env.TOKEN) {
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
      return json({
        ok: true,
        running: true,
        accounts: accounts.map((a) => a.name),
        events,
      });
    }

    if (url.pathname === '/api/health') {
      const accounts = await readAccounts(env);
      if (!accounts.length) {
        return json({ ok: false, items: [{ name: '账号', ok: false, detail: '还没有上传账号' }] });
      }
      const account = accounts[0];
      const start = Date.now();
      const { lessons, error } = await activeLessons(account);
      const ms = Date.now() - start;
      const items = [
        {
          name: `${account.name} 课程接口`,
          ok: !error,
          detail: error || `正常，正在上课 ${lessons.length} 门`,
          ms,
        },
      ];
      if (!error && lessons.length) {
        const lessonId = String(lessons[0].lessonId || lessons[0].id || '');
        const t0 = Date.now();
        const result = await doCheckin(account, lessonId);
        items.push({
          name: `签到演练：${lessons[0].courseName || lessonId}`,
          ok: result.ok,
          detail: result.detail,
          ms: Date.now() - t0,
        });
      }
      return json({ ok: items.every((i) => i.ok), items });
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
        byName.set(item.name || 'account', { name: item.name || 'account', cookie: item.cookie });
      }
      const merged = Array.from(byName.values());
      await writeAccounts(env, merged);
      await record(env, `已更新账号：${incoming.map((a) => a.name || 'account').join(', ')}`);
      return json({ ok: true, count: merged.length });
    }

    // 手动触发一次轮询，方便测试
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
