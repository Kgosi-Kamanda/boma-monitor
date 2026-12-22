import { atLeast } from '../findings.mjs';

const API = 'https://api.clickup.com/api/v2';
const PRIORITY = { red: 1, amber: 2, info: 4 }; // 1 urgent, 2 high, 4 low

export function clickupSettings(cfg, env = process.env) {
  const c = cfg.alerts.clickup;
  return {
    enabled: !!c.enabled,
    token: env.CLICKUP_API_TOKEN || null,
    listId: env.CLICKUP_LIST_ID || c.listId || null,
    minSeverity: c.minSeverity ?? 'red',
    closedStatus: c.closedStatus ?? null,
    maxTasksPerRun: c.maxTasksPerRun ?? 10,
    tags: c.tags ?? ['boma'],
  };
}

async function call(fetchImpl, token, method, url, body) {
  const res = await fetchImpl(`${API}${url}`, {
    method,
    headers: { Authorization: token, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(20_000),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`ClickUp ${method} ${url.replace(/\/[^/]+$/, '/…')} → ${res.status} ${text.slice(0, 200)}`);
  return text ? JSON.parse(text) : {};
}

function describe(f, reportPath) {
  return [
    f.detail,
    f.fix ? `\n**Fix**\n\`\`\`\n${f.fix}\n\`\`\`` : '',
    `\n_Raised by Boma (${f.severity}, ${f.category}). Full report on the Mac: ${reportPath}_`,
    `\n<!-- boma:${f.key} -->`,
  ].join('\n');
}

/**
 * One task per new finding at or above minSeverity; a comment when a finding
 * escalates; a comment (and optionally a status change) when it's resolved.
 */
export async function syncClickup({ cfg, state, fresh, escalated, resolved, reportPath, fetchImpl = fetch, env }) {
  const s = clickupSettings(cfg, env);
  const log = { created: 0, commented: 0, closed: 0, skipped: 0, errors: [] };
  if (!s.enabled) return { ...log, disabled: true };
  if (!s.token || !s.listId) {
    log.errors.push('ClickUp is enabled but CLICKUP_API_TOKEN or CLICKUP_LIST_ID is missing from .env');
    return log;
  }

  const toOpen = fresh.filter((f) => atLeast(f.severity, s.minSeverity));
  for (const f of toOpen) {
    if (log.created >= s.maxTasksPerRun) {
      log.skipped++;
      continue;
    }
    try {
      const t = await call(fetchImpl, s.token, 'POST', `/list/${s.listId}/task`, {
        name: `[Boma] ${f.title}`.slice(0, 250),
        description: describe(f, reportPath).replace(/[`*_]/g, ''),
        markdown_content: describe(f, reportPath),
        priority: PRIORITY[f.severity],
        tags: s.tags,
      });
      state.findings[f.key].clickupTaskId = t.id;
      log.created++;
    } catch (e) {
      log.errors.push(e.message);
    }
  }

  for (const f of escalated) {
    const id = state.findings[f.key]?.clickupTaskId;
    try {
      if (id) {
        await call(fetchImpl, s.token, 'POST', `/task/${id}/comment`, { comment_text: `Boma: this is now ${f.severity}. ${f.title}` });
        log.commented++;
      } else if (atLeast(f.severity, s.minSeverity) && log.created < s.maxTasksPerRun) {
        const t = await call(fetchImpl, s.token, 'POST', `/list/${s.listId}/task`, {
          name: `[Boma] ${f.title}`.slice(0, 250), markdown_content: describe(f, reportPath), priority: PRIORITY[f.severity], tags: s.tags,
        });
        state.findings[f.key].clickupTaskId = t.id;
        log.created++;
      }
    } catch (e) {
      log.errors.push(e.message);
    }
  }

  for (const r of resolved) {
    if (!r.clickupTaskId) continue;
    try {
      await call(fetchImpl, s.token, 'POST', `/task/${r.clickupTaskId}/comment`, {
        comment_text: `Boma: resolved. Checked ${new Date(r.resolvedAt).toISOString().slice(0, 16).replace('T', ' ')} and it's no longer a problem.`,
      });
      log.commented++;
      if (s.closedStatus) {
        await call(fetchImpl, s.token, 'PUT', `/task/${r.clickupTaskId}`, { status: s.closedStatus });
        log.closed++;
      }
    } catch (e) {
      log.errors.push(e.message);
    }
  }
  return log;
}

/** Used by `boma doctor`: confirms the token can see the list without creating anything. */
export async function checkClickup(cfg, fetchImpl = fetch, env) {
  const s = clickupSettings(cfg, env);
  if (!s.enabled) return { ok: true, note: 'disabled in boma.config.json' };
  if (!s.token || !s.listId) return { ok: false, note: 'CLICKUP_API_TOKEN / CLICKUP_LIST_ID missing in .env' };
  try {
    const l = await call(fetchImpl, s.token, 'GET', `/list/${s.listId}`);
    return { ok: true, note: `will create tasks in list "${l.name}"` };
  } catch (e) {
    return { ok: false, note: e.message };
  }
}
