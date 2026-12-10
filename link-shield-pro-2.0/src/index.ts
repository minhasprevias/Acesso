export interface Env {
  DATA: KVNamespace;
  ADMIN_PIN: string;
  TURNSTILE_SECRET: string;
  COOKIE_SECRET: string;
  TURNSTILE_SITE_KEY: string;
}

type ProtectionMode = "none" | "basic" | "v2";
type BotAction = "safe" | "redirect";

type Settings = {
  destination: string;
  enabled: boolean;
  protection: ProtectionMode;
  botAction: BotAction;
  botRedirect: string;
  updatedAt: string;
};

type Visit = {
  id: string;
  at: string;
  country: string;
  region: string;
  city: string;
  source: string;
  device: string;
  browser: string;
  status: string;
  ipTag: string;
};

const DEFAULTS: Settings = {
  destination: "https://example.com/",
  enabled: false,
  protection: "basic",
  botAction: "safe",
  botRedirect: "https://www.google.com/",
  updatedAt: new Date(0).toISOString(),
};

const MAX_EVENTS = 500;

const BOT_UA =
  /\b(bot|crawler|spider|scrapy|headless|phantomjs|selenium|puppeteer|playwright|curl\/|wget\/|python-requests|httpx\/|aiohttp|go-http|java\/|libwww|okhttp|axios\/|node-fetch|undici)\b/i;

const H: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Cache-Control": "no-store",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self' https://challenges.cloudflare.com 'unsafe-inline'; frame-src https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
};

function res(b: BodyInit | null, s = 200, h: Record<string, string> = {}) {
  return new Response(b, { status: s, headers: { ...H, ...h } });
}

function json(v: unknown, s = 200) {
  return res(JSON.stringify(v), s, {
    "Content-Type": "application/json; charset=utf-8",
  });
}

function validUrl(v: unknown): v is string {
  if (typeof v !== "string" || v.length > 2048) return false;
  try {
    const u = new URL(v);
    return (
      ["http:", "https:"].includes(u.protocol) &&
      !["localhost", "127.0.0.1", "::1"].includes(u.hostname) &&
      !u.username &&
      !u.password
    );
  } catch {
    return false;
  }
}

async function hash(v: string) {
  const b = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(v)
  );
  return [...new Uint8Array(b)]
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

async function sign(v: string, secret: string) {
  const k = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const b = await crypto.subtle.sign(
    "HMAC",
    k,
    new TextEncoder().encode(v)
  );
  return btoa(String.fromCharCode(...new Uint8Array(b)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function human(r: Request, e: Env) {
  const m = (r.headers.get("cookie") || "").match(
    /(?:^|;\s*)ls_human=([A-Za-z0-9._-]+)/
  );
  if (!m) return false;
  const [p, s] = m[1].split(".");
  if (!p || !s || s !== (await sign(p, e.COOKIE_SECRET || ""))) return false;
  try {
    return JSON.parse(atob(p.replace(/-/g, "+").replace(/_/g, "/"))).exp >
      Date.now();
  } catch {
    return false;
  }
}

async function cookie(e: Env) {
  const p = btoa(JSON.stringify({ exp: Date.now() + 1800000 }))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  return p + "." + (await sign(p, e.COOKIE_SECRET || ""));
}

async function getSettings(e: Env): Promise<Settings> {
  const x = await e.DATA.get("settings");
  if (!x) return DEFAULTS;
  try {
    const p = JSON.parse(x);
    return {
      destination:
        typeof p.destination === "string" ? p.destination : DEFAULTS.destination,
      enabled: p.enabled === true,
      protection: (["none", "basic", "v2"].includes(p.protection)
        ? p.protection
        : DEFAULTS.protection) as ProtectionMode,
      botAction: (p.botAction === "redirect" ? "redirect" : "safe") as BotAction,
      botRedirect:
        typeof p.botRedirect === "string" && validUrl(p.botRedirect)
          ? p.botRedirect
          : DEFAULTS.botRedirect,
      updatedAt: p.updatedAt || DEFAULTS.updatedAt,
    };
  } catch {
    return DEFAULTS;
  }
}

async function isAdmin(r: Request, e: Env) {
  const a = r.headers.get("x-admin-pin") || "";
  const b = e.ADMIN_PIN || "";
  if (!b || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

function scoreBot(r: Request): number {
  let score = 0;
  const ua = r.headers.get("user-agent") || "";
  if (!ua) score += 40;
  if (BOT_UA.test(ua)) score += 50;
  if (/Headless|PhantomJS|Selenium|Puppeteer|Playwright/i.test(ua)) score += 30;

  const accept = r.headers.get("accept") || "";
  if (!accept || accept === "*/*") score += 15;
  if (!r.headers.get("accept-language")) score += 15;
  if (!r.headers.get("accept-encoding")) score += 10;

  // Headers típicos de navegador real ausentes
  if (!r.headers.get("sec-fetch-site") && !r.headers.get("sec-ch-ua")) score += 10;
  if (r.headers.get("sec-fetch-mode") === "navigate" === false && score > 0)
    score += 5;

  // Cloudflare bot score se disponível
  const cf = (r as Request & { cf?: { botManagement?: { score?: number } } }).cf;
  if (cf?.botManagement?.score !== undefined) {
    if (cf.botManagement.score < 30) score += 40;
    else if (cf.botManagement.score < 50) score += 20;
  }

  return Math.min(100, score);
}

function isSuspicious(r: Request, mode: ProtectionMode): boolean {
  if (mode === "none") return false;
  const score = scoreBot(r);
  if (mode === "basic") return score >= 40;
  // v2: mais rigoroso
  return score >= 25;
}

async function logVisit(r: Request, e: Env, status = "verificado") {
  const cf =
    (r as Request & { cf?: { country?: string; region?: string; city?: string } })
      .cf || {};
  const ua = r.headers.get("user-agent") || "";
  const device = /mobile|android|iphone/i.test(ua)
    ? "Celular"
    : /ipad|tablet/i.test(ua)
      ? "Tablet"
      : "Desktop";
  const browser = /Edg\//.test(ua)
    ? "Edge"
    : /Firefox\//.test(ua)
      ? "Firefox"
      : /Chrome\//.test(ua)
        ? "Chrome"
        : /Safari\//.test(ua)
          ? "Safari"
          : "Outro";
  let source = "Acesso direto";
  try {
    const ref = r.headers.get("referer");
    if (ref) source = new URL(ref).hostname;
  } catch {}
  const ip = r.headers.get("cf-connecting-ip") || "unknown";
  const day = new Date().toISOString().slice(0, 10);
  const v: Visit = {
    id: crypto.randomUUID(),
    at: new Date().toISOString(),
    country: cf.country || "Desconhecido",
    region: cf.region || "—",
    city: cf.city || "—",
    source,
    device,
    browser,
    status,
    ipTag: (await hash(day + ":" + ip)).slice(0, 12),
  };
  const key = "visit:" + Date.now() + ":" + v.id;
  await e.DATA.put(key, JSON.stringify(v), { expirationTtl: 2592000 });
  const old = (await e.DATA.get("visit-index", "json")) as string[] | null;
  await e.DATA.put(
    "visit-index",
    JSON.stringify([key, ...(Array.isArray(old) ? old : [])].slice(0, MAX_EVENTS)),
    { expirationTtl: 2678400 }
  );
}

function safePage() {
  return `<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Página</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1220;color:#c9d4e5;font:16px system-ui;padding:24px}.box{max-width:420px;text-align:center}h1{font-size:22px;margin:0 0 8px}p{color:#8fa3bd;line-height:1.5}</style><main class="box"><h1>Conteúdo temporariamente indisponível</h1><p>Tente novamente mais tarde.</p></main></html>`;
}

async function api(r: Request, e: Env) {
  if (r.method === "GET") {
    const s = await getSettings(e);
    return json({
      destination: s.destination,
      enabled: s.enabled,
      protection: s.protection,
      botAction: s.botAction,
      botRedirect: s.botRedirect,
      updatedAt: s.updatedAt,
    });
  }
  if (r.method !== "PUT") return json({ error: "Método não permitido" }, 405);
  if (!(await isAdmin(r, e))) return json({ error: "PIN inválido" }, 401);
  let b: any;
  try {
    b = await r.json();
  } catch {
    return json({ error: "JSON inválido" }, 400);
  }
  if (!validUrl(b.destination))
    return json({ error: "URL HTTP/HTTPS inválida" }, 400);
  if (b.botAction === "redirect" && !validUrl(b.botRedirect))
    return json({ error: "URL de redirecionamento de bots inválida" }, 400);
  const s: Settings = {
    destination: b.destination,
    enabled: b.enabled === true,
    protection: (["none", "basic", "v2"].includes(b.protection)
      ? b.protection
      : "basic") as ProtectionMode,
    botAction: b.botAction === "redirect" ? "redirect" : "safe",
    botRedirect:
      typeof b.botRedirect === "string" && validUrl(b.botRedirect)
        ? b.botRedirect
        : DEFAULTS.botRedirect,
    updatedAt: new Date().toISOString(),
  };
  await e.DATA.put("settings", JSON.stringify(s));
  return json({ ok: true, ...s });
}

async function visits(r: Request, e: Env) {
  if (!(await isAdmin(r, e))) return json({ error: "PIN inválido" }, 401);
  const idx = (await e.DATA.get("visit-index", "json")) as string[] | null;
  const all: Visit[] = [];
  for (const k of (Array.isArray(idx) ? idx : []).slice(0, MAX_EVENTS)) {
    const v = await e.DATA.get(k);
    if (v)
      try {
        all.push(JSON.parse(v));
      } catch {}
  }
  return json({ total: all.length, visits: all });
}

async function verify(r: Request, e: Env) {
  if (r.method !== "POST") return json({ error: "Método não permitido" }, 405);
  const f = await r.formData();
  const token = String(f.get("cf-turnstile-response") || "");
  if (!token || !e.TURNSTILE_SECRET)
    return res("Verificação não configurada", 503);
  const d = new FormData();
  d.append("secret", e.TURNSTILE_SECRET);
  d.append("response", token);
  const ip = r.headers.get("cf-connecting-ip");
  if (ip) d.append("remoteip", ip);
  const check = await fetch(
    "https://challenges.cloudflare.com/turnstile/v0/siteverify",
    { method: "POST", body: d }
  );
  const result = (await check.json()) as { success?: boolean };
  if (!result.success) return res("Verificação não aprovada", 403);
  const s = await getSettings(e);
  if (!s.enabled) return res("Redirecionamento indisponível", 503);
  await logVisit(r, e, "verificado");
  return res(null, 302, {
    Location: s.destination,
    "Set-Cookie":
      "ls_human=" +
      (await cookie(e)) +
      "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=1800",
  });
}

function challenge(e: Env) {
  const key = (e.TURNSTILE_SITE_KEY || "").replace(/[&<>"']/g, "");
  return `<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Verificação</title><script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#09111f;color:#eef5ff;font:16px system-ui;padding:20px}.box{width:min(100%,420px);padding:28px;background:#121f33;border:1px solid #2b3e59;border-radius:18px;text-align:center}p{color:#aebdd2}.cf-turnstile{display:flex;justify-content:center;margin:24px 0}button{padding:12px 20px;border:0;border-radius:10px;background:#69e0b5;font-weight:700;cursor:pointer}</style><main class="box"><h2>Verificação de segurança</h2><p>Confirme a verificação para continuar.</p><form action="/verify" method="POST"><div class="cf-turnstile" data-sitekey="${key}" data-theme="dark"></div><button>Continuar</button></form></main></html>`;
}

function config() {
  return `<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Link Shield Pro</title><style>
:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;padding:20px;background:#08101d;color:#eef4ff;font:14px system-ui}.wrap{max-width:1000px;margin:auto}.card{background:#111d30;border:1px solid #293b56;border-radius:16px;padding:20px;margin:14px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}.stat{background:#0b1728;padding:16px;border-radius:12px}.num{font-size:28px;color:#69e0b5;font-weight:800}input,select{width:100%;padding:12px;margin:7px 0 12px;background:#091426;border:1px solid #344967;border-radius:9px;color:white}button{padding:11px 15px;border:0;border-radius:9px;background:#69e0b5;font-weight:800;cursor:pointer}.muted{color:#9badc7}.row{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}.tablewrap{overflow:auto}table{width:100%;min-width:650px;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid #293b56;font-size:12px}th{color:#aebed4}#app[hidden]{display:none}.hint{font-size:12px;color:#9badc7;line-height:1.5}.opt{display:block;padding:12px;margin:8px 0;border:1px solid #293b56;border-radius:12px;cursor:pointer;background:#0b1728}.opt.active{border-color:#69e0b5;background:#102033}label.inline{display:flex;align-items:center;gap:8px;margin:6px 0}
</style><main class="wrap"><h1>↗ LINK SHIELD PRO</h1><p class="muted">Cloaker + proteção avançada</p><section class="card"><h3>Acesso administrativo</h3><input id="pin" type="password" placeholder="PIN administrativo"><button id="login">Entrar</button><p id="msg"></p></section><div id="app" hidden>
<section class="card"><div class="grid"><div class="stat">Visitas<div class="num" id="total">0</div></div><div class="stat">Status<div class="num" id="state">—</div></div></div></section>
<section class="card"><h3>Destino (humanos)</h3><input id="dest" type="url" placeholder="https://destino.com"><label class="inline"><input id="enabled" type="checkbox" style="width:auto"> Ativar</label></section>
<section class="card"><h3>Nível de proteção</h3>
<label class="opt" data-p="none"><strong>Sem proteção</strong><br><span class="muted">Encaminha todo acesso ao destino.</span></label>
<label class="opt" data-p="basic"><strong>Cloaker + AntiClone</strong><br><span class="muted">Bloqueia bots óbvios e User-Agents suspeitos.</span></label>
<label class="opt active" data-p="v2"><strong>Cloaker V2</strong><br><span class="muted">Análise avançada (UA, headers, score Cloudflare).</span></label>
</section>
<section class="card"><h3>Robôs e acessos suspeitos</h3>
<label class="opt" data-a="safe"><strong>Página segura</strong><br><span class="muted">Exibe página neutra.</span></label>
<label class="opt" data-a="redirect"><strong>Redirecionar</strong><br><span class="muted">Envia bots para outra URL.</span></label>
<input id="botRedirect" type="url" placeholder="https://url-para-bots.com">
</section>
<section class="card"><button id="save">Salvar alterações</button></section>
<section class="card"><div class="row"><h3>Visitantes</h3><button id="refresh">Atualizar</button></div><p class="hint">Status: verificado / bloqueado. IP bruto não armazenado. Retenção ~30 dias.</p><div class="tablewrap"><table><thead><tr><th>Data/hora</th><th>Local</th><th>Disp.</th><th>Nav.</th><th>Origem</th><th>Status</th><th>Tag IP</th></tr></thead><tbody id="rows"></tbody></table></div></section>
</div></main><script>
let pin='',prot='v2',bact='safe';
const $=x=>document.getElementById(x),headers=()=>({'Content-Type':'application/json','x-admin-pin':pin});
function setActive(sel,val){document.querySelectorAll(sel).forEach(el=>{el.classList.toggle('active',el.dataset.p===val||el.dataset.a===val)})}
document.querySelectorAll('[data-p]').forEach(el=>el.onclick=()=>{prot=el.dataset.p;setActive('[data-p]',prot)});
document.querySelectorAll('[data-a]').forEach(el=>el.onclick=()=>{bact=el.dataset.a;setActive('[data-a]',bact)});
async function load(){
  const [a,b]=await Promise.all([fetch('/api/config'),fetch('/api/visits',{headers:headers()})]);
  if(!a.ok||!b.ok)throw Error('PIN inválido ou erro');
  const s=await a.json(),v=await b.json();
  $('dest').value=s.destination;$('enabled').checked=s.enabled;
  $('botRedirect').value=s.botRedirect||'';
  prot=s.protection||'v2';bact=s.botAction||'safe';
  setActive('[data-p]',prot);setActive('[data-a]',bact);
  $('state').textContent=s.enabled?'ATIVO':'OFF';$('total').textContent=v.total;
  $('rows').innerHTML=v.visits.map(x=>'<tr><td>'+new Date(x.at).toLocaleString('pt-BR')+'</td><td>'+[x.city,x.region,x.country].join(', ')+'</td><td>'+x.device+'</td><td>'+x.browser+'</td><td>'+x.source+'</td><td>'+x.status+'</td><td>'+x.ipTag+'</td></tr>').join('')||'<tr><td colspan="7">Nenhuma visita.</td></tr>';
}
$('login').onclick=async()=>{pin=$('pin').value;try{await load();$('app').hidden=false;$('msg').textContent='Painel carregado'}catch(e){$('msg').textContent=e.message}};
$('refresh').onclick=()=>load().catch(e=>$('msg').textContent=e.message);
$('save').onclick=async()=>{
  const r=await fetch('/api/config',{method:'PUT',headers:headers(),body:JSON.stringify({destination:$('dest').value,enabled:$('enabled').checked,protection:prot,botAction:bact,botRedirect:$('botRedirect').value})});
  const d=await r.json();$('msg').textContent=r.ok?'Salvo':d.error;if(r.ok)$('state').textContent=d.enabled?'ATIVO':'OFF';
};
</script></html>`;
}

export default {
  async fetch(r: Request, e: Env) {
    const u = new URL(r.url);
    if (u.pathname === "/config")
      return res(config(), 200, {
        "Content-Type": "text/html; charset=utf-8",
      });
    if (u.pathname === "/api/config") return api(r, e);
    if (u.pathname === "/api/visits")
      return r.method === "GET"
        ? visits(r, e)
        : json({ error: "Método não permitido" }, 405);
    if (u.pathname === "/verify") return verify(r, e);
    if (u.pathname !== "/") return res("Not found", 404);
    if (r.method !== "GET" && r.method !== "HEAD")
      return res("Method not allowed", 405, { Allow: "GET, HEAD" });

    const s = await getSettings(e);
    if (!s.enabled)
      return res("Redirecionamento indisponível. Configure /config", 503);

    // Sem proteção: redireciona todos
    if (s.protection === "none") {
      await logVisit(r, e, "direto");
      return res(null, 302, { Location: s.destination });
    }

    // Detecta suspeito
    if (isSuspicious(r, s.protection)) {
      await logVisit(r, e, "bloqueado");
      if (s.botAction === "redirect" && validUrl(s.botRedirect)) {
        return res(null, 302, { Location: s.botRedirect });
      }
      return res(safePage(), 200, {
        "Content-Type": "text/html; charset=utf-8",
      });
    }

    // Já humano (cookie)
    if (await human(r, e)) {
      await logVisit(r, e, "verificado");
      return res(null, 302, { Location: s.destination });
    }

    // Desafio Turnstile
    return res(challenge(e), 200, {
      "Content-Type": "text/html; charset=utf-8",
    });
  },
};
