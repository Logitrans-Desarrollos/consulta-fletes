/* =====================================================================
   API de Consulta de Fletes · Cloudflare Worker (sin dependencias)

   Qué hace:
   1. Valida el token de acceso de Auth0 (firma RS256, emisor, audiencia,
      vencimiento) en cada petición.
   2. Lee data/fletes.enc.json desde GitHub y lo descifra con DATA_KEY.
      La clave NUNCA sale del Worker: el navegador recibe solo las tarifas,
      y solo si el token tiene el permiso read:fletes.
   2b. Igual con las tarifas de mercado RNDC (data/mercado_actual.enc.json y
      data/mercado_series.enc.json). Si aún no existen responde 204 y la
      página simplemente no muestra esa sección.
   3. Guarda y entrega los eventos de uso (indicadores) en Cloudflare D1.
   4. Gestión de usuarios (solo permiso admin:usuarios): crea, cambia perfil,
      bloquea y elimina personas en Auth0 con una app de servicio (M2M).
      Desde la página solo se asignan los perfiles Consulta y Profesional;
      el rol Administrador se asigna únicamente en el panel de Auth0.
      Auth0 se comparte con la Control Tower MP: aquí solo se listan personas
      con un rol de fletes, "Bloquear" marca app_metadata.bloqueo_fletes (la
      Action compartida niega el ingreso solo a fletes) y "Eliminar" quita los
      roles de fletes si la persona tiene acceso a otra página.

   5. Asistente por voz (POST /api/asistente): convierte una frase como
      "de Rioclaro a Medellín en tractomula" en los filtros de la consulta.
      Solo recibe la frase y la lista de nombres válidos (nunca las tarifas),
      reutiliza respuestas guardadas en D1 y, si no hay, pregunta a Claude
      Haiku. La clave de Claude vive solo aquí. Límite diario por persona.
   6. Modo conversación (POST /api/conversa): charla por voz con Claude Haiku.
      El Worker fija las instrucciones y la herramienta buscar_tarifas, que
      ejecuta la PÁGINA (las tarifas se descifran allá): el Worker solo pasa
      los mensajes. A Claude llegan las pocas tarifas que la persona consulta
      (no la base completa). Solo para ASISTENTE_CORREOS, con el mismo límite.

   7. Conversación de una sola llamada (POST /api/interpreta): recibe la frase y la
      consulta anterior y devuelve solo los datos ordenados. La página busca y
      muestra las tarifas; a Claude no llega ninguna. Reemplaza a /api/conversa,
      que se conserva mientras haya páginas abiertas con la versión anterior.

   Variables (Settings → Variables and Secrets):
     AUTH0_DOMAIN     ej. logitrans-fletes.us.auth0.com           (texto)
     AUTH0_AUDIENCE   ej. https://api.consulta-fletes              (texto)
     ALLOWED_ORIGINS  ej. https://logitrans-desarrollos.github.io  (texto, separadas por coma)
     DATA_REPO        ej. Logitrans-Desarrollos/consulta-fletes    (texto)
     DATA_BRANCH      main                                         (texto, opcional)
     DATA_PATH        data/fletes.enc.json                         (texto, opcional)
     DATA_KEY         clave AES-256 en base64                      (SECRET)
     GITHUB_TOKEN     token de solo lectura, solo si el repo es privado (SECRET, opcional)
     AUTH0_MGMT_CLIENT_ID      Client ID de la app M2M "Worker Fletes"  (texto)
     AUTH0_MGMT_CLIENT_SECRET  Client Secret de esa app                 (SECRET)
     ROLE_CONSULTA / ROLE_PROFESIONAL / ROLE_ADMIN  ids de rol (rol_…)  (texto)
     BOOTSTRAP_ADMIN_EMAIL     solo para crear el primer administrador; bórrela después (texto, opcional)
     ANTHROPIC_API_KEY         clave de la API de Claude para el asistente (SECRET, opcional)
     ASISTENTE_LIMITE_DIA      consultas a Claude por persona en 24 h (texto, opcional; 150 por defecto)
     ASISTENTE_CORREOS         correos con búsqueda por voz, separados por coma (texto; vacío = nadie)
   Enlace (Bindings):
     DB               base de datos D1 con worker/schema.sql
   ===================================================================== */

const PERM = { fletes: 'read:fletes', bi: 'read:indicadores', admin: 'admin:usuarios' };
const EVENTOS = new Set(['ingreso', 'reingreso', 'consulta', 'sin_resultado', 'salida', 'mercado', 'competencia', 'asistente']);
// Campos que el navegador puede mandar en un evento (todo lo demás se descarta)
const CAMPOS = { dev: 20, mod: 20, o: 160, d: 160, m: 80, op: 80, ve: 80, opr: 120, s: 40, q: 120, r: 60, fmin: 0, fmax: 0, gp: 40, cf: 10, via: 10 };
const DATA_TTL_MS = 120_000;   // cuánto tiempo se reutilizan los archivos descifrados en memoria
const JWKS_TTL_MS = 3_600_000;

let jwksCache = null;          // { at, keys: Map(kid → CryptoKey) }
let dataKeyCache = null;       // { raw, key }

export default {
  async fetch(req, env, ctx) {
    const origin = req.headers.get('Origin') || '';
    const allowed = allowedOrigin(origin, env);
    try {
      if (req.method === 'OPTIONS') return preflight(allowed);
      const url = new URL(req.url);
      const route = `${req.method} ${url.pathname.replace(/\/+$/, '')}`;
      if (route === 'GET /api/salud') return json({ ok: true }, 200, allowed);
      if (route === 'POST /api/bootstrap') return await bootstrap(env, allowed);

      // A partir de aquí todo exige origen permitido y token válido
      if (origin && !allowed) return json({ error: 'Origen no permitido' }, 403, null);
      const user = await authenticate(req, env);
      if (!user.perms.has(PERM.fletes)) return json({ error: 'Su usuario no tiene acceso a las tarifas.' }, 403, allowed);

      // Gestión de usuarios: /api/usuarios y /api/usuarios/<id>
      const mu = /^\/api\/usuarios(?:\/([^/]+))?$/.exec(url.pathname.replace(/\/+$/, ''));
      if (mu) {
        if (!user.perms.has(PERM.admin)) return json({ error: 'Solo el administrador gestiona usuarios.' }, 403, allowed);
        const id = mu[1] ? decodeURIComponent(mu[1]) : null;
        if (!id && req.method === 'GET') return json({ usuarios: await listarUsuarios(env) }, 200, allowed);
        if (!id && req.method === 'POST') return json(await crearUsuario(env, await leerJson(req), false), 200, allowed);
        if (id && req.method === 'PATCH') return json(await editarUsuario(env, id, await leerJson(req), user), 200, allowed);
        if (id && req.method === 'DELETE') return json(await eliminarUsuario(env, id, user), 200, allowed);
        return json({ error: 'No encontrado' }, 404, allowed);
      }

      switch (route) {
        case 'GET /api/yo':
          return json({ nombre: user.name, email: user.email, perfil: user.perfil, permisos: [...user.perms], voz: vozPermitida(env, user) }, 200, allowed);
        case 'GET /api/fletes':
          return await entregar(env, 'fletes', allowed);
        case 'GET /api/mercado':                 // tarifas de mercado RNDC (204 si aún no se publican)
          return await entregar(env, 'mercado', allowed);
        case 'GET /api/mercado/series':          // series mensuales para la gráfica (204 si aún no se publican)
          return await entregar(env, 'mercadoSeries', allowed);
        case 'GET /api/competencia':             // fletes de la competencia por cementera (204 si aún no se publican)
          return await entregar(env, 'competencia', allowed);
        case 'POST /api/interpreta':
          return await interpreta(req, env, user, allowed);
        case 'POST /api/conversa':
          return await conversa(req, env, user, allowed);
        case 'POST /api/asistente':
          return await asistente(req, env, user, allowed);
        case 'POST /api/eventos':
          return await guardarEvento(req, env, user, allowed);
        case 'GET /api/eventos':
          if (!user.perms.has(PERM.bi)) return json({ error: 'Sin permiso para ver indicadores.' }, 403, allowed);
          return await leerEventos(url, env, allowed);
        default:
          return json({ error: 'No encontrado' }, 404, allowed);
      }
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status, allowed);
      console.error(e && e.stack || e);
      return json({ error: 'Error interno' }, 500, allowed);
    }
  },
};

/* ---------------------------- Utilidades ---------------------------- */
class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }

function allowedOrigin(origin, env) {
  if (!origin) return null;
  const list = String(env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  return list.includes(origin) ? origin : null;
}
function baseHeaders(allowed) {
  const h = {
    'Cache-Control': 'no-store, private',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
    'Vary': 'Origin',
  };
  if (allowed) {
    h['Access-Control-Allow-Origin'] = allowed;
    h['Access-Control-Expose-Headers'] = 'X-Actualizado, X-Tarifas';
  }
  return h;
}
function preflight(allowed) {
  if (!allowed) return new Response(null, { status: 403 });
  return new Response(null, {
    status: 204,
    headers: {
      ...baseHeaders(allowed),
      'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Authorization, Content-Type',
      'Access-Control-Max-Age': '3600',
    },
  });
}
function json(obj, status, allowed) {
  return new Response(JSON.stringify(obj), { status, headers: { ...baseHeaders(allowed), 'Content-Type': 'application/json; charset=utf-8' } });
}
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const b64url = s => b64(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
const dec = new TextDecoder();

/* ---------------------------- Auth0 (JWT) ---------------------------- */
async function jwks(env, force) {
  if (!force && jwksCache && Date.now() - jwksCache.at < JWKS_TTL_MS) return jwksCache.keys;
  const r = await fetch(`https://${env.AUTH0_DOMAIN}/.well-known/jwks.json`, { cf: { cacheTtl: 600 } });
  if (!r.ok) throw new Error('JWKS ' + r.status);
  const keys = new Map();
  for (const k of (await r.json()).keys || []) {
    if (k.kty !== 'RSA' || (k.use && k.use !== 'sig')) continue;
    keys.set(k.kid, await crypto.subtle.importKey('jwk', { kty: 'RSA', n: k.n, e: k.e, alg: 'RS256', ext: true },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']));
  }
  jwksCache = { at: Date.now(), keys };
  return keys;
}

async function authenticate(req, env) {
  if (!env.AUTH0_DOMAIN || !env.AUTH0_AUDIENCE) throw new Error('Faltan AUTH0_DOMAIN / AUTH0_AUDIENCE');
  const m = /^Bearer\s+([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.exec(req.headers.get('Authorization') || '');
  if (!m) throw new HttpError(401, 'Falta el token de acceso.');
  const [, h, p, s] = m;
  let header, claims;
  try { header = JSON.parse(dec.decode(b64url(h))); claims = JSON.parse(dec.decode(b64url(p))); }
  catch { throw new HttpError(401, 'Token mal formado.'); }
  if (header.alg !== 'RS256' || !header.kid) throw new HttpError(401, 'Algoritmo de token no permitido.');

  let keys = await jwks(env, false);
  if (!keys.has(header.kid)) keys = await jwks(env, true);   // rotación de llaves en Auth0
  const key = keys.get(header.kid);
  if (!key) throw new HttpError(401, 'Llave del token desconocida.');
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64url(s), new TextEncoder().encode(`${h}.${p}`));
  if (!ok) throw new HttpError(401, 'Firma del token inválida.');

  const now = Math.floor(Date.now() / 1000), skew = 30;
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (claims.iss !== `https://${env.AUTH0_DOMAIN}/`) throw new HttpError(401, 'Emisor del token inválido.');
  if (!aud.includes(env.AUTH0_AUDIENCE)) throw new HttpError(401, 'Audiencia del token inválida.');
  if (typeof claims.exp !== 'number' || claims.exp < now - skew) throw new HttpError(401, 'Sesión vencida.');
  if (typeof claims.nbf === 'number' && claims.nbf > now + skew) throw new HttpError(401, 'Token aún no válido.');
  if (!claims.sub) throw new HttpError(401, 'Token sin usuario.');

  const perms = new Set(Array.isArray(claims.permissions) ? claims.permissions : []);
  const ns = 'https://consulta-fletes/';
  const email = String(claims[ns + 'email'] || '').slice(0, 160);
  return {
    sub: claims.sub,
    email,
    name: String(claims[ns + 'name'] || email || claims.sub).slice(0, 120),
    perms,
    perfil: perms.has(PERM.admin) ? 'Administrador' : perms.has(PERM.bi) ? 'Profesional' : 'Consulta',
  };
}

/* ---------------------------- Tarifas ---------------------------- */
async function dataKey(env) {
  const raw = env.DATA_KEY;
  if (!raw) throw new Error('Falta el secret DATA_KEY');
  if (dataKeyCache && dataKeyCache.raw === raw) return dataKeyCache.key;
  const bytes = b64(raw.trim());
  if (bytes.length !== 32) throw new Error('DATA_KEY debe ser de 32 bytes en base64');
  const key = await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['decrypt']);
  dataKeyCache = { raw, key };
  return key;
}

// Archivos cifrados que entrega el Worker (todos con la misma DATA_KEY y el mismo formato)
const ARCHIVOS = {
  fletes: env => env.DATA_PATH || 'data/fletes.enc.json',
  mercado: env => env.MERCADO_PATH || 'data/mercado_actual.enc.json',
  mercadoSeries: env => env.MERCADO_SERIES_PATH || 'data/mercado_series.enc.json',
  competencia: env => env.COMPETENCIA_PATH || 'data/competencia.enc.json',
};
const cacheArchivos = new Map();   // nombre → { at, k, etag, gz, act, n } o { at, k, falta: true }

async function fetchEncrypted(env, path, previo) {
  const repo = env.DATA_REPO, branch = env.DATA_BRANCH || 'main';
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo || '')) throw new Error('DATA_REPO inválido');
  const headers = { 'User-Agent': 'consulta-fletes-worker' };
  if (previo && previo.etag) headers['If-None-Match'] = previo.etag;
  let url;
  if (env.GITHUB_TOKEN) {        // repo privado: API de contenidos con token de solo lectura
    url = `https://api.github.com/repos/${repo}/contents/${path}?ref=${encodeURIComponent(branch)}`;
    headers.Authorization = `Bearer ${env.GITHUB_TOKEN}`;
    headers.Accept = 'application/vnd.github.raw+json';
  } else {                       // repo público
    url = `https://raw.githubusercontent.com/${repo}/${branch}/${path}`;
  }
  const r = await fetch(url, { headers, cf: { cacheTtl: 60 } });
  if (r.status === 304) return { sinCambios: true };
  if (r.status === 404) return { falta: true };
  if (!r.ok) throw new Error(`GitHub ${r.status} al leer ${path}`);
  return { etag: r.headers.get('ETag'), body: await r.json() };
}

// Descifra (y guarda en memoria ~2 min) uno de ARCHIVOS. Devuelve { falta: true } si aún no existe.
async function archivo(env, nombre) {
  let c = cacheArchivos.get(nombre);
  if (c && c.k !== env.DATA_KEY) c = null;                         // cambió la clave
  if (c && Date.now() - c.at < DATA_TTL_MS) return c;
  const f = await fetchEncrypted(env, ARCHIVOS[nombre](env), c);
  if (f.sinCambios && c) { c.at = Date.now(); return c; }
  if (f.falta) { c = { at: Date.now(), k: env.DATA_KEY, falta: true }; cacheArchivos.set(nombre, c); return c; }
  const enc = f.body;
  if (!enc || !enc.iv || !enc.ct) throw new Error(`Archivo ${nombre} con formato inesperado`);
  let gz;
  try {
    gz = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(enc.iv) }, await dataKey(env), b64(enc.ct));
  } catch {
    throw new Error(`DATA_KEY no abre el archivo ${nombre} (¿Databricks cifró con otra clave?)`);
  }
  c = { at: Date.now(), k: env.DATA_KEY, etag: f.etag, gz, act: String(enc.act || ''), n: String(enc.n || '') };
  cacheArchivos.set(nombre, c);
  return c;
}

async function entregar(env, nombre, allowed) {
  const d = await archivo(env, nombre);
  if (d.falta) {
    if (nombre === 'fletes') throw new Error('No se encontró el archivo de tarifas en GitHub');
    return new Response(null, { status: 204, headers: baseHeaders(allowed) });   // aún no publicado: la página no lo muestra
  }
  return new Response(d.gz.slice(0), {
    status: 200,
    headers: { ...baseHeaders(allowed), 'Content-Type': 'application/octet-stream', 'X-Actualizado': d.act, 'X-Tarifas': d.n },
  });
}

/* ---------------------------- Indicadores (D1) ---------------------------- */
function limpiar(data) {
  const out = {};
  if (!data || typeof data !== 'object') return out;
  for (const [k, max] of Object.entries(CAMPOS)) {
    const v = data[k];
    if (v == null) continue;
    if (max === 0) { const n = Number(v); if (Number.isFinite(n)) out[k] = n; }
    else out[k] = String(v).slice(0, max);
  }
  return out;
}

async function guardarEvento(req, env, user, allowed) {
  if (!env.DB) return json({ ok: false, error: 'Registro no configurado' }, 200, allowed);
  const len = Number(req.headers.get('Content-Length') || 0);
  if (len > 4096) throw new HttpError(413, 'Evento demasiado grande.');
  let body;
  try { body = JSON.parse((await req.text()).slice(0, 4096)); } catch { throw new HttpError(400, 'JSON inválido.'); }
  if (!EVENTOS.has(body.e)) throw new HttpError(400, 'Tipo de evento no permitido.');
  // Identidad y perfil salen del token, nunca del navegador
  await env.DB.prepare('INSERT INTO eventos (t, e, sub, email, nombre, perfil, datos) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)')
    .bind(new Date().toISOString(), body.e, user.sub, user.email, user.name, user.perfil, JSON.stringify(limpiar(body.d)))
    .run();
  return json({ ok: true }, 200, allowed);
}

/* ------------------------- Asistente por voz (Claude Haiku) ------------------------- */
const MODELO_ASISTENTE = 'claude-haiku-5-5';
const LIMITE_DIA_DEF = 150;
const CAMPOS_CAT = { o: 'ORIGENES', d: 'DESTINOS', m: 'PRODUCTOS', op: 'OPERACIONES', ve: 'VEHICULOS', tr: 'OPERADORES' };
const CAMPOS_INT = { origen: 'o', destino: 'd', producto: 'm', operacion: 'op', vehiculo: 've', operador: 'tr' };
const INSTRUCCIONES = [
  'Eres el asistente de una página de consulta de fletes de transporte de carga en Colombia.',
  'Recibes una frase dictada por voz (puede traer errores de transcripción) y devuelves los filtros de la consulta.',
  'Reglas:',
  '- Usa SOLO valores copiados exactamente de las listas del catálogo; si un dato no se menciona o no lo encuentras con seguridad, devuelve null.',
  '- ORIGENES y DESTINOS traen ciudades (ej. MEDELLIN) y sedes con su ciudad (ej. JERUSALEN · PLANTA RIOCLARO). Si la persona nombra una sede o planta, elige la sede; si nombra solo la ciudad, elige la ciudad.',
  '- "de X a Y", "desde X hasta Y", "X para Y": X es el origen y Y el destino.',
  '- Corrige transcripciones fonéticas al nombre del catálogo más parecido (ej. "rio claro" = RIOCLARO, "mula" = tractomula, "doble troque" = dobletroque).',
  '- El catálogo trae solo los nombres más parecidos a la frase; si ninguno corresponde a lo dicho, devuelve null en ese campo.',
  '- En "aclaracion" escribe una pregunta corta en español solo si falta el origen o el destino o hay varias opciones muy parecidas; si no, null.',
].join('\n');
const ESQUEMA_ASISTENTE = (() => {
  const t = { anyOf: [{ type: 'string' }, { type: 'null' }] };
  const props = {}; for (const k of [...Object.keys(CAMPOS_INT), 'aclaracion']) props[k] = t;
  return { type: 'object', properties: props, required: Object.keys(props), additionalProperties: false };
})();
let tablaAsistente = false;

// Misma frase dicha de otra forma → misma clave de caché (sin tildes, sin muletillas, "desde/hasta" → "de/a")
function normFrase(s) {
  let t = String(s || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9 ]+/g, ' ');
  t = ' ' + t.replace(/\s+/g, ' ') + ' ';
  const MULETILLAS = / (por favor|cuanto (vale|cuesta|sale)|cual es|dame|dime|quiero|necesito|consultar?|buscar?|busca|muestrame|el|la|los|las|un|una|flete|fletes|tarifa|tarifas|valor|precio|en) /g;
  for (let i = 0, prev = ''; i < 6 && prev !== t; i++) { prev = t; t = t.replace(MULETILLAS, ' '); }
  t = t.replace(/ desde /g, ' de ').replace(/ del /g, ' de ').replace(/ (hasta|hacia|para) /g, ' a ');
  t = t.replace(/ desde /g, ' de ').replace(/ (hasta|hacia|para) /g, ' a ');
  return t.replace(/\s+/g, ' ').trim();
}

async function sha256hex(txt) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(txt));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
}

// Búsqueda por voz solo para los correos de ASISTENTE_CORREOS (la página además oculta el micrófono)
function vozPermitida(env, user) {
  const lista = String(env.ASISTENTE_CORREOS || '').toLowerCase().split(/[\s,;]+/).filter(Boolean);
  return !!user.email && lista.includes(user.email.toLowerCase());
}

async function asistente(req, env, user, allowed) {
  if (!vozPermitida(env, user)) throw new HttpError(403, 'La búsqueda por voz no está habilitada para su usuario.');
  const len = Number(req.headers.get('Content-Length') || 0);
  if (len > 600_000) throw new HttpError(413, 'Solicitud demasiado grande.');
  let body;
  try { body = JSON.parse((await req.text()).slice(0, 600_000)); } catch { throw new HttpError(400, 'JSON inválido.'); }
  const texto = String(body.texto || '').replace(/\s+/g, ' ').trim().slice(0, 300);
  if (texto.length < 3) throw new HttpError(400, 'Frase vacía.');
  // Catálogo de nombres válidos: ordenado y sin duplicados para que el prefijo cacheado sea estable
  const cat = {}, validos = {};
  let total = 0;
  for (const k of Object.keys(CAMPOS_CAT)) {
    const arr = Array.isArray(body.catalogo && body.catalogo[k]) ? body.catalogo[k] : [];
    const set = new Set(arr.map(v => String(v || '').trim().slice(0, 160)).filter(Boolean));
    total += set.size;
    validos[k] = set;
    cat[k] = [...set].sort();
  }
  if (!validos.o.size || !validos.d.size || total > 20_000) throw new HttpError(400, 'Catálogo inválido.');
  const catalogo = Object.entries(CAMPOS_CAT).map(([k, t]) => `${t}:\n${cat[k].join('\n')}`).join('\n\n');
  const frase = normFrase(texto);
  const clave = await sha256hex(frase + '\n' + catalogo);

  if (env.DB) {
    if (!tablaAsistente) {
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS asistente_cache (k TEXT PRIMARY KEY, r TEXT NOT NULL, t TEXT NOT NULL)').run();
      tablaAsistente = true;
    }
    const hit = await env.DB.prepare('SELECT r FROM asistente_cache WHERE k = ?1').bind(clave).first();
    if (hit) return json({ filtros: JSON.parse(hit.r), via: 'cache' }, 200, allowed);
  }
  if (!env.ANTHROPIC_API_KEY) throw new HttpError(503, 'El asistente con IA aún no está configurado.');

  if (env.DB) {
    const limite = parseInt(env.ASISTENTE_LIMITE_DIA || '', 10) || LIMITE_DIA_DEF;
    const desde = new Date(Date.now() - 864e5).toISOString();
    const c = await env.DB.prepare("SELECT COUNT(*) AS n FROM eventos WHERE e = 'asistente_ia' AND sub = ?1 AND t >= ?2").bind(user.sub, desde).first();
    if (c && c.n >= limite) throw new HttpError(429, `Llegó al límite de ${limite} consultas con IA en 24 horas. Puede seguir eligiendo las opciones.`);
  }

  const r = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2026-10-21' },
    body: JSON.stringify({
      model: MODELO_ASISTENTE,
      max_tokens: 1024,
      output_config: { effort: 'low', format: { type: 'json_schema', schema: ESQUEMA_ASISTENTE } },
      system: [
        { type: 'text', text: INSTRUCCIONES },
        { type: 'text', text: 'CATALOGO\n\n' + catalogo },   // recortado por la página: cambia con cada frase, sin caché de prompt
      ],
      messages: [{ role: 'user', content: texto }],
    }),
  });
  if (r.status === 429 || r.status === 529 || r.status >= 500) throw new HttpError(503, 'El asistente está ocupado. Intente de nuevo en un momento.');
  if (!r.ok) {
    const e = await r.text().catch(() => '');
    console.error('Claude', r.status, e.slice(0, 300));
    throw new HttpError(502, 'El asistente no pudo procesar la frase.');
  }
  const m = await r.json();
  let out = {};
  if (m.stop_reason !== 'refusal') {
    const t = (m.content || []).find(b => b.type === 'text');
    try { out = JSON.parse(t ? t.text : '{}'); } catch { out = {}; }
  }
  // Solo se aceptan valores que existan en el catálogo
  const filtros = {};
  for (const [campo, k] of Object.entries(CAMPOS_INT)) {
    const v = typeof out[campo] === 'string' ? out[campo].trim() : '';
    filtros[campo] = v && validos[k].has(v) ? v : null;
  }
  filtros.aclaracion = typeof out.aclaracion === 'string' ? out.aclaracion.slice(0, 200) : null;

  if (env.DB) {
    const u = m.usage || {};
    const det = JSON.stringify({ q: texto.slice(0, 120), ti: u.input_tokens || 0, tc: u.cache_read_input_tokens || 0, tw: u.cache_creation_input_tokens || 0, to: u.output_tokens || 0 });
    await env.DB.batch([
      env.DB.prepare('INSERT INTO eventos (t, e, sub, email, nombre, perfil, datos) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)')
        .bind(new Date().toISOString(), 'asistente_ia', user.sub, user.email, user.name, user.perfil, det),
      ...(filtros.origen || filtros.destino
        ? [env.DB.prepare('INSERT OR REPLACE INTO asistente_cache (k, r, t) VALUES (?1, ?2, ?3)').bind(clave, JSON.stringify(filtros), new Date().toISOString())]
        : []),
    ]);
  }
  return json({ filtros, via: 'ia' }, 200, allowed);
}

/* ---------- Conversación de una sola llamada ---------- */
const CAMPOS_CONS = ['origen', 'destino', 'producto', 'operacion', 'vehiculo', 'operador'];
const INSTR_INTERPRETA = [
  'Interpretas consultas de fletes de transporte de carga en Colombia. La persona habla por voz y la transcripción puede traer errores.',
  'Devuelves la consulta completa que la persona quiere ver ahora. Una página busca las tarifas con esos datos.',
  'Reglas:',
  '- CONSULTA ANTERIOR es lo que ya estaba en pantalla. Si la frase solo cambia o completa algo ("y en dobletroque", "y hacia Bogotá", "el origen es Rioclaro"), copia igual los demás datos anteriores.',
  '- Si la frase dice una ruta nueva con origen y destino, empieza de cero: no conserves producto, operación, vehículo ni operador anteriores.',
  '- Si pide quitar un filtro ("en cualquier vehículo", "todos los productos"), devuelve null en ese dato.',
  '- Si pregunta por competencia, mercado, SICETAC, precio o la más barata sin decir otra ruta, devuelve la consulta anterior igual: la página ya muestra esas comparaciones.',
  '- Corrige lo mal oído al lugar o palabra más probable: "río claro" o "pero claro" es Rioclaro; "tlakumula", "tracto mula" o "mula" es tractomula; "doyle troque" es dobletroque; "enchacado" es ensacado. SEDES FRECUENTES ayuda a reconocer nombres; el destino puede ser cualquier ciudad, cliente o sede.',
  '- origen y destino: solo el nombre del lugar. Agrega "planta", "CD" o "acopio" únicamente si la persona lo dijo. No lo adivines.',
  '- producto: "empacado" (también ensacado, en sacos o en bultos), "granel", "mortero", "cal", "agregados" u otro que diga. operacion: "venta" o "transferencia". vehiculo: "tractomula", "dobletroque", "sencillo", "turbo" u otro que diga. operador: empresa transportadora.',
  '- Lo que no se haya dicho ni esté en la consulta anterior va en null.',
  '- tema: "otro" solo si la frase no tiene que ver con fletes, rutas o tarifas; en los demás casos "flete".',
].join('\n');
const ESQUEMA_INTERPRETA = (() => {
  const props = { tema: { type: 'string', enum: ['flete', 'otro'] } };
  for (const k of CAMPOS_CONS) props[k] = { anyOf: [{ type: 'string' }, { type: 'null' }] };
  return { type: 'object', properties: props, required: Object.keys(props), additionalProperties: false };
})();
const textoCorto = (v, n) => typeof v === 'string' ? v.replace(/\s+/g, ' ').trim().slice(0, n) : '';

async function interpreta(req, env, user, allowed) {
  if (!vozPermitida(env, user)) throw new HttpError(403, 'La búsqueda por voz no está habilitada para su usuario.');
  if (Number(req.headers.get('Content-Length') || 0) > 20_000) throw new HttpError(413, 'Solicitud demasiado grande.');
  let body;
  try { body = JSON.parse((await req.text()).slice(0, 20_000)); } catch { throw new HttpError(400, 'JSON inválido.'); }
  const texto = textoCorto(body && body.texto, 300);
  if (texto.length < 2) throw new HttpError(400, 'Frase vacía.');
  const previo = {};
  for (const k of CAMPOS_CONS) previo[k] = textoCorto(body.previo && body.previo[k], 160) || null;
  const lugares = [...new Set((Array.isArray(body.lugares) ? body.lugares : []).slice(0, 40).map(v => textoCorto(v, 80)).filter(Boolean))].sort();
  const hayPrevio = CAMPOS_CONS.some(k => previo[k]);
  const clave = await sha256hex(['interpreta1', normFrase(texto), JSON.stringify(previo), lugares.join('|')].join('\n'));

  if (env.DB) {
    if (!tablaAsistente) {
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS asistente_cache (k TEXT PRIMARY KEY, r TEXT NOT NULL, t TEXT NOT NULL)').run();
      tablaAsistente = true;
    }
    const hit = await env.DB.prepare('SELECT r FROM asistente_cache WHERE k = ?1').bind(clave).first();
    if (hit) return json({ consulta: JSON.parse(hit.r), via: 'cache' }, 200, allowed);
  }
  if (!env.ANTHROPIC_API_KEY) throw new HttpError(503, 'El asistente con IA aún no está configurado.');
  if (env.DB) {
    const limite = parseInt(env.ASISTENTE_LIMITE_DIA || '', 10) || LIMITE_DIA_DEF;
    const desde = new Date(Date.now() - 864e5).toISOString();
    const c = await env.DB.prepare("SELECT COUNT(*) AS n FROM eventos WHERE e = 'asistente_ia' AND sub = ?1 AND t >= ?2").bind(user.sub, desde).first();
    if (c && c.n >= limite) throw new HttpError(429, `Llegó al límite de ${limite} consultas con IA en 24 horas.`);
  }
  const r = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2026-10-21' },
    body: JSON.stringify({
      model: MODELO_ASISTENTE,
      max_tokens: 400,
      thinking: { type: 'disabled' },
      output_config: { effort: 'low', format: { type: 'json_schema', schema: ESQUEMA_INTERPRETA } },
      system: INSTR_INTERPRETA + (lugares.length ? '\n\nSEDES FRECUENTES: ' + lugares.join('; ') : ''),
      messages: [{ role: 'user', content: `CONSULTA ANTERIOR: ${hayPrevio ? JSON.stringify(previo) : 'ninguna'}\nFRASE: ${texto}` }],
    }),
  });
  if (r.status === 429 || r.status === 529 || r.status >= 500) throw new HttpError(503, 'El asistente está ocupado. Intente de nuevo en un momento.');
  if (!r.ok) {
    const e = await r.text().catch(() => '');
    console.error('Claude', r.status, e.slice(0, 300));
    throw new HttpError(502, 'El asistente no pudo procesar la frase.');
  }
  const m = await r.json();
  let out = null;
  if (m.stop_reason === 'end_turn') {
    const t = (m.content || []).find(b => b.type === 'text');
    try { out = JSON.parse(t ? t.text : ''); } catch { out = null; }
  }
  const consulta = { tema: out && out.tema === 'otro' ? 'otro' : 'flete' };
  for (const k of CAMPOS_CONS) consulta[k] = textoCorto(out && out[k], 160) || null;
  if (env.DB) {
    const u = m.usage || {};
    const det = JSON.stringify({ q: 'conv: ' + texto.slice(0, 110), ti: u.input_tokens || 0, tc: u.cache_read_input_tokens || 0, tw: u.cache_creation_input_tokens || 0, to: u.output_tokens || 0 });
    await env.DB.batch([
      env.DB.prepare('INSERT INTO eventos (t, e, sub, email, nombre, perfil, datos) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)')
        .bind(new Date().toISOString(), 'asistente_ia', user.sub, user.email, user.name, user.perfil, det),
      ...(out && (consulta.origen || consulta.destino)
        ? [env.DB.prepare('INSERT OR REPLACE INTO asistente_cache (k, r, t) VALUES (?1, ?2, ?3)').bind(clave, JSON.stringify(consulta), new Date().toISOString())]
        : []),
    ]);
  }
  if (!out) throw new HttpError(502, 'El asistente no pudo procesar la frase.');
  return json({ consulta, via: 'ia' }, 200, allowed);
}

/* ---------- Modo conversación (versión anterior de la página) ---------- */
const INSTR_CONV = [
  'Eres el asistente de voz de la página Consulta de Fletes de Logitrans (transporte de carga en Colombia).',
  'La persona te habla por voz y tu respuesta se lee en voz alta:',
  '- Responde en español, corto (1 a 3 frases), sin listas, sin viñetas, sin markdown ni emojis.',
  '- Escribe los valores así: "61.743 pesos por tonelada"; porcentajes con una cifra decimal.',
  '- Para cualquier tarifa o cifra usa la herramienta buscar_tarifas; nunca inventes valores.',
  '- Pasa los lugares tal como los dijo la persona; la página busca el nombre más parecido.',
  '- Si la herramienta devuelve opciones porque el lugar es ambiguo, pregunta cuál de ellas (máximo 3).',
  '- Recuerda la conversación: en "¿y en dobletroque?" o "¿y hacia Bogotá?" reutiliza los datos anteriores.',
  '- Las comparaciones frente a SICETAC, mercado RNDC y competencia ya vienen calculadas sobre el pago al transportador: usa esos porcentajes.',
  '- La herramienta también muestra las tarifas en pantalla; no repitas todos los detalles, resume lo importante y ofrece profundizar.',
  '- Si preguntan algo que no sea de fletes o tarifas, di en una frase que solo ayudas con fletes.',
].join('\n');
const HERRAMIENTAS_CONV = [{
  name: 'buscar_tarifas',
  description: 'Busca tarifas de flete vigentes en la página y las muestra en pantalla. Devuelve hasta 6 tarifas con flete, '
    + 'pago al transportador, SICETAC, mercado RNDC y competencia (con % de diferencia), o las opciones si un lugar es ambiguo. '
    + 'Origen y destino son obligatorios; el resto filtra si la persona lo pidió.',
  input_schema: {
    type: 'object',
    properties: {
      origen: { type: 'string', description: 'Ciudad, planta o sede de origen, como la dijo la persona' },
      destino: { type: 'string', description: 'Ciudad, cliente o sede de destino, como la dijo la persona' },
      producto: { type: 'string', description: 'Tipo de producto (ej. empacado, granel)' },
      operacion: { type: 'string', description: 'Tipo de operación (ej. venta, transferencia)' },
      vehiculo: { type: 'string', description: 'Tipo de vehículo (ej. tractomula, dobletroque)' },
      operador: { type: 'string', description: 'Empresa transportadora (solo en Fletes Otros OPL)' },
    },
    required: ['origen', 'destino'],
  },
}];
const NOMBRES_HERR = new Set(HERRAMIENTAS_CONV.map(h => h.name));

// Revisa y deja pasar solo una conversación bien formada: turnos alternos, empieza y termina en la persona,
// bloques de texto / tool_use (de nuestra herramienta) / tool_result, con tamaños acotados.
function validarMensajes(ms) {
  if (!Array.isArray(ms) || !ms.length || ms.length > 24) throw new HttpError(400, 'Conversación inválida.');
  const out = [];
  ms.forEach((m, i) => {
    const role = i % 2 === 0 ? 'user' : 'assistant';
    if (!m || m.role !== role) throw new HttpError(400, 'Conversación inválida.');
    if (typeof m.content === 'string') {
      const t = m.content.trim().slice(0, 600);
      if (!t) throw new HttpError(400, 'Mensaje vacío.');
      out.push({ role, content: t }); return;
    }
    if (!Array.isArray(m.content) || !m.content.length || m.content.length > 8) throw new HttpError(400, 'Conversación inválida.');
    const bloques = m.content.map(b => {
      if (b && b.type === 'text' && typeof b.text === 'string') return { type: 'text', text: b.text.slice(0, 2000) };
      if (role === 'assistant' && b && b.type === 'tool_use' && NOMBRES_HERR.has(b.name) && typeof b.id === 'string' && b.input && typeof b.input === 'object')
        return { type: 'tool_use', id: b.id.slice(0, 100), name: b.name, input: b.input };
      if (role === 'user' && b && b.type === 'tool_result' && typeof b.tool_use_id === 'string' && typeof b.content === 'string')
        return { type: 'tool_result', tool_use_id: b.tool_use_id.slice(0, 100), content: b.content.slice(0, 8000) };
      throw new HttpError(400, 'Conversación inválida.');
    });
    out.push({ role, content: bloques });
  });
  if (out[out.length - 1].role !== 'user') throw new HttpError(400, 'Conversación inválida.');
  return out;
}

async function conversa(req, env, user, allowed) {
  if (!vozPermitida(env, user)) throw new HttpError(403, 'La búsqueda por voz no está habilitada para su usuario.');
  const len = Number(req.headers.get('Content-Length') || 0);
  if (len > 80_000) throw new HttpError(413, 'Conversación demasiado larga.');
  let body;
  try { body = JSON.parse((await req.text()).slice(0, 80_000)); } catch { throw new HttpError(400, 'JSON inválido.'); }
  const mensajes = validarMensajes(body.mensajes);
  if (!env.ANTHROPIC_API_KEY) throw new HttpError(503, 'El asistente con IA aún no está configurado.');
  if (env.DB) {
    const limite = parseInt(env.ASISTENTE_LIMITE_DIA || '', 10) || LIMITE_DIA_DEF;
    const desde = new Date(Date.now() - 864e5).toISOString();
    const c = await env.DB.prepare("SELECT COUNT(*) AS n FROM eventos WHERE e = 'asistente_ia' AND sub = ?1 AND t >= ?2").bind(user.sub, desde).first();
    if (c && c.n >= limite) throw new HttpError(429, `Llegó al límite de ${limite} consultas con IA en 24 horas.`);
  }
  const r = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2026-10-21' },
    body: JSON.stringify({
      model: MODELO_ASISTENTE,
      max_tokens: 600,
      thinking: { type: 'disabled' },          // respuestas cortas y rápidas; sin bloques de razonamiento que reenviar
      output_config: { effort: 'low' },
      tools: HERRAMIENTAS_CONV,
      // Instrucciones + herramienta no cambian: se guardan en caché mientras dura la charla (turnos < 5 min)
      system: [{ type: 'text', text: INSTR_CONV, cache_control: { type: 'ephemeral' } }],
      messages: mensajes,
    }),
  });
  if (r.status === 429 || r.status === 529 || r.status >= 500) throw new HttpError(503, 'El asistente está ocupado. Intente de nuevo en un momento.');
  if (!r.ok) {
    const e = await r.text().catch(() => '');
    console.error('Claude', r.status, e.slice(0, 300));
    throw new HttpError(502, 'El asistente no pudo procesar la conversación.');
  }
  const m = await r.json();
  const content = m.stop_reason === 'refusal'
    ? [{ type: 'text', text: 'No puedo ayudar con eso. Pregúnteme por un flete.' }]
    : (m.content || []).filter(b => b.type === 'text' || (b.type === 'tool_use' && NOMBRES_HERR.has(b.name)))
        .map(b => b.type === 'text' ? { type: 'text', text: b.text } : { type: 'tool_use', id: b.id, name: b.name, input: b.input });
  if (env.DB) {
    const u = m.usage || {}, ult = mensajes[mensajes.length - 1];
    const q = typeof ult.content === 'string' ? ult.content : '(resultado de búsqueda)';
    await env.DB.prepare('INSERT INTO eventos (t, e, sub, email, nombre, perfil, datos) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)')
      .bind(new Date().toISOString(), 'asistente_ia', user.sub, user.email, user.name, user.perfil,
        JSON.stringify({ q: 'conv: ' + q.slice(0, 110), ti: u.input_tokens || 0, tc: u.cache_read_input_tokens || 0, tw: u.cache_creation_input_tokens || 0, to: u.output_tokens || 0 }))
      .run();
  }
  return json({ content, stop_reason: m.stop_reason || '' }, 200, allowed);
}

async function leerEventos(url, env, allowed) {
  if (!env.DB) return json({ eventos: [], central: false }, 200, allowed);
  const dias = Math.max(0, Math.min(3650, parseInt(url.searchParams.get('dias') || '30', 10) || 0));
  const desde = dias ? new Date(Date.now() - dias * 864e5).toISOString() : '0000';
  const { results } = await env.DB.prepare(
    'SELECT t, e, email, nombre, perfil, datos FROM eventos WHERE t >= ?1 ORDER BY t DESC LIMIT 50000'
  ).bind(desde).all();
  const eventos = results.map(r => {
    let d = {}; try { d = JSON.parse(r.datos || '{}'); } catch {}
    return { ...d, t: r.t, e: r.e, c: r.email, n: r.nombre, p: r.perfil };
  });
  return json({ eventos, central: true }, 200, allowed);
}

/* ---------------------------- Usuarios (Auth0 Management API) ---------------------------- */
const EMAIL_RE = /^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']{2,}$/;
const ID_RE = /^email\|[A-Za-z0-9_-]{6,64}$/;
let mgmtCache = null;          // { t, exp } token de la app de servicio, solo en memoria

async function leerJson(req) {
  const len = Number(req.headers.get('Content-Length') || 0);
  if (len > 8192) throw new HttpError(413, 'Solicitud demasiado grande.');
  try { return JSON.parse((await req.text()).slice(0, 8192) || '{}'); } catch { throw new HttpError(400, 'JSON inválido.'); }
}
function roles(env) {
  const r = { Consulta: env.ROLE_CONSULTA, Profesional: env.ROLE_PROFESIONAL, Administrador: env.ROLE_ADMIN };
  if (!r.Consulta || !r.Profesional || !r.Administrador) throw new HttpError(503, 'Faltan los ids de rol en el Worker.');
  return r;
}
async function mgmtToken(env) {
  if (mgmtCache && mgmtCache.exp > Date.now() + 60_000) return mgmtCache.t;
  if (!env.AUTH0_MGMT_CLIENT_ID || !env.AUTH0_MGMT_CLIENT_SECRET) throw new HttpError(503, 'La gestión de usuarios no está configurada en el Worker.');
  const r = await fetch(`https://${env.AUTH0_DOMAIN}/oauth/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant_type: 'client_credentials', client_id: env.AUTH0_MGMT_CLIENT_ID,
      client_secret: env.AUTH0_MGMT_CLIENT_SECRET, audience: `https://${env.AUTH0_DOMAIN}/api/v2/` }),
  });
  if (!r.ok) throw new Error('Auth0 no entregó token de administración: ' + r.status);
  const j = await r.json();
  mgmtCache = { t: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000 };
  return mgmtCache.t;
}
const espera = ms => new Promise(res => setTimeout(res, ms));
// El plan gratuito de Auth0 admite 2 llamadas por segundo a la API de gestión: reintenta con espera.
async function mgmt(env, method, path, body) {
  for (let intento = 0; ; intento++) {
    const r = await fetch(`https://${env.AUTH0_DOMAIN}/api/v2${path}`, {
      method, headers: { Authorization: 'Bearer ' + await mgmtToken(env), 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (r.status === 429 && intento < 3) { await espera(700 * (intento + 1)); continue; }
    if (r.status === 204) return null;
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
      if (r.status === 429) throw new HttpError(429, 'Auth0 está limitando las solicitudes. Espere unos segundos e intente de nuevo.');
      const e = new Error(`Auth0 ${r.status}: ${j.message || j.error || ''}`); e.auth0 = r.status; throw e;
    }
    return j;
  }
}
const enc = s => encodeURIComponent(s);
async function rolesDe(env, id) { return (await mgmt(env, 'GET', `/users/${enc(id)}/roles`)).map(r => r.id); }
async function ponerRol(env, id, perfil) {
  const R = roles(env), destino = R[perfil], nuestros = Object.values(R);
  const actuales = await rolesDe(env, id);
  const quitar = actuales.filter(r => nuestros.includes(r) && r !== destino);
  if (quitar.length) await mgmt(env, 'DELETE', `/users/${enc(id)}/roles`, { roles: quitar });
  if (!actuales.includes(destino)) await mgmt(env, 'POST', `/users/${enc(id)}/roles`, { roles: [destino] });
}
async function protegido(env, id, user) {
  if (!ID_RE.test(id)) throw new HttpError(400, 'Usuario inválido.');
  if (id === user.sub) throw new HttpError(403, 'Su propio usuario se administra en Auth0.');
  if ((await rolesDe(env, id)).includes(roles(env).Administrador)) throw new HttpError(403, 'Los administradores solo se modifican en el panel de Auth0.');
}

async function listarUsuarios(env) {
  const R = roles(env), perfilDe = new Map();
  for (const [perfil, rid] of Object.entries(R)) {
    for (let page = 0; page < 20; page++) {
      const us = await mgmt(env, 'GET', `/roles/${enc(rid)}/users?per_page=100&page=${page}`);
      us.forEach(u => perfilDe.set(u.user_id, perfil));
      if (us.length < 100) break;
    }
  }
  const out = [], q = enc('identities.connection:"email"');
  const campos = 'user_id,email,name,user_metadata,app_metadata,blocked,last_login,logins_count,created_at';
  for (let page = 0; page < 10; page++) {
    const us = await mgmt(env, 'GET', `/users?per_page=100&page=${page}&q=${q}&search_engine=v3&fields=${campos}&include_fields=true&sort=email:1`);
    for (const u of us) {
      if (!perfilDe.has(u.user_id)) continue;   // Auth0 compartido: personas solo de otras páginas no se listan aquí
      out.push({
        id: u.user_id, email: u.email || '', nombre: (u.user_metadata && u.user_metadata.nombre) || '',
        perfil: perfilDe.get(u.user_id), bloqueado: !!u.blocked || (u.app_metadata || {}).bloqueo_fletes === true,
        ultimo: u.last_login || '', ingresos: u.logins_count || 0, creado: u.created_at || '',
      });
    }
    if (us.length < 100) break;
  }
  return out;
}

async function crearUsuario(env, datos, permitirAdmin) {
  const email = String(datos.email || '').trim().toLowerCase();
  const nombre = String(datos.nombre || '').trim().replace(/\s+/g, ' ').slice(0, 120);
  const perfil = String(datos.perfil || '');
  if (!EMAIL_RE.test(email) || email.length > 160) throw new HttpError(400, `Correo inválido: ${email || '(vacío)'}`);
  const validos = permitirAdmin ? ['Consulta', 'Profesional', 'Administrador'] : ['Consulta', 'Profesional'];
  if (!validos.includes(perfil)) throw new HttpError(400, 'Perfil inválido. Use Consulta o Profesional.');
  let u, existia = false;
  try {
    u = await mgmt(env, 'POST', '/users', { connection: 'email', email, email_verified: true, user_metadata: { nombre } });
  } catch (e) {
    if (e.auth0 !== 409) throw e;
    existia = true;
    const lista = await mgmt(env, 'GET', `/users-by-email?email=${enc(email)}`);
    u = lista.find(x => (x.identities || []).some(i => i.connection === 'email'));
    if (!u) throw new HttpError(409, 'Ese correo ya existe con otro tipo de ingreso.');
    if (!permitirAdmin && (await rolesDe(env, u.user_id)).includes(roles(env).Administrador))
      throw new HttpError(403, 'Ese correo es de un administrador; se gestiona en Auth0.');
    if (nombre) await mgmt(env, 'PATCH', `/users/${enc(u.user_id)}`, { user_metadata: { nombre } });
  }
  await ponerRol(env, u.user_id, perfil);
  return { ok: true, id: u.user_id, email, nombre, perfil, existia };
}

async function editarUsuario(env, id, datos, user) {
  await protegido(env, id, user);
  if (datos.perfil !== undefined) {
    if (!['Consulta', 'Profesional'].includes(datos.perfil)) throw new HttpError(400, 'Perfil inválido. Use Consulta o Profesional.');
    await ponerRol(env, id, datos.perfil);
  }
  const patch = {};
  if (datos.nombre !== undefined) patch.user_metadata = { nombre: String(datos.nombre).trim().replace(/\s+/g, ' ').slice(0, 120) };
  // Bloqueo solo para fletes (la persona puede usar otras páginas del mismo Auth0).
  // Al desbloquear se limpia también el bloqueo general que dejaban versiones anteriores.
  if (datos.bloqueado !== undefined) {
    patch.app_metadata = { bloqueo_fletes: datos.bloqueado ? true : null };
    if (!datos.bloqueado) patch.blocked = false;
  }
  if (Object.keys(patch).length) await mgmt(env, 'PATCH', `/users/${enc(id)}`, patch);
  return { ok: true };
}

async function eliminarUsuario(env, id, user) {
  await protegido(env, id, user);
  const nuestros = Object.values(roles(env)), actuales = await rolesDe(env, id);
  const otros = actuales.filter(r => !nuestros.includes(r));
  if (otros.length) {
    // Tiene acceso a otra página (p. ej. Control Tower MP): solo se le quita fletes.
    const quitar = actuales.filter(r => nuestros.includes(r));
    if (quitar.length) await mgmt(env, 'DELETE', `/users/${enc(id)}/roles`, { roles: quitar });
    await mgmt(env, 'PATCH', `/users/${enc(id)}`, { app_metadata: { bloqueo_fletes: null } });
    return { ok: true, soloFletes: true };
  }
  await mgmt(env, 'DELETE', `/users/${enc(id)}`);
  return { ok: true };
}

// Crea el primer administrador (BOOTSTRAP_ADMIN_EMAIL). No hace nada si ya existe un administrador.
async function bootstrap(env, allowed) {
  const email = String(env.BOOTSTRAP_ADMIN_EMAIL || '').trim().toLowerCase();
  if (!email) return json({ error: 'No encontrado' }, 404, allowed);
  const admins = await mgmt(env, 'GET', `/roles/${enc(roles(env).Administrador)}/users?per_page=1`);
  if (admins.length) return json({ error: 'Ya existe un administrador.' }, 409, allowed);
  const r = await crearUsuario(env, { email, nombre: env.BOOTSTRAP_ADMIN_NOMBRE || '', perfil: 'Administrador' }, true);
  return json({ ok: true, email: r.email }, 200, allowed);
}
