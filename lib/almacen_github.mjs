// Almacén de conocimiento sobre la API de GitHub: lee el repo de la Mente de la persona y deja aportes nuevos en él.
// Sin disco ni base de datos: sirve para funciones sin estado (Vercel). Lo usa nucleo.mjs como `org.almacen`.
// - Árbol: Git Trees API recursiva, en caché 60 s y con ETag (un 304 no gasta cupo de la API).
// - Archivos: Git Blobs API por sha, en caché por contenido (un sha no cambia nunca) con tope de memoria.
// - Escritura: Contents API, solo archivos nuevos (sin sha: si ya existe, GitHub responde 422 y no pisa nada).
// - Enlaces simbólicos (modo 120000) y submódulos se ignoran.
import { ErrorAcceso } from './nucleo.mjs';

const API = 'https://api.github.com';

export function crearAlmacenGithub({
  token,
  repo,
  rama = '',
  ttlMs = 60_000,
  maxBytesArchivo = 2 * 1024 * 1024,
  maxBytesCache = 40 * 1024 * 1024,
  maxArchivos = 3000,
  concurrencia = 8,
  fetchImpl = globalThis.fetch,
}) {
  if (!token) throw new Error('Falta GITHUB_TOKEN.');
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo || '')) throw new Error('GITHUB_REPO tiene que ser "usuario/repo".');

  const cabeceras = (extra = {}) => ({
    Authorization: `Bearer ${token}`,
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'mente-mcp',
    ...extra,
  });

  async function api(ruta, { metodo = 'GET', accept = 'application/vnd.github+json', cuerpo, extra } = {}) {
    const r = await fetchImpl(API + ruta, {
      method: metodo,
      headers: cabeceras({ Accept: accept, ...(cuerpo ? { 'Content-Type': 'application/json' } : {}), ...extra }),
      body: cuerpo ? JSON.stringify(cuerpo) : undefined,
    });
    if (r.status === 401) throw new ErrorAcceso('GitHub rechazó el token: GITHUB_TOKEN está vencido o mal copiado. Corregilo en Vercel > Settings > Environment Variables y volvé a desplegar.');
    if (r.status === 403 && r.headers.get('x-ratelimit-remaining') === '0') throw new ErrorAcceso('Se agotó el cupo por hora de la API de GitHub; probá en unos minutos.');
    return r;
  }

  let ramaReal = rama;
  async function laRama() {
    if (ramaReal) return ramaReal;
    const r = await api(`/repos/${repo}`);
    if (r.status === 404) throw new ErrorAcceso(`No encuentro el repo ${repo}: revisá GITHUB_REPO y que el token tenga acceso a ese repo.`);
    if (!r.ok) throw new Error(`GitHub ${r.status} al leer el repo.`);
    ramaReal = (await r.json()).default_branch;
    return ramaReal;
  }

  // ---------- árbol ----------
  let arbol = { ts: 0, etag: '', mapa: new Map(), truncado: false };
  let enCurso = null;
  async function traerArbol() {
    if (Date.now() - arbol.ts < ttlMs) return arbol;
    if (enCurso) return enCurso;
    enCurso = (async () => {
      const b = await laRama();
      const r = await api(`/repos/${repo}/git/trees/${encodeURIComponent(b)}?recursive=1`, { extra: arbol.etag ? { 'If-None-Match': arbol.etag } : {} });
      if (r.status === 304) { arbol.ts = Date.now(); return arbol; }
      if (r.status === 404 || r.status === 409) { arbol = { ts: Date.now(), etag: '', mapa: new Map(), truncado: false }; return arbol; } // repo vacío
      if (!r.ok) throw new Error(`GitHub ${r.status} al leer el árbol.`);
      const j = await r.json();
      const mapa = new Map();
      for (const e of j.tree || []) {
        if (e.type !== 'blob' || e.mode === '120000') continue;
        mapa.set(e.path, { sha: e.sha, size: e.size ?? 0 });
      }
      arbol = { ts: Date.now(), etag: r.headers.get('etag') || '', mapa, truncado: Boolean(j.truncated) };
      if (arbol.truncado) console.warn(`almacen_github: el árbol de ${repo} vino truncado (repo muy grande); se indexa lo que llegó.`);
      return arbol;
    })();
    try { return await enCurso; } finally { enCurso = null; }
  }

  // ---------- contenido por sha (LRU por bytes) ----------
  const cache = new Map(); // sha -> texto
  let bytesCache = 0;
  function guardarCache(sha, texto) {
    if (texto.length > maxBytesCache / 4) return;
    cache.set(sha, texto);
    bytesCache += texto.length;
    for (const [k, v] of cache) {
      if (bytesCache <= maxBytesCache) break;
      cache.delete(k); bytesCache -= v.length;
    }
  }

  return {
    tipo: 'github',
    raiz: null,
    ttlIndiceMs: ttlMs,
    concurrencia,
    repo,

    async listar(filtro) {
      const { mapa } = await traerArbol();
      const out = [];
      for (const [rel, e] of mapa) {
        if (e.size > maxBytesArchivo || !filtro(rel)) continue;
        out.push(rel);
        if (out.length >= maxArchivos) break;
      }
      return out;
    },

    async leer(rel) {
      const { mapa } = await traerArbol();
      const e = mapa.get(rel);
      if (!e) throw new ErrorAcceso(`No existe "${rel}".`);
      if (e.size > maxBytesArchivo) throw new ErrorAcceso('Archivo demasiado grande para servirlo.');
      const enCache = cache.get(e.sha);
      if (enCache !== undefined) { cache.delete(e.sha); cache.set(e.sha, enCache); return enCache; }
      const r = await api(`/repos/${repo}/git/blobs/${e.sha}`, { accept: 'application/vnd.github.raw+json' });
      if (!r.ok) throw new Error(`GitHub ${r.status} al leer "${rel}".`);
      const buf = Buffer.from(await r.arrayBuffer());
      if (buf.length > maxBytesArchivo) throw new ErrorAcceso('Archivo demasiado grande para servirlo.');
      const texto = buf.toString('utf8');
      guardarCache(e.sha, texto);
      return texto;
    },

    // Crea un archivo nuevo. true si lo creó; false si ya existía (no lo toca).
    async crearNuevo(rel, texto, mensaje) {
      const b = await laRama();
      const ruta = rel.split('/').map(encodeURIComponent).join('/');
      const r = await api(`/repos/${repo}/contents/${ruta}`, {
        metodo: 'PUT',
        cuerpo: { message: mensaje || `Mente MCP: ${rel}`, content: Buffer.from(texto, 'utf8').toString('base64'), branch: b },
      });
      if (r.status === 201) return true;
      if (r.status === 422 || r.status === 409) {
        const j = await r.json().catch(() => ({}));
        if (/sha/i.test(j.message || '') || r.status === 409) return false; // ya existe (o carrera): probar otro nombre
        throw new Error(`GitHub 422 al crear el aporte: ${String(j.message || '').slice(0, 200)}`);
      }
      if (r.status === 403 || r.status === 404) throw new ErrorAcceso('El token de GitHub no tiene permiso de escritura (Contents: Read and write) en este repo.');
      throw new Error(`GitHub ${r.status} al crear el aporte.`);
    },
  };
}
