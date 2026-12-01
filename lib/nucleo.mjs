// Núcleo de conocimiento de Mente AI: las herramientas, sin transporte ni auth.
// Lo usan las dos entradas (http.mjs con OAuth en un servidor, stdio.mjs local en la compu del usuario).
// Nada de rutas, IPs ni dominios fijos: todo sale del config de cada organización.
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { z } from 'zod';

const EXT_TEXTO = new Set(['.md', '.txt']);
const MAX_BYTES_ARCHIVO = 2 * 1024 * 1024; // no se indexa ni se sirve nada más grande
const MAX_CHARS_RESPUESTA = 60_000;

// ---------- Exclusiones que ninguna lista blanca puede abrir ----------
// Por segmento de carpeta (cualquier nivel) y por nombre de archivo.
const SEGMENTOS_PROHIBIDOS = [
  /^\./, // .claude, .git, .env, .vercel, cualquier oculto
  /^_?backups?/i, /^_backups/i, /^respaldos?$/i, /^node_modules$/i,
  /personal/i, /^99_/, /^privado$/i, /^secretos?$/i,
];
const ARCHIVOS_PROHIBIDOS = [
  /^\./, /\.env/i, /secret/i, /credential/i, /password/i, /contrase/i, /api[_-]?key/i, /apikey/i,
  /\.local\.md$/i, /^accesos/i, /\.pem$/i, /\.key$/i,
  /salud/i, /pareja/i, /familia/i, /novia/i, /habitos?_seba/i,
];

// ---------- Segunda red: tapar cosas con forma de secreto en toda salida ----------
const PATRONES_SECRETO = [
  /sk-ant-[A-Za-z0-9_-]{20,}/g,
  /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}/g,
  /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}/g,
  /\bwhsec_[A-Za-z0-9]{16,}/g,
  /\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
  /\bre_[A-Za-z0-9_]{20,}/g,
  /\bhf_[A-Za-z0-9]{20,}/g,
  /\blin_(?:api|oauth)_[A-Za-z0-9]{20,}/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, // JWT (service keys de Supabase, etc.)
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /\bBearer\s+[A-Za-z0-9._~+\/-]{20,}=*/g,
  /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s:@\/]+:[^\s@\/]+@/g, // URL con usuario:clave
];
const CLAVE_VALOR = /\b((?:[A-Z0-9_]*(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|PRIVATE_KEY)[A-Z0-9_]*)|(?:api[_ -]?key|secret|password|contraseña|clave))(\s*[:=]\s*["'`]?)([^\s"'`]{8,})/gi;

export function taparSecretos(texto) {
  let n = 0;
  let t = String(texto);
  for (const re of PATRONES_SECRETO) t = t.replace(re, () => { n++; return '[SECRETO OCULTO]'; });
  t = t.replace(CLAVE_VALOR, (m, k, sep, v) => {
    if (/^\[SECRETO/.test(v) || /^<.*>$/.test(v) || /^(xxx|\.\.\.|tu_|your_)/i.test(v)) return m;
    const estiloEnv = /^[A-Z0-9_]+$/.test(k) && /[A-Z]/.test(k);
    const pareceClave = v.length >= 12 && /[0-9]/.test(v) && /[A-Za-z]/.test(v) && !/[áéíóúñ]/i.test(v);
    if (!estiloEnv && !pareceClave) return m; // prosa: "idea clave: suscripción"
    n++; return `${k}${sep}[SECRETO OCULTO]`;
  });
  return { texto: t, ocultos: n };
}

// ---------- Lista blanca ----------
function globARegex(patron) {
  // "carpeta/" = todo lo de adentro; "*" = cualquier cosa dentro de un segmento; resto literal.
  let p = patron.replace(/\\/g, '/');
  const esCarpeta = p.endsWith('/');
  const cuerpo = p.split('*').map(s => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*');
  return new RegExp('^' + cuerpo + (esCarpeta ? '.*' : '') + '$');
}

export function normalizarRelativa(entrada) {
  if (typeof entrada !== 'string' || !entrada.trim()) throw new ErrorAcceso('Ruta vacía.');
  if (entrada.includes('\0')) throw new ErrorAcceso('Ruta inválida.');
  let r = entrada.trim().replace(/\\/g, '/');
  if (r.startsWith('/') || /^[A-Za-z]:/.test(r) || r.startsWith('~')) throw new ErrorAcceso('Solo rutas relativas a la base de conocimiento.');
  const segs = r.split('/').filter(s => s !== '' && s !== '.');
  if (segs.some(s => s === '..')) throw new ErrorAcceso('No se permite "..".');
  return segs.join('/');
}

export class ErrorAcceso extends Error {}

// ---------- Contenido cifrado por la app (filtro git "mente-cifrado") ----------
// En la nube, lo que parecía secreto queda sellado: "mente-cifrado:v1:<base64url>." dentro del texto, o el archivo
// entero como "mente-cifrado-archivo:v1:<base64url>.". El servidor no tiene la clave: tapa los sellos y saltea los archivos.
const PREFIJO_ARCHIVO_CIFRADO = 'mente-cifrado-archivo:v1:';
const RE_SELLO_CIFRADO = /mente-cifrado:v1:[A-Za-z0-9_-]+\.?/g;
export function sinCifrado(texto) {
  if (texto.startsWith(PREFIJO_ARCHIVO_CIFRADO)) return null;
  return texto.includes('mente-cifrado:v1:') ? texto.replace(RE_SELLO_CIFRADO, '[dato cifrado]') : texto;
}

// ---------- Almacén en disco (la carpeta de la Mente o un clon del repo) ----------
// Un almacén sabe listar archivos y leer uno; la lista blanca y los filtros los pone el núcleo.
// listar(filtro) -> rutas relativas con "/"; leer(rel) -> texto; opcional crearNuevo(rel, texto) -> true | false si ya existe.
export function crearAlmacenDisco(raizEntrada) {
  const raiz = path.resolve(raizEntrada);
  function recorrer(dirAbs, relBase, filtro, out) {
    let entradas;
    try { entradas = fs.readdirSync(dirAbs, { withFileTypes: true }); } catch { return; }
    for (const e of entradas) {
      if (e.isSymbolicLink()) continue;
      const rel = relBase ? `${relBase}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (SEGMENTOS_PROHIBIDOS.some(re => re.test(e.name))) continue;
        recorrer(path.join(dirAbs, e.name), rel, filtro, out);
      } else if (e.isFile() && filtro(rel)) {
        out.push(rel);
      }
    }
  }
  return {
    tipo: 'disco',
    raiz,
    ttlIndiceMs: 120_000,
    concurrencia: 1,
    async listar(filtro) { const out = []; recorrer(raiz, '', filtro, out); return out; },
    // Sin symlinks en ningún tramo y adentro de la raíz.
    async leer(rel) {
      let actual = raiz;
      for (const seg of rel.split('/')) {
        actual = path.join(actual, seg);
        let st;
        try { st = fs.lstatSync(actual); } catch { throw new ErrorAcceso(`No existe "${rel}".`); }
        if (st.isSymbolicLink()) throw new ErrorAcceso('No se siguen enlaces simbólicos.');
      }
      const real = fs.realpathSync(actual);
      const raizReal = fs.realpathSync(raiz);
      if (real !== raizReal && !real.startsWith(raizReal + path.sep)) throw new ErrorAcceso('Fuera de la base de conocimiento.');
      const st = fs.statSync(real);
      if (!st.isFile()) throw new ErrorAcceso('No es un archivo.');
      if (st.size > MAX_BYTES_ARCHIVO) throw new ErrorAcceso('Archivo demasiado grande para servirlo.');
      return fsp.readFile(real, 'utf8');
    },
  };
}

// Corre fn sobre items con un tope de pedidos en paralelo (para el almacén de GitHub; en disco es 1).
async function enParalelo(items, n, fn) {
  const out = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.max(1, Math.min(n, items.length)) }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); }
  }));
  return out;
}

function selloFecha(d, zona) {
  const pad = n => String(n).padStart(2, '0');
  if (!zona) return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}_${pad(d.getHours())}${pad(d.getMinutes())}`;
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: zona, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(d).map(x => [x.type, x.value]));
  return `${p.year}-${p.month}-${p.day}_${p.hour}${p.minute}`;
}

export function crearNucleo(org) {
  // org: { id, nombre, raiz | almacen, permitidos[], excluidos[], contexto[], ingesta: { carpeta | enAlmacen, maxBytes, porHora, zonaHoraria } }
  // almacen: por defecto el disco en org.raiz; también puede venir uno de GitHub (almacen_github.mjs).
  if (!org?.raiz && !org?.almacen) throw new Error('Falta la raíz de conocimiento de la organización.');
  const almacen = org.almacen || crearAlmacenDisco(org.raiz);
  const raiz = almacen.raiz ?? null;
  const permitidos = (org.permitidos || []).map(globARegex);
  const excluidos = (org.excluidos || []).map(globARegex);
  const maxBytesBusqueda = org.maxBytesBusqueda || 40 * 1024 * 1024;

  function rutaPermitida(rel) {
    const segs = rel.split('/');
    const nombre = segs[segs.length - 1];
    if (segs.slice(0, -1).some(s => SEGMENTOS_PROHIBIDOS.some(re => re.test(s)))) return false;
    if (ARCHIVOS_PROHIBIDOS.some(re => re.test(nombre))) return false;
    if (!EXT_TEXTO.has(path.extname(nombre).toLowerCase())) return false;
    if (excluidos.some(re => re.test(rel))) return false;
    return permitidos.some(re => re.test(rel));
  }

  function validar(entrada) {
    const rel = normalizarRelativa(entrada);
    if (!rutaPermitida(rel)) throw new ErrorAcceso(`"${rel}" no está en la lista de lo que este conector puede leer.`);
    return rel;
  }

  // Lee un archivo permitido; si está cifrado entero, avisa; los sellos sueltos se tapan.
  async function leerTexto(rel) {
    const crudo = await almacen.leer(rel);
    const t = sinCifrado(crudo);
    if (t === null) throw new ErrorAcceso(`"${rel}" está cifrado en la nube: este conector no lo puede leer.`);
    return t;
  }

  // Índice de archivos permitidos (se rearma según el almacén: 2 min en disco, lo que diga el de GitHub).
  let indice = [];
  let indiceTs = 0;
  async function archivos() {
    if (Date.now() - indiceTs > (almacen.ttlIndiceMs ?? 120_000)) {
      indice = (await almacen.listar(rutaPermitida)).filter(rutaPermitida).sort();
      indiceTs = Date.now();
    }
    return indice;
  }

  const sinAcentos = s => s.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();

  async function buscar({ query, limit }) {
    const terminos = [...new Set(sinAcentos(query).split(/\s+/).filter(t => t.length >= 2))].slice(0, 8);
    if (!terminos.length) throw new ErrorAcceso('La búsqueda necesita al menos una palabra de 2 letras.');
    const max = Math.min(Math.max(limit || 8, 1), 25);
    const resultados = [];
    let leidos = 0;
    await enParalelo(await archivos(), almacen.concurrencia || 1, async (rel) => {
      if (leidos > maxBytesBusqueda) return;
      let contenido;
      try { contenido = await leerTexto(rel); } catch { return; }
      leidos += contenido.length;
      const plano = sinAcentos(contenido);
      const relPlano = sinAcentos(rel);
      let distintos = 0, apariciones = 0;
      for (const t of terminos) {
        let c = 0, i = plano.indexOf(t);
        while (i !== -1 && c < 200) { c++; i = plano.indexOf(t, i + t.length); }
        const enRuta = relPlano.includes(t);
        if (c || enRuta) distintos++;
        apariciones += c + (enRuta ? 5 : 0);
      }
      if (!distintos) return;
      resultados.push({ rel, contenido, distintos, puntaje: distintos * 1000 + Math.min(apariciones, 999) });
    });
    const todos = resultados.filter(r => r.distintos === terminos.length);
    const base = (todos.length ? todos : resultados).sort((a, b) => b.puntaje - a.puntaje || a.rel.localeCompare(b.rel)).slice(0, max);
    return {
      terminos,
      coincidenciaCompleta: todos.length > 0,
      totalArchivos: (todos.length ? todos : resultados).length,
      items: base.map(r => {
        const lineas = r.contenido.split('\n');
        const frag = [];
        for (let i = 0; i < lineas.length && frag.length < 4; i++) {
          const lp = sinAcentos(lineas[i]);
          if (terminos.some(t => lp.includes(t))) {
            const l = lineas[i].trim();
            frag.push(`L${i + 1}: ${l.length > 280 ? l.slice(0, 280) + '…' : l}`);
          }
        }
        return { path: r.rel, lineas: lineas.length, fragmentos: frag };
      }),
    };
  }

  async function leer({ path: p, offset, limit }) {
    const rel = validar(p);
    const lineas = (await leerTexto(rel)).split('\n');
    const desde = Math.max(1, Math.floor(offset || 1));
    const cant = Math.min(Math.max(Math.floor(limit || 200), 1), 400);
    let trozo = lineas.slice(desde - 1, desde - 1 + cant);
    let texto = trozo.join('\n');
    if (texto.length > MAX_CHARS_RESPUESTA) { texto = texto.slice(0, MAX_CHARS_RESPUESTA); trozo = texto.split('\n'); }
    const hasta = desde + trozo.length - 1;
    return { rel, total: lineas.length, desde, hasta, texto, siguiente: hasta < lineas.length ? hasta + 1 : null };
  }

  async function contexto() {
    const partes = [];
    const rutas = [];
    for (const rel of org.contexto || []) {
      try {
        partes.push(`<<< ${rel} >>>\n${await leerTexto(validar(rel))}`);
        rutas.push(rel);
      } catch (e) { partes.push(`<<< ${rel} >>>\n(no disponible: ${e.message})`); }
    }
    const areas = [...new Set((await archivos()).map(r => r.split('/')[0]))];
    partes.push(`<<< Qué más se puede consultar >>>\nÁreas visibles: ${areas.join(', ')}.\nUsá search_knowledge para buscar y get_document para leer por rangos. Si dos documentos se contradicen, gana el primero de este contexto (00_AHORA.md) y las fichas de cada cliente.`);
    return { texto: partes.join('\n\n'), rutas };
  }

  // ---------- Aportes (escritura controlada, solo archivos nuevos) ----------
  // Dos destinos: una carpeta en disco (ingesta.carpeta, con <org>/<agente>/) o el mismo almacén
  // (ingesta.enAlmacen = "_ingesta/mcp", con <agente>/), por ejemplo el repo de GitHub de la persona.
  const ingesta = org.ingesta || null;
  const ventanas = new Map(); // clave usuario|cliente -> [timestamps]
  const slug = (s, max = 50) => sinAcentos(String(s || '')).replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, max) || 'sin-titulo';

  async function aportar({ title, content, kind, source }, ctx) {
    const enAlmacen = ingesta?.enAlmacen && almacen.crearNuevo ? normalizarRelativa(ingesta.enAlmacen) : null;
    if (!ingesta?.carpeta && !enAlmacen) throw new ErrorAcceso('Este conector no acepta aportes.');
    const maxBytes = ingesta.maxBytes || 20_000;
    const porHora = ingesta.porHora || 30;
    if (Buffer.byteLength(content, 'utf8') > maxBytes) throw new ErrorAcceso(`El aporte supera ${maxBytes} bytes.`);
    const clave = `${ctx.org_id}|${ctx.user_id}|${ctx.client}`;
    const ahora = Date.now();
    const v = (ventanas.get(clave) || []).filter(t => ahora - t < 3_600_000);
    if (v.length >= porHora) throw new ErrorAcceso(`Límite de ${porHora} aportes por hora alcanzado.`);
    v.push(ahora); ventanas.set(clave, v);

    const d = new Date();
    const sello = selloFecha(d, ingesta.zonaHoraria);
    const limpio = taparSecretos(content);
    const fm = [
      '---',
      `title: ${JSON.stringify(String(title).slice(0, 200))}`,
      `org: ${JSON.stringify(ctx.org_id)}`,
      `usuario: ${JSON.stringify(ctx.user_id)}`,
      `agente: ${JSON.stringify(ctx.client)}`,
      `client_id: ${JSON.stringify(ctx.client_id || '')}`,
      `fecha: ${JSON.stringify(d.toISOString())}`,
      `kind: ${JSON.stringify(kind || 'nota')}`,
      `source: ${JSON.stringify(String(source || '').slice(0, 300))}`,
      'estado: "pendiente de consolidar"',
      '---',
      '',
    ].join('\n');
    const cuerpo = fm + limpio.texto + '\n';

    if (enAlmacen) {
      const dir = `${enAlmacen}/${slug(ctx.client, 40)}`;
      for (let i = 1; i < 50; i++) {
        const rel = `${dir}/${sello}_${slug(title)}${i > 1 ? '-' + i : ''}.md`;
        if (await almacen.crearNuevo(rel, cuerpo, `Mente MCP: aporte de ${slug(ctx.client, 40)} (${slug(title, 40)})`)) return { id: rel, secretosOcultos: limpio.ocultos };
      }
      throw new Error('No se pudo crear un nombre único.');
    }

    const base = path.resolve(ingesta.carpeta);
    const dir = path.join(base, slug(ctx.org_id, 40), slug(ctx.client, 40));
    if (!dir.startsWith(base + path.sep)) throw new ErrorAcceso('Destino inválido.');
    fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
    if (fs.lstatSync(dir).isSymbolicLink()) throw new ErrorAcceso('Destino inválido.');
    let nombre = `${sello}_${slug(title)}.md`;
    let abs = path.join(dir, nombre);
    for (let i = 2; i < 50; i++) {
      try {
        const fh = await fsp.open(abs, 'wx', 0o640); // wx: nunca pisa un archivo existente
        await fh.writeFile(cuerpo);
        await fh.close();
        const id = path.relative(base, abs).split(path.sep).join('/');
        return { id, secretosOcultos: limpio.ocultos };
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
        nombre = `${sello}_${slug(title)}-${i}.md`;
        abs = path.join(dir, nombre);
      }
    }
    throw new Error('No se pudo crear un nombre único.');
  }

  return { org, raiz, almacen, rutaPermitida, validar, archivos, buscar, leer, contexto, aportar };
}

// ---------- Auditoría (JSONL, append-only) ----------
export function crearAuditoria(archivo) {
  if (!archivo) return () => {};
  fs.mkdirSync(path.dirname(archivo), { recursive: true, mode: 0o750 });
  return (evento) => {
    try { fs.appendFileSync(archivo, JSON.stringify({ ts: new Date().toISOString(), ...evento }) + '\n', { mode: 0o640 }); }
    catch (e) { console.error('auditoría:', e.message); }
  };
}

// ---------- Registro de herramientas en un McpServer ----------
// ctxDe(extra) devuelve { org_id, user_id, client, client_id } y el núcleo de esa org.
export function registrarHerramientas(servidor, { nucleoDe, ctxDe, auditar, escritura = true }) {
  const texto = (t) => {
    const { texto: limpio } = taparSecretos(t);
    return { content: [{ type: 'text', text: limpio }] };
  };
  const envolver = (nombre, fn) => async (args, extra) => {
    const ctx = ctxDe(extra);
    const nucleo = nucleoDe(ctx.org_id);
    const reg = { org: ctx.org_id, usuario: ctx.user_id, cliente: ctx.client, client_id: ctx.client_id, herramienta: nombre };
    try {
      const { salida, rutas, argsAuditados } = await fn(args, nucleo, ctx);
      auditar({ ...reg, args: argsAuditados ?? args, rutas, ok: true });
      return texto(salida);
    } catch (e) {
      auditar({ ...reg, args: nombre === 'submit_knowledge' ? resumirAporte(args) : args, ok: false, error: e.message });
      if (e instanceof ErrorAcceso) return { content: [{ type: 'text', text: e.message }], isError: true };
      console.error(nombre, e);
      return { content: [{ type: 'text', text: 'Error interno.' }], isError: true };
    }
  };

  servidor.registerTool('search_knowledge', {
    title: 'Buscar en el conocimiento',
    description: 'Busca por texto en la base de conocimiento del negocio (empresas, productos y precios, propuestas, clientes, equipo, playbooks, memoria). Devuelve rutas y fragmentos con número de línea; después leé con get_document.',
    inputSchema: { query: z.string().min(2).max(200).describe('Palabras a buscar (todas deben aparecer; sin acentos da igual)'), limit: z.number().int().min(1).max(25).optional().describe('Máximo de archivos (por defecto 8)') },
    annotations: { readOnlyHint: true, openWorldHint: false },
  }, envolver('search_knowledge', async (a, n) => {
    const r = await n.buscar(a);
    const cab = r.items.length
      ? `${r.totalArchivos} archivo(s) ${r.coincidenciaCompleta ? 'con todas las palabras' : 'con alguna de las palabras (ninguno tiene todas)'}; muestro ${r.items.length}.`
      : 'Sin resultados.';
    const cuerpo = r.items.map(i => `## ${i.path} (${i.lineas} líneas)\n${i.fragmentos.join('\n')}`).join('\n\n');
    return { salida: `${cab}\n\n${cuerpo}`.trim(), rutas: r.items.map(i => i.path) };
  }));

  servidor.registerTool('get_document', {
    title: 'Leer un documento',
    description: 'Lee un archivo de la base de conocimiento por rangos de líneas. Para archivos largos pedí el siguiente rango con offset.',
    inputSchema: { path: z.string().min(1).max(500).describe('Ruta relativa, tal como la devuelve search_knowledge'), offset: z.number().int().min(1).optional().describe('Línea inicial (1 por defecto)'), limit: z.number().int().min(1).max(400).optional().describe('Cantidad de líneas (200 por defecto, máx. 400)') },
    annotations: { readOnlyHint: true, openWorldHint: false },
  }, envolver('get_document', async (a, n) => {
    const r = await n.leer(a);
    const pie = r.siguiente ? `\n\n[líneas ${r.desde}-${r.hasta} de ${r.total}; seguí con offset=${r.siguiente}]` : `\n\n[líneas ${r.desde}-${r.hasta} de ${r.total}; fin]`;
    return { salida: `# ${r.rel}\n\n${r.texto}${pie}`, rutas: [r.rel] };
  }));

  servidor.registerTool('get_business_context', {
    title: 'Contexto del negocio hoy',
    description: 'Devuelve lo mínimo para entender el negocio hoy: estado y decisiones vigentes, qué hace cada empresa y qué se puede consultar. Llamala primero en cada conversación.',
    inputSchema: {},
    annotations: { readOnlyHint: true, openWorldHint: false },
  }, envolver('get_business_context', async (_a, n) => {
    const r = await n.contexto();
    return { salida: r.texto, rutas: r.rutas };
  }));

  if (escritura) {
    servidor.registerTool('submit_knowledge', {
      title: 'Aportar conocimiento',
      description: 'Deja un aporte nuevo (decisión, dato, tarea o nota) en la bandeja de ingesta. No modifica ningún documento existente: queda "pendiente de consolidar" hasta que el agente principal lo revise e incorpore.',
      inputSchema: {
        title: z.string().min(3).max(200).describe('Título corto'),
        content: z.string().min(1).max(20_000).describe('Contenido en markdown (máx. 20 KB)'),
        kind: z.enum(['decision', 'dato', 'tarea', 'nota']).optional().describe('Tipo de aporte (nota por defecto)'),
        source: z.string().max(300).optional().describe('De dónde sale (conversación, reunión, link)'),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    }, envolver('submit_knowledge', async (a, n, ctx) => {
      const r = await n.aportar(a, ctx);
      const aviso = r.secretosOcultos ? ` Se ocultaron ${r.secretosOcultos} dato(s) con forma de secreto.` : '';
      return { salida: `Aporte guardado: ${r.id}\nEstado: pendiente de consolidar (no cambia ninguna fuente de verdad hasta que se revise).${aviso}`, rutas: [r.id.startsWith("_ingesta/") ? r.id : `ingesta/${r.id}`], argsAuditados: resumirAporte(a) };
    }));
  }
}

function resumirAporte(a = {}) {
  return { title: a.title, kind: a.kind, source: a.source, bytes: Buffer.byteLength(String(a.content || ''), 'utf8'), sha256: crypto.createHash('sha256').update(String(a.content || '')).digest('hex').slice(0, 16) };
}

// ---------- Config ----------
export function cargarConfig(archivo) {
  const cfg = JSON.parse(fs.readFileSync(archivo, 'utf8'));
  const dirCfg = path.dirname(path.resolve(archivo));
  const abs = p => (p ? path.resolve(dirCfg, p) : p);
  for (const o of Object.values(cfg.orgs || {})) {
    o.raiz = abs(o.raiz);
    if (o.ingesta?.carpeta) o.ingesta.carpeta = abs(o.ingesta.carpeta);
  }
  if (cfg.auditoria) cfg.auditoria = abs(cfg.auditoria);
  if (cfg.estado) cfg.estado = abs(cfg.estado);
  return cfg;
}
