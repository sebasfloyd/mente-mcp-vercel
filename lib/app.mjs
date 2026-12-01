// MCP de Mente AI autoalojado: cada persona lo despliega en SU Vercel y lee/escribe SU repo de GitHub.
// Todo sale de variables de entorno (ver README.md). Sin disco, sin base de datos.
import crypto from 'node:crypto';
import express from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { mcpAuthRouter, getOAuthProtectedResourceMetadataUrl } from '@modelcontextprotocol/sdk/server/auth/router.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { crearNucleo, registrarHerramientas } from './nucleo.mjs';
import { crearAlmacenGithub } from './almacen_github.mjs';
import { crearProveedorSinEstado } from './oauth_sin_estado.mjs';

// Lista blanca por defecto: la estructura de una Mente (plantilla de la app). personal/, restringido/ y 10_FINANZAS/
// quedan afuera siempre (además de las exclusiones fijas del núcleo: carpetas ocultas, personal, claves, backups…).
export const PERMITIDOS_POR_DEFECTO = [
  '00_AHORA.md', 'CLAUDE.md', 'AGENTS.md', 'PROYECTOS.md',
  '01_VOZ/', '02_MARCA/', '03_SERVICIOS/', '04_PROPUESTAS/', '05_CLIENTES/', '06_NEGOCIO/', '07_PROCESOS/', '08_CONTENIDO/', '09_RECURSOS/', 'areas/',
];
const EXCLUIDOS_FIJOS = ['personal/', 'restringido/', '10_FINANZAS/', '_ingesta/', 'bonus/', '05_CLIENTES/_plantilla_cliente/'];
export const CONTEXTO_POR_DEFECTO = ['00_AHORA.md', '06_NEGOCIO/CONTEXTO.md', 'CLAUDE.md'];

const lista = (v, def) => (v ? v.split(',').map(s => s.trim()).filter(Boolean) : def);

export function leerEntorno(env = process.env) {
  const faltan = ['GITHUB_TOKEN', 'GITHUB_REPO', 'MENTE_MCP_CLAVE'].filter(k => !env[k]);
  if (faltan.length) return { error: `Faltan variables de entorno: ${faltan.join(', ')}. Cargalas en Vercel > Settings > Environment Variables y volvé a desplegar.` };
  if (env.MENTE_MCP_CLAVE.length < 16) return { error: 'MENTE_MCP_CLAVE tiene que tener al menos 16 caracteres.' };
  // MENTE_MCP_SECRETO es opcional: si falta, se deriva del token de GitHub (cambiar el token corta las sesiones).
  const secreto = env.MENTE_MCP_SECRETO || crypto.createHmac('sha256', env.GITHUB_TOKEN).update('mente-mcp/secreto-derivado').digest('base64url');
  if (secreto.length < 32) return { error: 'MENTE_MCP_SECRETO tiene que tener al menos 32 caracteres.' };
  return {
    token: env.GITHUB_TOKEN.trim(),
    repo: env.GITHUB_REPO.trim().replace(/^https:\/\/github\.com\//, '').replace(/\.git$/, '').replace(/\/$/, ''),
    rama: env.GITHUB_RAMA || '',
    clave: env.MENTE_MCP_CLAVE,
    secreto,
    urlPublica: env.MENTE_MCP_URL || '',
    permitidos: lista(env.MENTE_MCP_PERMITIDOS, PERMITIDOS_POR_DEFECTO),
    excluidos: [...EXCLUIDOS_FIJOS, ...lista(env.MENTE_MCP_EXCLUIDOS, [])],
    contexto: lista(env.MENTE_MCP_CONTEXTO, CONTEXTO_POR_DEFECTO),
    zonaHoraria: env.MENTE_MCP_ZONA || 'America/Argentina/Buenos_Aires',
    escritura: env.MENTE_MCP_SOLO_LECTURA !== '1',
  };
}

// Registro mínimo en los logs de Vercel (sin argumentos de búsqueda ni contenido).
const auditar = (e) => { try { console.log(JSON.stringify({ ts: new Date().toISOString(), ...e, args: undefined })); } catch {} };

export function crearApp(cfg, base) {
  const recurso = new URL('/mcp', base);
  const almacen = crearAlmacenGithub({ token: cfg.token, repo: cfg.repo, rama: cfg.rama });
  const nucleo = crearNucleo({
    id: 'mente',
    almacen,
    permitidos: cfg.permitidos,
    excluidos: cfg.excluidos,
    contexto: cfg.contexto,
    ingesta: cfg.escritura ? { enAlmacen: '_ingesta/mcp', maxBytes: 20_000, porHora: 30, zonaHoraria: cfg.zonaHoraria } : null,
  });
  const { proveedor, manejarIngreso } = crearProveedorSinEstado({
    secreto: cfg.secreto,
    clave: cfg.clave,
    recurso,
    redirectsPermitidos: ['https://claude.ai/api/mcp/auth_callback', 'https://claude.com/api/mcp/auth_callback'],
    auditar,
  });

  const app = express();
  app.set('trust proxy', 1); // Vercel pone la IP real del cliente en x-forwarded-for (un salto)
  app.disable('x-powered-by');

  app.get('/salud', (_req, res) => res.json({ ok: true, repo: cfg.repo.replace(/^[^/]+\//, '…/') }));
  app.get('/', (_req, res) => res.type('text/plain').send('Mente AI · servidor MCP. Conectalo en ChatGPT o Claude con esta dirección + /mcp'));

  // client_secret_basic: el SDK solo lee las credenciales del cuerpo; las pasamos del encabezado al cuerpo.
  const basicAlCuerpo = [express.urlencoded({ extended: false, limit: '16kb' }), (req, _res, next) => {
    const m = /^Basic\s+(.+)$/i.exec(req.headers.authorization || '');
    if (m && req.body && !req.body.client_secret) {
      const [id, sec] = Buffer.from(m[1], 'base64').toString('utf8').split(':');
      if (id && sec) { req.body.client_id ??= decodeURIComponent(id); req.body.client_secret = decodeURIComponent(sec); }
    }
    next();
  }];
  app.use('/token', basicAlCuerpo);
  app.use('/revoke', basicAlCuerpo);

  app.use(mcpAuthRouter({
    provider: proveedor,
    issuerUrl: base,
    resourceServerUrl: recurso,
    scopesSupported: ['mente', 'offline_access'],
    resourceName: 'Mente AI',
  }));
  const metadataRecurso = { resource: recurso.href, authorization_servers: [base.href], scopes_supported: ['mente', 'offline_access'], resource_name: 'Mente AI' };
  app.get('/.well-known/oauth-protected-resource', (_req, res) => res.json(metadataRecurso));

  app.post('/login', express.urlencoded({ extended: false, limit: '8kb' }), manejarIngreso);

  const auth = requireBearerAuth({ verifier: proveedor, resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(recurso), expectedResource: recurso });

  app.post('/mcp', auth, express.json({ limit: '256kb' }), async (req, res) => {
    const servidor = new McpServer({ name: 'mente-ai', title: 'Mente AI', version: '0.3.0' }, {
      instructions: 'Conocimiento del negocio del usuario (su Mente AI). Empezá con get_business_context, buscá con search_knowledge y leé con get_document. submit_knowledge deja aportes pendientes de revisión en _ingesta/mcp/: nunca cambia las fuentes de verdad.',
    });
    registrarHerramientas(servidor, { nucleoDe: () => nucleo, ctxDe: (extra) => extra.authInfo.extra, auditar, escritura: cfg.escritura });
    const transporte = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on('close', () => { transporte.close(); servidor.close(); });
    try {
      await servidor.connect(transporte);
      await transporte.handleRequest(req, res, req.body);
    } catch (e) {
      console.error('mcp:', e);
      if (!res.headersSent) res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Error interno' }, id: null });
    }
  });
  const noPermitido = (_req, res) => res.status(405).set('Allow', 'POST').json({ jsonrpc: '2.0', error: { code: -32000, message: 'Método no permitido' }, id: null });
  app.get('/mcp', auth, noPermitido);
  app.delete('/mcp', auth, noPermitido);
  return app;
}

// Manejador único: arma una app por dirección pública (la de MENTE_MCP_URL o el dominio por el que entró el pedido).
export function crearManejador(env = process.env) {
  const cfg = leerEntorno(env);
  const apps = new Map();
  return (req, res) => {
    if (cfg.error) { res.statusCode = 500; res.setHeader('Content-Type', 'text/plain; charset=utf-8'); return res.end(`Mente MCP sin configurar. ${cfg.error}`); }
    let base;
    if (cfg.urlPublica) base = cfg.urlPublica;
    else {
      const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
      if (!/^[A-Za-z0-9.-]+(:\d+)?$/.test(host)) { res.statusCode = 400; return res.end('Host inválido'); }
      const proto = /^(localhost|127\.0\.0\.1)(:|$)/.test(host) ? 'http' : 'https';
      base = `${proto}://${host}`;
    }
    let app = apps.get(base);
    if (!app) {
      if (apps.size >= 10) apps.clear();
      app = crearApp(cfg, new URL(base));
      apps.set(base, app);
    }
    return app(req, res);
  };
}
