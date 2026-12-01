// OAuth 2.1 sin estado para el MCP autoalojado (Vercel: nada sobrevive entre llamadas).
// Mismos handlers del SDK oficial que oauth.mjs (metadata, /register, /authorize, /token, /revoke, PKCE S256),
// pero clientes, pedidos de ingreso, códigos y tokens son mensajes firmados con HMAC-SHA256 y con vencimiento.
// Una clave distinta por tipo (cliente, pedido, código, acceso, refresco): uno no sirve como otro.
// Un solo usuario (el dueño de la Mente), con la contraseña de MENTE_MCP_CLAVE.
//
// Límites propios de no tener estado (documentados en el README):
// - El código de autorización es de un solo uso por instancia (memoria), no global; PKCE impide usarlo sin el verifier.
// - El refresh token no se puede invalidar uno por uno: vence a los 30 días. Para cortar todo: cambiar MENTE_MCP_SECRETO
//   (o MENTE_MCP_CLAVE, que entra en la firma de los tokens).
// - El freno de intentos de ingreso es por instancia.
import crypto from 'node:crypto';
import { InvalidClientMetadataError, InvalidGrantError, InvalidTokenError, InvalidTargetError } from '@modelcontextprotocol/sdk/server/auth/errors.js';

const MIN = 60_000;
const b64 = (b) => Buffer.from(b).toString('base64url');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);
export const USUARIO = 'dueno';

export function crearFirmador(secreto, clave) {
  // La contraseña entra en la clave de los tokens: cambiarla corta todas las sesiones.
  const claves = {};
  const k = (tipo) => (claves[tipo] ??= crypto.createHmac('sha256', secreto).update(`mente-mcp/${tipo}/${tipo === 'cliente' ? '' : crypto.createHash('sha256').update(clave).digest('hex')}`).digest());
  return {
    firmar(tipo, datos, ttlSeg) {
      const cuerpo = b64(JSON.stringify(ttlSeg ? { ...datos, exp: Math.floor(Date.now() / 1000) + ttlSeg } : datos));
      return `${cuerpo}.${b64(crypto.createHmac('sha256', k(tipo)).update(cuerpo).digest())}`;
    },
    leer(tipo, token) {
      if (typeof token !== 'string' || token.length > 4000) return null;
      const [cuerpo, firma, ...resto] = token.split('.');
      if (!cuerpo || !firma || resto.length) return null;
      const esperada = crypto.createHmac('sha256', k(tipo)).update(cuerpo).digest();
      let dada; try { dada = Buffer.from(firma, 'base64url'); } catch { return null; }
      if (dada.length !== esperada.length || !crypto.timingSafeEqual(dada, esperada)) return null;
      let d; try { d = JSON.parse(Buffer.from(cuerpo, 'base64url').toString('utf8')); } catch { return null; }
      if (d.exp && d.exp < Date.now() / 1000) return null;
      return d;
    },
  };
}

export function crearProveedorSinEstado({ secreto, clave, recurso, redirectsPermitidos = [], auditar = () => {}, ttlAccesoSeg = 3600, ttlRefrescoDias = 30 }) {
  if (!secreto || secreto.length < 32) throw new Error('Falta MENTE_MCP_SECRETO (mín. 32 caracteres).');
  if (!clave || clave.length < 16) throw new Error('Falta MENTE_MCP_CLAVE (mín. 16 caracteres).');
  const f = crearFirmador(secreto, clave);
  const codigosUsados = new Map(); // jti -> exp (un solo uso, por instancia)
  const intentos = new Map();      // ip -> [ts] de ingresos fallidos

  const redirectValido = (u) => {
    let url; try { url = new URL(u); } catch { return false; }
    if (url.hash) return false;
    if (url.protocol === 'http:' && LOOPBACK.has(url.hostname)) return true;
    // ChatGPT usa un callback por conector: https://chatgpt.com/connector/oauth/<id>
    if (url.protocol === 'https:' && url.hostname === 'chatgpt.com' && /^\/connector\/oauth\/[A-Za-z0-9_-]+$/.test(url.pathname) && !url.search) return true;
    return redirectsPermitidos.includes(u);
  };

  // El client_id ES el registro firmado (nombre, redirects, método); el secreto de un cliente confidencial se deriva del id.
  const secretoDeCliente = (id) => b64(crypto.createHmac('sha256', secreto).update(`mente-mcp/secreto-cliente/${id}`).digest());
  const clientsStore = {
    getClient(id) {
      const d = f.leer('cliente', id);
      if (!d) return undefined;
      const publico = d.m === 'none';
      return {
        client_id: id,
        client_id_issued_at: d.iat,
        client_name: d.n,
        redirect_uris: d.r,
        token_endpoint_auth_method: d.m,
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        ...(publico ? {} : { client_secret: secretoDeCliente(id), client_secret_expires_at: 0 }),
      };
    },
    registerClient(cliente) {
      const uris = cliente.redirect_uris || [];
      if (!uris.length || uris.length > 5 || !uris.every(redirectValido)) {
        auditar({ evento: 'registro_rechazado', redirect_uris: uris, client_name: cliente.client_name });
        throw new InvalidClientMetadataError('redirect_uri no permitido para este servidor');
      }
      const m = cliente.token_endpoint_auth_method || 'client_secret_post';
      const iat = Math.floor(Date.now() / 1000);
      const id = f.firmar('cliente', { n: String(cliente.client_name || 'cliente-mcp').slice(0, 60), r: uris, m, iat });
      auditar({ evento: 'cliente_registrado', client_name: cliente.client_name, redirect_uris: uris });
      return { ...cliente, client_id: id, client_id_issued_at: iat, token_endpoint_auth_method: m, ...(m === 'none' ? { client_secret: undefined, client_secret_expires_at: undefined } : { client_secret: secretoDeCliente(id), client_secret_expires_at: 0 }) };
    },
  };

  const nombreCliente = (c) => (c?.client_name || 'cliente-mcp').slice(0, 60);
  const recursoOk = (r) => !r || r.href === recurso.href || r.href === recurso.href.replace(/\/$/, '');

  function emitir({ clienteId, nombre, scopes }) {
    const datos = { c: clienteId, n: nombre, s: scopes };
    return {
      access_token: f.firmar('acceso', datos, ttlAccesoSeg),
      token_type: 'bearer',
      expires_in: ttlAccesoSeg,
      refresh_token: f.firmar('refresco', { ...datos, j: b64(crypto.randomBytes(9)) }, ttlRefrescoDias * 86400),
      scope: scopes.join(' '),
    };
  }

  const proveedor = {
    clientsStore,

    async authorize(cliente, params, res) {
      if (!recursoOk(params.resource)) throw new InvalidTargetError('resource no corresponde a este servidor');
      const pedido = f.firmar('pedido', {
        c: cliente.client_id, n: nombreCliente(cliente), ru: params.redirectUri, cc: params.codeChallenge,
        st: params.state, s: params.scopes || [],
      }, 10 * 60);
      res.status(200).set(cabecerasPagina()).send(paginaIngreso({ pedido, cliente: nombreCliente(cliente), redirect: params.redirectUri }));
    },

    async challengeForAuthorizationCode(cliente, codigo) {
      const c = f.leer('codigo', codigo);
      if (!c || c.c !== cliente.client_id) throw new InvalidGrantError('código inválido o vencido');
      return c.cc;
    },

    async exchangeAuthorizationCode(cliente, codigo, _verifier, redirectUri, resource) {
      const c = f.leer('codigo', codigo);
      if (!c || c.c !== cliente.client_id) throw new InvalidGrantError('código inválido o vencido');
      if (codigosUsados.has(c.j)) throw new InvalidGrantError('código ya usado');
      codigosUsados.set(c.j, c.exp);
      if (redirectUri && redirectUri !== c.ru) throw new InvalidGrantError('redirect_uri no coincide');
      if (!recursoOk(resource)) throw new InvalidTargetError('resource no corresponde a este servidor');
      auditar({ evento: 'token_emitido', cliente: c.n });
      return emitir({ clienteId: c.c, nombre: c.n, scopes: c.s?.length ? c.s : ['mente'] });
    },

    async exchangeRefreshToken(cliente, refresco, _scopes, resource) {
      const r = f.leer('refresco', refresco);
      if (!r || r.c !== cliente.client_id) throw new InvalidGrantError('refresh token inválido o vencido');
      if (!recursoOk(resource)) throw new InvalidTargetError('resource no corresponde a este servidor');
      return emitir({ clienteId: r.c, nombre: r.n, scopes: r.s });
    },

    async verifyAccessToken(token) {
      const a = f.leer('acceso', token);
      if (!a) throw new InvalidTokenError('token inválido o vencido');
      return { token, clientId: a.c, scopes: a.s, expiresAt: a.exp, resource: recurso, extra: { org_id: 'mente', user_id: USUARIO, client: a.n, client_id: a.c.slice(-12) } };
    },

    async revokeToken() { /* sin estado: los tokens vencen solos (ver cabecera) */ },
  };

  // POST /login: valida la contraseña, emite el código y vuelve al cliente.
  function manejarIngreso(req, res) {
    const ip = req.ip || 'sin-ip';
    const ahora = Date.now();
    for (const [k, v] of codigosUsados) if (v * 1000 < ahora) codigosUsados.delete(k);
    const fallas = (intentos.get(ip) || []).filter(t => ahora - t < 15 * MIN);
    const totalFallas = [...intentos.values()].flat().filter(t => ahora - t < 60 * MIN).length;
    const { pedido, clave: dada } = req.body || {};
    const p = f.leer('pedido', String(pedido || ''));
    res.set(cabecerasPagina());
    if (!p) return res.status(400).send(paginaMensaje('El pedido de ingreso venció. Volvé a conectar desde ChatGPT o Claude.'));
    if (fallas.length >= 5 || totalFallas >= 30) {
      auditar({ evento: 'ingreso_bloqueado', ip });
      return res.status(429).send(paginaMensaje('Demasiados intentos. Esperá 15 minutos.'));
    }
    if (!claveIgual(String(dada || ''), clave)) {
      fallas.push(ahora); intentos.set(ip, fallas);
      if (intentos.size > 5000) intentos.clear();
      auditar({ evento: 'ingreso_fallido', ip, cliente: p.n });
      return res.status(401).send(paginaIngreso({ pedido, cliente: p.n, redirect: p.ru, error: 'Contraseña incorrecta.' }));
    }
    intentos.delete(ip);
    const codigo = f.firmar('codigo', { c: p.c, n: p.n, ru: p.ru, cc: p.cc, s: p.s, j: b64(crypto.randomBytes(12)) }, 5 * 60);
    auditar({ evento: 'ingreso_ok', ip, cliente: p.n });
    const destino = new URL(p.ru);
    destino.searchParams.set('code', codigo);
    if (p.st) destino.searchParams.set('state', p.st);
    res.redirect(302, destino.href);
  }

  return { proveedor, manejarIngreso };
}

function claveIgual(a, b) {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function cabecerasPagina() {
  return {
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://localhost:* http://127.0.0.1:*; frame-ancestors 'none'; base-uri 'none'",
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
  };
}

const ESTILO = `body{font-family:-apple-system,system-ui,sans-serif;background:#0b0b0c;color:#f2f2f2;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:16px}
main{max-width:380px;width:100%;background:#17171a;border:1px solid #2a2a2e;border-radius:14px;padding:28px}
h1{font-size:20px;margin:0 0 6px}p{color:#b8b8be;font-size:14px;line-height:1.5}label{display:block;font-size:13px;margin:14px 0 6px;color:#cfcfd4}
input{width:100%;box-sizing:border-box;padding:11px;border-radius:9px;border:1px solid #333;background:#0f0f11;color:#fff;font-size:15px}
button{margin-top:20px;width:100%;padding:12px;border:0;border-radius:9px;background:#ff6a1a;color:#111;font-weight:700;font-size:15px;cursor:pointer}
.err{color:#ff8a80}.dest{font-family:ui-monospace,monospace;color:#fff}`;

function paginaIngreso({ pedido, cliente, redirect, error }) {
  let host = '';
  try { host = new URL(redirect).host; } catch {}
  const loop = /^(localhost|127\.0\.0\.1|\[::1\])(:|$)/.test(host);
  return `<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Mente AI · Conectar</title><style>${ESTILO}</style></head><body><main>
<h1>Conectar con tu Mente AI</h1>
<p><b>${esc(cliente)}</b> pide leer el conocimiento de tu negocio y dejar aportes pendientes de revisión.</p>
<p>Al aceptar vuelve a: <span class="dest">${esc(host)}</span>${loop ? '<br><span class="err">Es una dirección local de esta compu: aceptá solo si lo abriste vos.</span>' : ''}</p>
${error ? `<p class="err">${esc(error)}</p>` : ''}
<form method="post" action="/login" autocomplete="on">
<input type="hidden" name="pedido" value="${esc(pedido)}">
<input type="hidden" name="usuario" value="${USUARIO}" autocomplete="username">
<label for="c">Contraseña (la que pusiste en MENTE_MCP_CLAVE)</label><input id="c" name="clave" type="password" autocomplete="current-password" required>
<button type="submit">Permitir acceso</button></form></main></body></html>`;
}

function paginaMensaje(m) {
  return `<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Mente AI</title><style>${ESTILO}</style></head><body><main><h1>Mente AI</h1><p>${esc(m)}</p></main></body></html>`;
}
