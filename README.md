# Mente AI · servidor MCP en tu propio Vercel

Conecta ChatGPT y Claude con **tu** Mente AI: lee el repo de GitHub donde la app guarda tu Mente ("Guardar en la nube") y deja aportes nuevos en `_ingesta/mcp/`. Corre en tu cuenta gratis de Vercel: nada pasa por servidores de Ruptive.

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2Fsebasfloyd%2Fmente-mcp-vercel&project-name=mi-mente-mcp&repository-name=mi-mente-mcp&env=GITHUB_TOKEN,GITHUB_REPO,MENTE_MCP_CLAVE&envDescription=Token%20fine-grained%20de%20GitHub%20(solo%20el%20repo%20de%20tu%20Mente%2C%20Contents%3A%20Read%20and%20write)%2C%20tu%20repo%20como%20usuario%2Frepo%20y%20una%20contrase%C3%B1a%20de%2016%2B%20caracteres&envLink=https%3A%2F%2Fgithub.com%2Fsebasfloyd%2Fmente-mcp-vercel%23variables)

Pasos para alumnos: `GUIA_ALUMNO.md`.

## Variables

| Variable | Obligatoria | Qué es |
|---|---|---|
| `GITHUB_TOKEN` | sí | Token *fine-grained*: solo el repo de tu Mente, permiso **Contents: Read and write** (Metadata: read viene solo). |
| `GITHUB_REPO` | sí | `usuario/repo` (también acepta la URL de GitHub). |
| `MENTE_MCP_CLAVE` | sí | La contraseña que te pide al conectar. Mínimo 16 caracteres. Cambiarla corta todas las sesiones. |
| `MENTE_MCP_SECRETO` | no | Firma de los tokens (mín. 32 caracteres al azar). Si falta, se deriva de `GITHUB_TOKEN`. Cambiarlo corta todas las sesiones. |
| `GITHUB_RAMA` | no | Rama a leer y escribir (por defecto, la principal del repo). |
| `MENTE_MCP_URL` | no | Dirección pública fija (si no, la del dominio por el que entra el pedido). |
| `MENTE_MCP_PERMITIDOS` / `MENTE_MCP_EXCLUIDOS` | no | Lista blanca propia, separada por comas (`carpeta/`, `archivo.md`, `*`). |
| `MENTE_MCP_CONTEXTO` | no | Archivos de `get_business_context` (por defecto `00_AHORA.md,06_NEGOCIO/CONTEXTO.md,CLAUDE.md`). |
| `MENTE_MCP_SOLO_LECTURA` | no | `1` = sin `submit_knowledge`. |
| `MENTE_MCP_ZONA` | no | Zona horaria del nombre de los aportes (por defecto `America/Argentina/Buenos_Aires`). |

## Qué lee y qué no

- **Lee** (solo `.md` y `.txt`): `00_AHORA.md`, `CLAUDE.md`, `AGENTS.md`, `PROYECTOS.md`, `01_VOZ/` a `09_RECURSOS/` y `areas/`.
- **Nunca**: `personal/`, `restringido/`, `10_FINANZAS/`, `_ingesta/`, carpetas ocultas (`.claude`, `.git`…), backups, `.env`, archivos con `secret`, `password`, `credential`, `api_key`, `accesos*`, `*.local.md`, `salud`, `familia`, etc. Esas exclusiones no se pueden abrir por config.
- **Cifrado**: lo que la app subió cifrado (filtro `mente-cifrado`) sale como `[dato cifrado]`; un archivo cifrado entero no se sirve. El servidor no tiene la clave.
- Toda salida pasa además por el filtro que tapa cosas con forma de clave (`sk-…`, `ghp_…`, JWT, etc.).
- **Escribe** solo archivos nuevos en `_ingesta/mcp/<agente>/AAAA-MM-DD_HHMM_<titulo>.md` (Contents API sin `sha`: si existe, GitHub responde 422 y prueba otro nombre; nunca pisa). Máx. 20 KB y 30 por hora por instancia.

## Cómo funciona

- `api/index.mjs`: una función de Vercel; `vercel.json` manda todas las rutas ahí (`/mcp`, `/authorize`, `/token`, `/register`, `/login`, `/.well-known/…`).
- `lib/app.mjs`: Express + SDK oficial de MCP (Streamable HTTP sin sesiones, `enableJsonResponse`).
- `lib/oauth_sin_estado.mjs`: OAuth 2.1 con registro dinámico, PKCE S256 y la contraseña de `MENTE_MCP_CLAVE`. Clientes, códigos y tokens son mensajes firmados con HMAC (una clave por tipo) y con vencimiento: acceso 1 h, refresco 30 días, código 5 min. Redirects aceptados: Claude (`claude.ai`/`claude.com` `/api/mcp/auth_callback`), ChatGPT (`https://chatgpt.com/connector/oauth/<id>`) y loopback.
- `lib/almacen_github.mjs`: árbol del repo con la Git Trees API (caché 60 s y ETag: un 304 no gasta cupo), archivos por sha con la Blobs API (caché en memoria de hasta 40 MB), búsqueda en JS sobre los permitidos (no usa la Code Search de GitHub).

## Límites sin estado (aceptados)

- Un refresh token viejo sigue sirviendo hasta que vence (30 días): no hay dónde anotar que se usó. Para cortar todo: cambiar `MENTE_MCP_CLAVE` o `MENTE_MCP_SECRETO` y volver a desplegar.
- "Código de un solo uso" y freno de intentos de ingreso (5 por IP en 15 min, 30 en total por hora) son por instancia. Por eso la contraseña pide 16+ caracteres.
- `revoke` no hace nada (los tokens vencen solos).

## Protección de despliegues de Vercel

Con la protección por defecto ("Standard Protection") la dirección de producción (`<proyecto>.vercel.app`) queda pública y las URLs de cada despliegue (`<proyecto>-<hash>-<equipo>.vercel.app`) piden login de Vercel. ChatGPT y Claude usan la de producción, así que **no hay que tocar nada**. Si alguien activó "All Deployments", hay que volver a Standard en Settings > Deployment Protection.

## Probar

- Local: `npm install`, después `GITHUB_TOKEN=… GITHUB_REPO=usuario/repo MENTE_MCP_CLAVE=… npm run local` (http://localhost:8802/mcp).

