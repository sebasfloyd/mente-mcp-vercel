# Tu Mente AI en ChatGPT y Claude

Con esto, ChatGPT y Claude consultan tu Mente (la que guardás en GitHub con "Guardar en la nube") y te dejan notas nuevas para revisar. Corre gratis en tu propia cuenta de Vercel: tus datos no pasan por nadie más. Lleva unos 10 minutos.

**Antes**: tener la Mente guardada en la nube y una cuenta de Vercel (gratis, entrás con GitHub).

## 1. Creá la llave de GitHub (2 min)

1. En GitHub: tu foto > **Settings** > **Developer settings** > **Personal access tokens** > **Fine-grained tokens** > **Generate new token**.
2. Nombre: `Mente MCP`. Vencimiento: el más largo que te deje (anotá la fecha para renovarla).
3. **Repository access**: *Only select repositories* y elegí **solo** el repo de tu Mente.
4. **Permissions** > **Contents**: *Read and write*. Nada más.
5. **Generate token** y copiá el token (empieza con `github_pat_`). No se vuelve a mostrar.

## 2. Desplegá con un clic (3 min)

1. Tocá el botón **Deploy with Vercel** que te pasamos.
2. Completá las 3 variables:
   - `GITHUB_TOKEN`: el token del paso 1.
   - `GITHUB_REPO`: tu repo como `usuario/repo` (ej. `ana/mi-mente`).
   - `MENTE_MCP_CLAVE`: una contraseña nueva de **16 caracteres o más**. Es la que vas a escribir al conectar.
3. **Deploy**. Al terminar, copiá la dirección del proyecto (ej. `https://mi-mente-mcp.vercel.app`). Tu conector es esa dirección + `/mcp`.

## 3. Conectalo

**ChatGPT**: Plugins > **Add** > *Add custom MCP server*. Pegá `https://<tu-proyecto>.vercel.app/mcp`, elegí **OAuth** y conectá. Se abre una página de Mente AI: poné tu contraseña y **Permitir acceso**.

**Claude**: Configuración > **Conectores** > *Agregar conector personalizado*. Pegá la misma dirección (sin client ID ni secreto) y conectá. Misma página, misma contraseña.

## 4. Probalo

Pedile: *"Usá Mente AI: ¿qué prioridades tengo este mes?"*. Debería leer tu `00_AHORA.md`.
Si le pedís que guarde algo, lo deja en `_ingesta/mcp/` de tu repo para que tu Mente lo revise: nunca cambia tus archivos.

## Qué ve y qué no

Ve tus carpetas de trabajo (voz, marca, servicios, propuestas, clientes, negocio, procesos, contenido, recursos). **Nunca** ve `personal/`, `restringido/`, `10_FINANZAS/`, claves ni lo que la app guardó cifrado.

## Si algo falla

- **"GitHub rechazó el token"**: venció o está mal copiado. Creá otro (paso 1), cambialo en Vercel > tu proyecto > **Settings** > **Environment Variables** y volvé a desplegar (**Deployments** > ⋯ > **Redeploy**).
- **"No encuentro el repo"**: revisá `GITHUB_REPO` y que el token tenga ese repo elegido.
- **Perdiste el acceso o te robaron la contraseña**: cambiá `MENTE_MCP_CLAVE` y volvé a desplegar. Se cortan todas las conexiones.
