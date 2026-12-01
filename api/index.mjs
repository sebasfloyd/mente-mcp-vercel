// Función de Vercel: todas las rutas (/mcp, /authorize, /token, /register, /login, /.well-known/…) entran acá (ver vercel.json).
import { crearManejador } from '../lib/app.mjs';

export default crearManejador();
