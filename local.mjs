// Para probar en la compu: GITHUB_TOKEN=… GITHUB_REPO=usuario/repo MENTE_MCP_CLAVE=… node local.mjs  (http://localhost:8802)
import http from 'node:http';
import { crearManejador } from './lib/app.mjs';

const puerto = Number(process.env.PORT || 8802);
http.createServer(crearManejador()).listen(puerto, '127.0.0.1', () => console.log(`Mente MCP local en http://localhost:${puerto}/mcp`));
