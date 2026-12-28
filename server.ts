import express from 'express';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import { createApiRouter } from './server/app.ts';
import { loadServerEnv } from './server/db/supabaseAdmin.ts';
import { startWslKeepAlive } from './server/engines/wslKeepAlive.ts';
import { resolveBindHost, securityHeaders } from './server/security.ts';
import { startSuricataBackgroundPoller } from './server/engines/suricataIngestor.ts';

loadServerEnv();

async function startServer() {
  // Vite middleware or production build handling
  const isDev =
    process.env.NODE_ENV === 'development' ||
    (!process.env.NODE_ENV && process.env.npm_lifecycle_event === 'dev');

  const app = express();
  app.disable('x-powered-by');
  // Behind Render's proxy, the visitor's address is in a header. Elsewhere that header could be faked.
  if (process.env.RENDER) app.set('trust proxy', 1);
  app.use(securityHeaders(!isDev));
  const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;

  app.use('/api', createApiRouter());

  // Optional WSL2 / local Suricata EVE file background tailing when SURICATA_EVE_PATH is configured
  startWslKeepAlive();
  startSuricataBackgroundPoller();

  if (isDev) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  const host = resolveBindHost();
  app.listen(PORT, host, () => {
    console.log(`Server running on http://${host}:${PORT}`);
  });
}

startServer();
