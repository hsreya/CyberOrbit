import express from 'express';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import { createApiRouter } from './server/app.ts';
import { loadServerEnv } from './server/db/supabaseAdmin.ts';
import { startWslKeepAlive } from './server/engines/wslKeepAlive.ts';
import { resolveBindHost } from './server/security.ts';
import { startSuricataBackgroundPoller } from './server/engines/suricataIngestor.ts';

loadServerEnv();

async function startServer() {
  const app = express();
  const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;

  app.use(express.json({ limit: '5mb' }));
  app.use('/api', createApiRouter());

  // Optional WSL2 / local Suricata EVE file background tailing when SURICATA_EVE_PATH is configured
  startWslKeepAlive();
  startSuricataBackgroundPoller();

  // Vite middleware or production build handling
  const isDev =
    process.env.NODE_ENV === 'development' ||
    (!process.env.NODE_ENV && process.env.npm_lifecycle_event === 'dev');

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
