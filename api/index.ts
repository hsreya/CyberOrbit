import express from 'express';
import { createApiRouter } from '../server/app.ts';
import { securityHeaders } from '../server/security.ts';
import { loadServerEnv } from '../server/db/supabaseAdmin.ts';

loadServerEnv();

const app = express();
app.disable('x-powered-by');
if (process.env.VERCEL) app.set('trust proxy', 1);
app.use(securityHeaders(true));

const router = createApiRouter();

// Attach router to both /api and / to handle any Vercel rewrite scenario
app.use('/api', router);
app.use('/', router);

export default app;
