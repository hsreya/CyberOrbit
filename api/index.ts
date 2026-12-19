import express from 'express';
import { createApiRouter } from '../server/app.ts';
import { loadServerEnv } from '../server/db/supabaseAdmin.ts';

loadServerEnv();

const app = express();
app.use(express.json({ limit: '5mb' }));

const router = createApiRouter();

// Attach router to both /api and / to handle any Vercel rewrite scenario
app.use('/api', router);
app.use('/', router);

export default app;
