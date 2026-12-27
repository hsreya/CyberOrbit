import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

const MIN_TOKEN_LENGTH = 24;
const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function sha256(value: string): Buffer {
  return crypto.createHash('sha256').update(value).digest();
}

/** Requires the token on every state-changing request. */
export function requireWriteToken(req: Request, res: Response, next: NextFunction) {
  if (READ_METHODS.has(req.method)) return next();
  requireToken(req, res, next);
}

/**
 * Requires "Authorization: Bearer <CYBERORBIT_API_TOKEN>". Use directly on reads that show sensitive data.
 * Fails closed: without a configured token, requests are refused rather than left open.
 */
export function requireToken(req: Request, res: Response, next: NextFunction) {
  const expected = (process.env.CYBERORBIT_API_TOKEN || '').trim();
  if (expected.length < MIN_TOKEN_LENGTH) {
    return res.status(503).json({
      code: 'API_TOKEN_NOT_CONFIGURED',
      error: `Set CYBERORBIT_API_TOKEN (at least ${MIN_TOKEN_LENGTH} characters) in .env.local and restart the server.`,
    });
  }

  const match = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  // Hashing first gives equal-length buffers, so the comparison is constant-time.
  if (!match || !crypto.timingSafeEqual(sha256(match[1].trim()), sha256(expected))) {
    return res.status(401).json({
      code: 'UNAUTHORIZED',
      error: 'A valid CyberOrbit access token is required for this action.',
    });
  }
  next();
}

/** Local runs stay on this machine; hosted platforms must accept outside connections. */
export function resolveBindHost(): string {
  return (process.env.HOST || '').trim() || (process.env.RENDER ? '0.0.0.0' : '127.0.0.1');
}
