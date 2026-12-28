import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { clientOf, RateLimiter, tooMany } from './rateLimit.ts';

const MIN_TOKEN_LENGTH = 24;
/** Only wrong tokens count, so a page that has none yet cannot lock anyone out. */
const wrongTokens = new RateLimiter(20, 10 * 60_000);

function sha256(value: string): Buffer {
  return crypto.createHash('sha256').update(value).digest();
}

/**
 * Requires "Authorization: Bearer <CYBERORBIT_API_TOKEN>". Every API route uses it except the health check.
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

  const wait = wrongTokens.waitSeconds(clientOf(req));
  if (wait > 0) return tooMany(res, wait, 'Too many wrong access tokens.');

  const match = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  // Hashing first gives equal-length buffers, so the comparison is constant-time.
  if (!match || !crypto.timingSafeEqual(sha256(match[1].trim()), sha256(expected))) {
    if (match) wrongTokens.hit(clientOf(req));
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

const CSP = [
  "default-src 'self'",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

/** Browser protections. The content policy is left out in development, where Vite needs inline scripts. */
export function securityHeaders(withContentPolicy: boolean) {
  return (_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (withContentPolicy) res.setHeader('Content-Security-Policy', CSP);
    next();
  };
}
