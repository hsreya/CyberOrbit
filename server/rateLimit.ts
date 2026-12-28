import type { NextFunction, Request, Response } from 'express';

interface Window {
  start: number;
  count: number;
}

const MAX_CLIENTS = 10_000;

/**
 * Counts requests per client address in fixed windows. Kept in memory, so every server process counts
 * for itself and a restart clears it. That slows abuse down; it does not stop a large distributed attack.
 */
export class RateLimiter {
  private clients = new Map<string, Window>();

  constructor(readonly max: number, readonly windowMs: number) {}

  private current(client: string, now: number): Window | undefined {
    const w = this.clients.get(client);
    return w && now - w.start < this.windowMs ? w : undefined;
  }

  /** Counts one request and says whether it is still within the limit. */
  hit(client: string, now = Date.now()): boolean {
    let w = this.current(client, now);
    if (!w) {
      w = { start: now, count: 0 };
      this.clients.delete(client);
      this.clients.set(client, w); // the oldest windows stay first
      if (this.clients.size > MAX_CLIENTS) this.clients.delete(this.clients.keys().next().value as string);
    }
    w.count += 1;
    return w.count <= this.max;
  }

  /** Seconds to wait when the limit is used up, otherwise 0. */
  waitSeconds(client: string, now = Date.now()): number {
    const w = this.current(client, now);
    return w && w.count >= this.max ? Math.max(1, Math.ceil((w.start + this.windowMs - now) / 1000)) : 0;
  }
}

export const clientOf = (req: Request) => req.ip || 'unknown';

export function tooMany(res: Response, seconds: number, error: string) {
  res.setHeader('Retry-After', String(seconds));
  return res.status(429).json({ code: 'TOO_MANY_REQUESTS', error: `${error} Try again in ${seconds} seconds.` });
}

export function limitRequests(limiter: RateLimiter, error = 'Too many requests.') {
  return (req: Request, res: Response, next: NextFunction) => {
    if (limiter.hit(clientOf(req))) return next();
    tooMany(res, limiter.waitSeconds(clientOf(req)), error);
  };
}
