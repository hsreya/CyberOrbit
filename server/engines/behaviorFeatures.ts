/** Turns finished connections into model inputs. Must match ml/features.py exactly. */

export interface FlowSample {
  id: string;
  /** Unix seconds. */
  start: number;
  duration: number;
  src: string;
  dst: string;
  dport: number;
  proto: string;
  pktsOut: number;
  pktsIn: number;
  bytesOut: number;
  bytesIn: number;
  rst: boolean;
  fin: boolean;
}

const WINDOW_S = 60;

class Counter {
  private counts = new Map<string | number, number>();
  get size() {
    return this.counts.size;
  }
  add(key: string | number, by: 1 | -1) {
    const next = (this.counts.get(key) ?? 0) + by;
    if (next === 0) this.counts.delete(key);
    else this.counts.set(key, next);
  }
}

/** Connections that share a key and started within the last WINDOW_S seconds. */
class Window {
  private items: Array<{ t: number; a: string | number; b: string | number; silent: number }> = [];
  private head = 0;
  a = new Counter();
  b = new Counter();
  silent = 0;

  get size() {
    return this.items.length - this.head;
  }

  add(t: number, a: string | number, b: string | number, silent: number) {
    while (this.head < this.items.length && this.items[this.head].t <= t - WINDOW_S) {
      const old = this.items[this.head];
      this.a.add(old.a, -1);
      this.b.add(old.b, -1);
      this.silent -= old.silent;
      this.head += 1;
    }
    this.items.push({ t, a, b, silent });
    this.a.add(a, 1);
    this.b.add(b, 1);
    this.silent += silent;
  }
}

function windowFor(map: Map<string, Window>, key: string): Window {
  let window = map.get(key);
  if (!window) map.set(key, (window = new Window()));
  return window;
}

/** flows must be sorted by start time. Returns one row per flow, in ml/features.py FEATURES order. */
export function buildFeatures(flows: FlowSample[]): number[][] {
  const bySrc = new Map<string, Window>();
  const byPair = new Map<string, Window>();
  const byDst = new Map<string, Window>();
  return flows.map((f) => {
    const silent = f.pktsIn === 0 ? 1 : 0;
    const s = windowFor(bySrc, f.src);
    const p = windowFor(byPair, `${f.src}|${f.dst}`);
    const d = windowFor(byDst, f.dst);
    s.add(f.start, f.dst, f.dport, silent);
    p.add(f.start, f.dport, 0, silent);
    d.add(f.start, f.src, 0, silent);
    return [
      Math.log1p(f.pktsOut), Math.log1p(f.pktsIn), Math.log1p(f.bytesOut), Math.log1p(f.bytesIn),
      Math.log1p(f.duration),
      f.bytesOut / Math.max(1, f.pktsOut), f.bytesIn / Math.max(1, f.pktsIn),
      f.proto === 'TCP' ? 1 : 0, f.proto === 'UDP' ? 1 : 0, silent, f.rst ? 1 : 0, f.fin ? 1 : 0,
      s.size, s.a.size, s.b.size, s.silent / s.size,
      p.size, p.a.size, d.size, d.a.size,
    ].map(Math.fround); // the model was trained on 32-bit values
  });
}
