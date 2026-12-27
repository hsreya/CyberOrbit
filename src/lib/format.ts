export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return `${value.toFixed(1)} ${units[i]}`;
}

/** Picks one readable unit for a bit rate, so a chart and its headline can share it. */
export function rateUnit(bitsPerSecond: number): { unit: string; divisor: number } {
  if (bitsPerSecond >= 1e9) return { unit: 'Gbps', divisor: 1e9 };
  if (bitsPerSecond >= 1e6) return { unit: 'Mbps', divisor: 1e6 };
  return { unit: 'kbps', divisor: 1e3 };
}
