import { createHash } from 'node:crypto';

function serializeCanonical(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined || typeof item === 'function' || typeof item === 'symbol'
        ? 'null'
        : serializeCanonical(item)
    );
    return `[${items.join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const pairs: string[] = [];
  for (const key of keys) {
    const prop = record[key];
    if (prop === undefined || typeof prop === 'function' || typeof prop === 'symbol') {
      continue;
    }
    pairs.push(`${JSON.stringify(key)}:${serializeCanonical(prop)}`);
  }
  return `{${pairs.join(',')}}`;
}

export function canonicalJson(value: unknown): string {
  return serializeCanonical(value);
}

export function sha256Hex(input: string | Buffer): string {
  return createHash('sha256').update(input).digest('hex');
}

export function canonicalSha256(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}

export function normalizeDeep(value: unknown): unknown {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => normalizeDeep(item));
  }
  const record = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(record).sort()) {
    const prop = record[key];
    if (prop !== undefined) {
      out[key] = normalizeDeep(prop);
    }
  }
  return out;
}
