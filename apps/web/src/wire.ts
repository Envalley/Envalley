export type Check<T> = (value: unknown) => value is T;
export type Checked<C> = C extends Check<infer T> ? T : never;

export function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// Validate the wire shape before an ID can enter a URL or a value can reach the UI.
export function object<F extends Record<string, Check<unknown>>>(fields: F) {
  const keys = Object.keys(fields);
  return (value: unknown): value is { [K in keyof F]: Checked<F[K]> } =>
    record(value) &&
    Object.keys(value).length === keys.length &&
    keys.every((key) => fields[key]?.(value[key]));
}

export function array<T>(check: Check<T>) {
  return (value: unknown): value is T[] => Array.isArray(value) && value.every(check);
}

export function nonempty<T>(check: Check<T>) {
  return (value: unknown): value is T[] =>
    Array.isArray(value) && value.length > 0 && value.every(check);
}

export function matches(pattern: RegExp): Check<string> {
  return (value): value is string => typeof value === 'string' && pattern.test(value);
}

export const id = matches(/^[0-9a-f]{32}$/);
export const name = matches(/^[^\p{Cc}\p{Cs}]{1,80}$/u);
export const timestamp = (value: unknown): value is string =>
  typeof value === 'string' &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(value) &&
  Number.isFinite(Date.parse(value)) &&
  new Date(value).toISOString().slice(0, 19) === value.slice(0, 19);
