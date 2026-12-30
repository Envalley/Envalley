type Check<T> = (value: unknown) => value is T;
type Checked<C> = C extends Check<infer T> ? T : never;

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// Validate the wire shape before an ID can enter a URL or a value can reach the UI.
function object<F extends Record<string, Check<unknown>>>(fields: F) {
  const keys = Object.keys(fields);
  return (value: unknown): value is { [K in keyof F]: Checked<F[K]> } =>
    record(value) &&
    Object.keys(value).length === keys.length &&
    keys.every((key) => fields[key]?.(value[key]));
}

function array<T>(check: Check<T>) {
  return (value: unknown): value is T[] => Array.isArray(value) && value.every(check);
}

function nonempty<T>(check: Check<T>) {
  return (value: unknown): value is T[] =>
    Array.isArray(value) && value.length > 0 && value.every(check);
}

function matches(pattern: RegExp): Check<string> {
  return (value): value is string => typeof value === 'string' && pattern.test(value);
}

const id = matches(/^[0-9a-f]{32}$/);
const login = matches(/^[a-z0-9][a-z0-9._-]{0,63}$/);
const secret = matches(/^[a-zA-Z0-9_-]{43}$/);
const name = matches(/^[^\p{Cc}\p{Cs}]{1,80}$/u);
const timestamp = (value: unknown): value is string =>
  typeof value === 'string' &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(value) &&
  Number.isFinite(Date.parse(value));
const inviteUrl = (value: unknown): value is string => {
  const prefix = window.location.origin + '/#invite=';
  return (
    typeof value === 'string' && value.startsWith(prefix) && secret(value.slice(prefix.length))
  );
};

const status = object({ storeId: id, runId: id });
const session = object({
  storeId: id,
  actorId: id,
  login,
  csrfToken: secret,
  expiresAt: timestamp,
  isAdmin: (value): value is boolean => typeof value === 'boolean',
});
const accepted = object({ actorId: id, login, spaceId: id });
const shared = (value: unknown): value is 'shared' => value === 'shared';
const space = object({
  id,
  name,
  membershipId: id,
  kind: (value): value is 'personal' | 'shared' => value === 'personal' || shared(value),
});
const team = object({ id, name, kind: shared });
const member = object({ membershipId: id, actorId: id, login });
const key = object({
  id,
  fingerprint: matches(/^SHA256:[a-zA-Z0-9+/]{43}$/),
  createdAt: timestamp,
});
const token = { id, name, spaceId: id, createdAt: timestamp };
const automation = { ...token, actorId: id };
const invitation = { id, login, expiresAt: timestamp };
const access = object({
  revision: (value): value is number =>
    typeof value === 'number' && Number.isSafeInteger(value) && value > 0,
  members: array(member),
  automations: array(object(automation)),
  invitations: array(object(invitation)),
});
const tokens = object({ items: array(object(token)) });
const keys = object({ items: array(key) });

export const check = {
  name,
  spaces: object({ items: nonempty(space) }),
  teams: object({ items: array(team) }),
  space,
  team,
  access,
  member,
  keys,
  key,
  tokens,
  issuedToken: object({ ...token, token: secret }),
  issuedAutomation: object({ ...automation, token: secret }),
  issuedInvitation: object({ ...invitation, inviteUrl }),
};

export type HubStatus = Checked<typeof status>;
export type Session = Checked<typeof session>;
export type LiveSession = Session & { remaining: (expiresAt?: string) => number };
export type Space = Checked<typeof space>;
export type Team = Checked<typeof team>;
export type Access = Checked<typeof access>;
export type Token = Checked<typeof tokens>['items'][number];
export type SshKey = Checked<typeof key>;

export class HubError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super('Hub request failed');
  }
}

export function stale(error: unknown) {
  return error instanceof HubError && (error.status === 401 || error.code === 'stale_session');
}

async function parse(response: Response): Promise<unknown> {
  const type = response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase();
  if (type !== 'application/json') {
    throw new Error('Expected JSON');
  }
  const value: unknown = await response.json();
  if (response.status >= 400 && record(value) && typeof value.error === 'string') {
    throw new HubError(response.status, value.error);
  }
  return value;
}

async function json<T>(response: Response, expected: number, validate: Check<T>): Promise<T> {
  const value = await parse(response);
  if (response.status !== expected || !validate(value)) {
    throw new Error('Unexpected Hub response');
  }
  return value;
}

export async function getStatus(signal: AbortSignal) {
  const response = await fetch('/api/status', {
    signal,
    cache: 'no-store',
    headers: { Accept: 'application/json' },
  });
  return json(response, 200, status);
}

interface Options {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
  session?: Session;
  storeId?: string;
  signal?: AbortSignal;
  body?: object;
}

async function request(path: string, { method = 'GET', signal, session, storeId, body }: Options) {
  signal?.throwIfAborted();
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (session) {
    headers['X-CSRF-Token'] = session.csrfToken;
  }
  if (storeId) {
    headers['X-Envalley-Store'] = storeId;
  }
  if (method !== 'GET') {
    headers['X-Envalley-Request'] = '1';
  }
  if (body) {
    headers['Content-Type'] = 'application/json';
  }
  const timeout = AbortSignal.timeout(10_000);
  return fetch('/api' + path, {
    method,
    headers,
    cache: 'no-store',
    // Keep Fetch's default mode so writes carry Origin under no-referrer.
    credentials: 'same-origin',
    redirect: 'error',
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    body: body ? JSON.stringify(body) : null,
  });
}

async function change(path: string, options: Options) {
  const response = await request(path, options);
  if (response.status !== 204) {
    await parse(response);
    throw new Error('Expected no content');
  }
}

export async function getSession(signal: AbortSignal): Promise<LiveSession | null> {
  const start = performance.now();
  const wall = Date.now();
  try {
    const response = await request('/session', { signal });
    const snapshot = await json(response, 200, session);
    const server = Date.parse(response.headers.get('Date') ?? '');
    if (!Number.isFinite(server) || Date.parse(snapshot.expiresAt) <= server) {
      throw new Error('Cannot establish session lifetime');
    }
    // Both timestamps come from the server. Charge the whole request and one
    // second of HTTP Date precision. Elapsed wall time also covers sleep.
    function remaining(expiresAt?: string) {
      const duration = Date.parse(expiresAt ?? snapshot.expiresAt) - server;
      const limit = (expiresAt ? 24 : 12) * 60 * 60 * 1000;
      return (
        Math.min(duration, limit) - 1000 - Math.max(performance.now() - start, Date.now() - wall)
      );
    }
    return { ...snapshot, remaining };
  } catch (error) {
    if (error instanceof HubError && error.status === 401 && error.code === 'unauthenticated') {
      return null;
    }
    throw error;
  }
}

export async function signIn(login: string, password: string, storeId: string) {
  const reply = await json(
    await request('/session', { method: 'POST', storeId, body: { login, password } }),
    200,
    session,
  );
  if (reply.storeId !== storeId) {
    throw new Error('Unexpected Hub session');
  }
  return reply;
}

export function signOut(session: Session) {
  return change('/session', { method: 'DELETE', session });
}

export function changePassword(session: Session, currentPassword: string, newPassword: string) {
  return change('/me/password', { method: 'PUT', session, body: { currentPassword, newPassword } });
}

export async function accept(
  token: string,
  password: string,
  storeId: string,
  signal: AbortSignal,
) {
  return json(
    await request('/invitations/accept', {
      method: 'POST',
      storeId,
      body: { token, password },
      signal,
    }),
    201,
    accepted,
  );
}

export function account(session: Session, signal: AbortSignal) {
  return {
    async read<T>(path: string, validate: Check<T>) {
      return json(await request(path, { session, signal }), 200, validate);
    },
    async create<T>(path: string, body: object, validate: Check<T>) {
      return json(await request(path, { method: 'POST', session, signal, body }), 201, validate);
    },
    revoke(path: string) {
      return change(path, { method: 'DELETE', session, signal });
    },
  };
}

export type Account = ReturnType<typeof account>;
