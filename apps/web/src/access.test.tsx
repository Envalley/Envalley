import {
  act,
  cleanup,
  configure,
  fireEvent,
  prettyDOM,
  render,
  screen,
  within,
} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import access from '../../../fixtures/access.json';
import status from '../../../fixtures/status.json';
import { list as sites } from '../../../fixtures/site-selection.json';
import { record } from './wire.js';
import { check, type Session } from './api.js';
import { Client, sessionMarker, takeInvitation, watchInvitations } from './client.js';
import { ClientApp } from './ClientApp.js';

configure({
  getElementError(message, container) {
    const dom =
      container instanceof Element && container.closest('code.secret')
        ? '[redacted secret]'
        : prettyDOM(container, undefined, {
            filterNode: (node) =>
              node.nodeType !== 8 &&
              !(node instanceof Element && node.matches('script, style, code.secret')),
          });
    const error = new Error([message, dom].filter(Boolean).join('\n\n'));
    error.name = 'TestingLibraryElementError';
    return error;
  },
});

const marker = 'envalley-session';
const admin: Session = {
  storeId: status.storeId,
  login: 'north',
  actorId: '2'.repeat(32),
  isAdmin: true,
  csrfToken: 'a'.repeat(43),
  expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
};
const colleague = {
  ...admin,
  actorId: '4'.repeat(32),
  login: 'south',
  isAdmin: false,
  csrfToken: 'b'.repeat(43),
};
const personal = {
  id: 'a'.repeat(32),
  membershipId: 'c'.repeat(32),
  name: 'Personal',
  kind: 'personal',
};
const team = { id: '8'.repeat(32), name: 'Research', kind: 'shared' };
const shared = { ...team, membershipId: '1'.repeat(32) };
const managed = '/admin/spaces/' + team.id;
const snapshot = (session: Session, date = new Date()) =>
  Response.json(session, { headers: { Date: date.toUTCString() } });
const unverified = () => Response.json({ error: 'unauthenticated' }, { status: 401 });
const unavailable = () => Response.json({ error: 'unavailable' }, { status: 503 });
const ok = () => new Response(null, { status: 204 });
const issued = (body: object) => Response.json(body, { status: 201 });
const token = {
  id: 'd'.repeat(32),
  name: 'Deploy',
  spaceId: personal.id,
  createdAt: '2026-01-01T10:00:00Z',
};
const secret = 'x'.repeat(43);
const password = 'example for browser tests';
const stop: (() => void)[] = [];
let held = false;

function header(init: RequestInit | undefined, name: string) {
  return (init?.headers as Record<string, string> | undefined)?.[name];
}

function hasText(value: string) {
  return document.body.textContent?.includes(value) ?? false;
}

async function expectSecretVisible(value: string) {
  await vi.waitFor(() =>
    expect(document.querySelector('code.secret')?.textContent === value).toBe(true),
  );
}

function expectSecretHidden(value: string) {
  expect(hasText(value)).toBe(false);
}

function safeView(view: ReturnType<Client['snapshot']>) {
  if (view.kind !== 'dashboard') {
    return view;
  }
  return {
    kind: view.kind,
    session: {
      actorId: view.session.actorId,
      login: view.session.login,
      isAdmin: view.session.isAdmin,
    },
    pane: view.pane,
    notice: view.notice,
    hasSecret: view.secret !== null,
    busy: view.busy,
  };
}

beforeEach(() => {
  let tail = Promise.resolve();
  Object.defineProperty(navigator, 'locks', {
    configurable: true,
    value: {
      request(key: string, { signal }: LockOptions, callback: () => Promise<void>) {
        expect(key).toBe(marker);
        const result = tail.then(async () => {
          signal?.throwIfAborted();
          held = true;
          try {
            await callback();
          } finally {
            held = false;
          }
        });
        tail = result.catch(() => {});
        return result;
      },
    },
  });
});

afterEach(() => {
  cleanup();
  for (const close of stop.splice(0)) {
    close();
  }
  Reflect.deleteProperty(navigator, 'locks');
  Reflect.deleteProperty(navigator, 'clipboard');
  localStorage.clear();
  history.replaceState(null, '', '/');
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

type Route = (route: string, init: RequestInit) => Response | Promise<Response> | undefined;

function serve(route: Route = () => undefined) {
  let runId = status.runId;
  const memberships = new Map([personal, shared].map((space) => [space.id, space.membershipId]));
  const calls: { route: string; init: RequestInit; locked: boolean }[] = [];
  vi.stubGlobal('fetch', (url: string, init: RequestInit) => {
    const name = (init.method ?? 'GET') + ' ' + url.slice(4);
    calls.push({ route: name, init, locked: held });
    const result = route(name, init);
    if (result) {
      // Keep the mock fleet in the run and membership served by each scenario.
      if (name === 'GET /status' || /^GET \/spaces\/[a-f0-9]{32}$/.test(name)) {
        return Promise.resolve(result).then(async (reply) => {
          if (reply.ok) {
            const data: unknown = await reply.clone().json();
            if (name === 'GET /status' && record(data) && typeof data.runId === 'string') {
              runId = data.runId;
            }
            if (check.space(data)) {
              memberships.set(data.id, data.membershipId);
            }
          }
          return reply;
        });
      }
      return Promise.resolve(result);
    }
    const spaceId = /^GET \/spaces\/([0-9a-f]{32})\/sites$/.exec(name)?.[1];
    if (spaceId && memberships.has(spaceId)) {
      return Promise.resolve(
        Response.json({
          ...sites,
          runId,
          spaceId,
          membershipId: memberships.get(spaceId),
          items: [],
        }),
      );
    }
    switch (name) {
      case 'GET /status':
        runId = status.runId;
        return Promise.resolve(Response.json(status));
      case 'GET /session':
        return Promise.resolve(snapshot(admin));
      case 'GET /spaces':
        return Promise.resolve(Response.json({ items: [personal, shared] }));
      case 'GET /spaces/' + personal.id:
        return Promise.resolve(Response.json(personal));
      case 'GET /spaces/' + shared.id:
        return Promise.resolve(Response.json(shared));
      case 'GET /admin/spaces':
        return Promise.resolve(Response.json({ items: [team] }));
      case 'GET ' + managed + '/access':
        return Promise.resolve(Response.json(access));
      case 'GET /me/tokens':
      case 'GET /me/ssh-keys':
        return Promise.resolve(Response.json({ items: [] }));
      default:
        return Promise.reject(new Error('Unexpected request'));
    }
  });
  return calls;
}

function page() {
  const client = new Client(takeInvitation());
  render(<ClientApp client={client} />);
  return client;
}

function open() {
  const client = new Client(null);
  stop.push(client.connect(status, vi.fn(), sessionMarker()));
  return client;
}

const button = (name: string) => screen.getByRole('button', { name });
const click = (name: string) => fireEvent.click(button(name));
const input = (label: string, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });

it('checks the shared access fixture and rejects secrets in list records', () => {
  expect(check.access(access)).toBe(true);
  expect(check.access({ ...access, revision: 0 })).toBe(false);
  expect(
    check.access({ ...access, members: [{ ...access.members[0], membershipId: '../wrong' }] }),
  ).toBe(false);
  expect(
    check.access({ ...access, automations: [{ ...access.automations[0], token: secret }] }),
  ).toBe(false);
  expect(
    check.issuedInvitation({
      ...access.invitations[0],
      inviteUrl: 'https://other.invalid/#invite=' + secret,
    }),
  ).toBe(false);
});

it('confirms the secure cookie before loading Personal and sends the current CSRF token on reads', async () => {
  let signedIn = false;
  const calls = serve((name) => {
    if (name === 'GET /session' && !signedIn) {
      return unverified();
    }
    if (name === 'POST /session') {
      signedIn = true;
      return snapshot(admin);
    }
  });
  page();
  await screen.findByLabelText('Login');
  input('Login', 'north');
  input('Password', password);
  click('Sign in');
  await screen.findByRole('heading', { name: 'Personal' });
  expect(calls.slice(1, 6).map((call) => [call.route, call.locked])).toEqual([
    ['GET /session', true],
    ['GET /status', true],
    ['GET /session', true],
    ['POST /session', true],
    ['GET /session', true],
  ]);
  const login = calls.find((call) => call.route === 'POST /session')?.init;
  expect({
    request: header(login, 'X-Envalley-Request'),
    store: header(login, 'X-Envalley-Store'),
    type: header(login, 'Content-Type'),
  }).toEqual({
    request: '1',
    store: status.storeId,
    type: 'application/json',
  });
  expect(header(login, 'X-CSRF-Token') === undefined).toBe(true);
  expect(login?.body === JSON.stringify({ login: admin.login, password })).toBe(true);
  const read = calls.find((call) => call.route === 'GET /spaces/' + personal.id)?.init;
  expect(header(read, 'X-CSRF-Token') === admin.csrfToken).toBe(true);
  expect({ cache: read?.cache, redirect: read?.redirect }).toEqual({
    cache: 'no-store',
    redirect: 'error',
  });
  expect(localStorage.length).toBe(1);
  expect(localStorage.getItem(marker)).toMatch(/^[a-f0-9-]{36}$/);
  expect(sessionStorage.length).toBe(0);
});

it('allows immediate sign-out when login succeeded but the cookie check failed', async () => {
  let signedIn = false;
  const calls = serve((name) => {
    if (name === 'GET /session') {
      return signedIn ? unavailable() : unverified();
    }
    if (name === 'POST /session') {
      signedIn = true;
      return snapshot(admin);
    }
    if (name === 'DELETE /session') {
      return ok();
    }
  });
  page();
  await screen.findByLabelText('Login');
  input('Login', admin.login);
  input('Password', password);
  click('Sign in');
  await screen.findByRole('button', { name: 'Retry' });
  expect(screen.queryByText(admin.login)).toBeNull();
  expect(screen.queryByText(admin.actorId)).toBeNull();
  expect(calls.some(({ route }) => route === 'GET /spaces')).toBe(false);
  const boundary = calls.length;
  click('Sign out');
  await screen.findByLabelText('Login');
  const signOutCalls = calls.slice(boundary);
  expect(signOutCalls.map(({ route, locked }) => ({ route, locked }))).toEqual([
    { route: 'DELETE /session', locked: true },
  ]);
  expect(header(signOutCalls[0]?.init, 'X-CSRF-Token') === admin.csrfToken).toBe(true);
});

it.each(['sign-in', 'acceptance'])(
  'does not send a queued %s to a replacement store',
  async (operation) => {
    const replacement = { storeId: '0'.repeat(32), runId: '1'.repeat(32) };
    let replaced = false;
    const calls = serve((name) => {
      if (name === 'GET /session') {
        return unverified();
      }
      if (name === 'GET /status' && replaced) {
        return Response.json(replacement);
      }
    });
    if (operation === 'acceptance') {
      history.replaceState(null, '', '/#invite=' + secret);
    }
    page();
    await screen.findByLabelText(operation === 'acceptance' ? 'New password' : 'Login');
    const gate = Promise.withResolvers<void>();
    const lock = navigator.locks.request(marker, {}, () => gate.promise);
    if (operation === 'acceptance') {
      input('New password', password);
      input('Confirm new password', password);
      click('Accept invitation');
    } else {
      input('Login', admin.login);
      input('Password', password);
      click('Sign in');
    }
    expect(calls.map(({ route }) => route)).toEqual(['GET /status', 'GET /session']);
    replaced = true;
    gate.resolve();
    await lock;
    await screen.findAllByText(/different Hub/);
    expect(screen.getByText(replacement.storeId)).toBeDefined();
    expect(screen.getByText(replacement.runId)).toBeDefined();
    expect(screen.getByLabelText<HTMLInputElement>('Login').value).toBe('');
    expect(screen.getByLabelText<HTMLInputElement>('Password').value === '').toBe(true);
    expect(screen.queryByRole('button', { name: 'Accept invitation' })).toBeNull();
    expect(
      calls.filter(({ route }) => route === 'GET /status').map(({ locked }) => locked),
    ).toEqual([false, true]);
    expect(calls.some(({ route }) => route.startsWith('POST'))).toBe(false);
  },
);

it('cancels a queued guest submission before it can check or use another store', async () => {
  const hidden = visibilityChange();
  const calls = serve((route) => (route === 'GET /session' ? unverified() : undefined));
  page();
  await screen.findByLabelText('Login');
  const gate = Promise.withResolvers<void>();
  const lock = navigator.locks.request(marker, {}, () => gate.promise);
  input('Login', admin.login);
  input('Password', password);
  click('Sign in');
  hidden(true);
  gate.resolve();
  await lock;
  hidden(false);
  expect((await screen.findByLabelText<HTMLInputElement>('Login')).value).toBe('');
  expect(calls.map(({ route }) => route)).toEqual([
    'GET /status',
    'GET /session',
    'GET /status',
    'GET /session',
  ]);
});

it('explains HTTPS when the browser drops the cookie', async () => {
  const calls = serve((name) => {
    if (name === 'GET /session') {
      return unverified();
    }
    if (name === 'POST /session') {
      return snapshot(admin);
    }
  });
  page();
  await screen.findByLabelText('Login');
  input('Login', 'north');
  input('Password', password);
  click('Sign in');
  await screen.findAllByText(/Enable cookies and use HTTPS/);
  expect(calls.some(({ route }) => route === 'GET /spaces')).toBe(false);
});

it('clears private data on a failed read and signs out with no preflight read', async () => {
  let failing = false;
  const calls = serve((name) => {
    if (name === 'GET /session' && failing) {
      return unavailable();
    }
    if (name === 'DELETE /session') {
      return ok();
    }
  });
  page();
  await screen.findByText('Actor ID');
  failing = true;
  click('Refresh');
  await screen.findAllByText(/Could not verify access/);
  expect(screen.queryByText(admin.actorId)).toBeNull();
  const prior = calls.length;
  click('Sign out');
  await screen.findByLabelText('Login');
  const signOutCalls = calls.slice(prior);
  expect(
    signOutCalls.map(({ route, locked, init }) => ({
      route,
      locked,
      request: header(init, 'X-Envalley-Request'),
    })),
  ).toEqual([{ route: 'DELETE /session', locked: true, request: '1' }]);
  expect(header(signOutCalls[0]?.init, 'X-CSRF-Token') === admin.csrfToken).toBe(true);
});

it('does not confirm a lost sign-out when the following read fails', async () => {
  let lost = false;
  const calls = serve((name) => {
    if (name === 'GET /session' && lost) {
      return unavailable();
    }
    if (name === 'DELETE /session') {
      lost = true;
      return Promise.reject(new Error('lost'));
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Sign out');
  await screen.findAllByText(/Could not confirm sign-out/);
  expect(button('Sign out')).toBeDefined();
  expect(screen.queryByText('Signed out.')).toBeNull();
  expect(calls.filter(({ route }) => route === 'DELETE /session')).toHaveLength(1);
});

it('keeps a password change uncertain after a lost response and a 401', async () => {
  let lost = false;
  const calls = serve((name) => {
    if (name === 'GET /session' && lost) {
      return unverified();
    }
    if (name === 'PUT /me/password') {
      lost = true;
      return Promise.reject(new Error('lost'));
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Account');
  await screen.findByLabelText('Current password');
  input('Current password', password);
  input('New password', password + '2');
  input('Confirm new password', password + '2');
  click('Change password');
  await screen.findAllByText(/password change could not be confirmed/);
  expect(button('Sign in')).toBeDefined();
  expect(calls.slice(-4).map((item) => item.route)).toEqual([
    'GET /session',
    'PUT /me/password',
    'GET /session',
    'GET /status',
  ]);
  const putBody = calls.find(({ route }) => route === 'PUT /me/password')?.init.body;
  expect(
    putBody === JSON.stringify({ currentPassword: password, newPassword: password + '2' }),
  ).toBe(true);
});
it('retains the password recovery instructions through a successful session read and a later 401', async () => {
  let lost = false;
  let expired = false;
  const calls = serve((route) => {
    if (route === 'PUT /me/password') {
      lost = true;
      return Promise.reject(new Error('lost'));
    }
    if (lost && route === 'GET /spaces') {
      expired = true;
      return unverified();
    }
    if (expired && route === 'GET /status') {
      return Response.json({ ...status, runId: '9'.repeat(32) });
    }
    if (expired && route === 'GET /session') {
      return unverified();
    }
  });
  const client = page();
  await screen.findByText('Actor ID');
  act(() =>
    client.changeCookie({
      kind: 'password',
      currentPassword: password,
      newPassword: password + '2',
    }),
  );
  await screen.findByLabelText('Login');
  await screen.findAllByText(
    /password change could not be confirmed.*try signing in with the new password/,
  );
  expect(screen.getByText('9'.repeat(32))).toBeDefined();
  expect(calls.slice(-5).map(({ route }) => route)).toEqual([
    'PUT /me/password',
    'GET /session',
    'GET /spaces',
    'GET /status',
    'GET /session',
  ]);
  expect(calls.filter(({ route }) => route.startsWith('PUT'))).toHaveLength(1);
});

it.each(['list', 'session', 'same session', 'different account'])(
  'preserves issuance recovery advice only for the original context after a 401 during verification, %s',
  async (step) => {
    let issuedToken = false;
    const calls = serve((route) => {
      if (route === 'POST /me/tokens') {
        issuedToken = true;
        return issued({ ...token, token: secret });
      }
      if (issuedToken && route === 'GET /me/tokens') {
        return step === 'session' ? Response.json({ items: [token] }) : unverified();
      }
      if (issuedToken && route === 'GET /session') {
        issuedToken = false;
        if (step === 'same session') {
          return snapshot(admin);
        }
        return step === 'different account' ? snapshot(colleague) : unverified();
      }
    });
    page();
    await screen.findByLabelText('Token name');
    input('Token name', token.name);
    click('Create token');
    if (step === 'different account') {
      await screen.findByText(colleague.actorId);
      expect(screen.queryAllByText(/result could not be verified/)).toHaveLength(0);
    } else {
      if (step === 'same session') {
        await screen.findByText(admin.actorId);
      } else {
        await screen.findByLabelText('Login');
      }
      await screen.findAllByText(/result could not be verified.*revoke any unwanted access/);
    }
    expectSecretHidden(secret);
    expect(screen.queryByRole('button', { name: 'Copy' })).toBeNull();
    expect(calls.filter(({ route }) => route.startsWith('POST'))).toHaveLength(1);
  },
);

it('keeps the cookie lock through unmount and lets the next window observe the completed logout', async () => {
  const delayed = Promise.withResolvers<Response>();
  const started = Promise.withResolvers<void>();
  let signedOut = false;
  const calls = serve((name) => {
    if (name === 'DELETE /session') {
      started.resolve();
      return delayed.promise;
    }
    if (name === 'GET /session' && signedOut) {
      return unverified();
    }
  });
  const first = open();
  await vi.waitFor(() => expect(first.snapshot().kind).toBe('dashboard'));
  first.changeCookie({ kind: 'logout' });
  await started.promise;
  stop.pop()?.();
  const next = open();
  await Promise.resolve();
  expect(calls.at(-1)?.route).toBe('DELETE /session');
  expect(calls.at(-1)?.init.signal?.aborted).toBe(false);
  signedOut = true;
  delayed.resolve(ok());
  await vi.waitFor(() => expect(next.snapshot().kind).toBe('guest'));
  expect(calls.at(-1)?.route).toBe('GET /session');
});

it('does not send a queued login across a generation change', async () => {
  let authenticated = false;
  const calls = serve((name) => {
    if (name === 'GET /session') {
      return authenticated ? snapshot(admin) : unverified();
    }
    if (name === 'POST /session') {
      authenticated = true;
      return snapshot(admin);
    }
  });
  const first = open();
  const second = open();
  await vi.waitFor(() =>
    expect([first.snapshot().kind, second.snapshot().kind]).toEqual(['guest', 'guest']),
  );
  first.changeCookie({ kind: 'login', login: 'north', password });
  second.changeCookie({ kind: 'login', login: 'south', password });
  await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
  expect(safeView(second.snapshot())).toMatchObject({ session: { login: 'north' } });
  expect(calls.filter(({ route }) => route === 'POST /session')).toHaveLength(1);
});

it('never changes a password after the same actor has a new session', async () => {
  let changed = false;
  const calls = serve((name) => {
    if (name === 'GET /session' && changed) {
      return snapshot({ ...admin, csrfToken: 'd'.repeat(43) });
    }
  });
  const client = open();
  await vi.waitFor(() => expect(client.snapshot().kind).toBe('dashboard'));
  changed = true;
  client.changeCookie({ kind: 'password', currentPassword: password, newPassword: password + '2' });
  await vi.waitFor(() =>
    expect(safeView(client.snapshot())).toMatchObject({
      kind: 'dashboard',
      notice: { tone: 'warning' },
    }),
  );
  expect(calls.some(({ route }) => route === 'PUT /me/password')).toBe(false);
});

it('ignores a stale storage event and rechecks the marker before copying a displayed secret', async () => {
  const copy = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
  Object.defineProperty(navigator, 'clipboard', { value: { writeText: copy }, configurable: true });
  let created = false;
  const calls = serve((name) => {
    if (name === 'POST /me/tokens') {
      created = true;
      return issued({ ...token, token: secret });
    }
    if (name === 'GET /me/tokens' && created) {
      return Response.json({ items: [token] });
    }
    if (name === 'GET /session' && localStorage.getItem(marker) === 'other') {
      return snapshot(colleague);
    }
  });
  page();
  await screen.findByText('Actor ID');
  input('Token name', token.name);
  click('Create token');
  await expectSecretVisible(secret);
  const grant = calls.find(({ route }) => route === 'POST /me/tokens');
  expect(grant?.init.body).toBe(
    JSON.stringify({ name: token.name, spaceId: personal.id, membershipId: personal.membershipId }),
  );
  expect(grant?.locked).toBe(false);
  expect(calls.at(-1)?.route).toBe('GET /spaces/' + personal.id + '/sites');
  expect(calls.slice(-3, -1).map(({ route, locked }) => [route, locked])).toEqual([
    ['GET /me/tokens', false],
    ['GET /session', true],
  ]);
  window.dispatchEvent(new StorageEvent('storage', { key: marker, newValue: 'stale' }));
  expect(document.querySelector('code.secret')?.textContent === secret).toBe(true);
  localStorage.setItem(marker, 'other');
  click('Copy');
  await screen.findByText(colleague.actorId);
  expect(copy.mock.calls.length).toBe(0);
  expectSecretHidden(secret);
  expect(screen.queryByRole('button', { name: 'Manage spaces' })).toBeNull();
});

it.each(['new generation', 'different selection', 'late failure'])(
  'ignores token issuance after %s',
  async (when) => {
    const pending = Promise.withResolvers<Response>();
    let other = false;
    const calls = serve((name) => {
      if (name === 'POST /me/tokens') {
        return pending.promise;
      }
      if (name === 'GET /session' && other) {
        return snapshot(colleague);
      }
    });
    page();
    await screen.findByText('Actor ID');
    input('Token name', token.name);
    click('Create token');
    if (when === 'different selection') {
      click('Research (shared)');
      await screen.findByText(team.id);
    } else {
      other = true;
      localStorage.setItem(marker, 'another-window');
    }
    await act(async () => {
      pending.resolve(
        when === 'late failure' ? unavailable() : issued({ ...token, token: secret }),
      );
      await pending.promise;
    });
    if (other) {
      await screen.findByText(colleague.actorId);
    }
    expectSecretHidden(secret);
    expect(screen.queryByRole('button', { name: 'Copy' })).toBeNull();
    expect(screen.queryAllByText(/could not be verified/)).toHaveLength(0);
    expect(calls.filter(({ route }) => route === 'POST /me/tokens')).toHaveLength(1);
  },
);

it.each(['removed', 'rejoined', 'read failure', 'session failure'])(
  'withholds an issued token after %s',
  async (when) => {
    let created = false;
    const calls = serve((name) => {
      if (name === 'POST /me/tokens') {
        created = true;
        return issued({ ...token, token: secret });
      }
      if (created) {
        if (name === 'GET /spaces/' + personal.id && when === 'rejoined') {
          return Response.json({ ...personal, membershipId: '5'.repeat(32) });
        }
        if (name === 'GET /session' && when === 'session failure') {
          return unavailable();
        }
        if (name === 'GET /me/tokens') {
          if (when === 'read failure') {
            return unavailable();
          }
          return Response.json({
            items: [when === 'removed' ? { ...token, id: 'b'.repeat(32) } : token],
          });
        }
      }
    });
    page();
    await screen.findByText('Actor ID');
    input('Token name', token.name);
    click('Create token');
    await screen.findByRole('alert');
    expectSecretHidden(secret);
    expect(screen.queryByRole('button', { name: 'Copy' })).toBeNull();
    expect(calls.filter(({ route }) => route === 'POST /me/tokens')).toHaveLength(1);
  },
);

it.each([true, false])(
  'reconciles an unacknowledged removal by exact ID, still active %s',
  async (active) => {
    let lost = false;
    const calls = serve((name) => {
      if (name === 'DELETE /me/tokens/' + token.id) {
        lost = true;
        return Promise.reject(new Error('lost'));
      }
      if (name === 'GET /me/tokens') {
        return Response.json({
          items: [!lost || active ? token : { ...token, id: 'b'.repeat(32) }],
        });
      }
    });
    page();
    const label = 'Revoke token Deploy in Personal (private)';
    await screen.findByRole('button', { name: label });
    click(label);
    await screen.findAllByText(active ? /still active/ : /no longer active/);
    expect(calls.filter(({ route }) => route.startsWith('DELETE'))).toHaveLength(1);
  },
);
it.each([
  { where: 'list', retry: false, active: false },
  { where: 'space', retry: false, active: true },
  { where: 'list', retry: true, active: true },
  { where: 'space', retry: true, active: false },
])(
  'checks a lost token DELETE when the space disappears at $where, retry $retry',
  async ({ where, retry, active }) => {
    const grant = { ...token, spaceId: shared.id };
    const removal = 'DELETE /me/tokens/' + grant.id;
    let lost = false;
    let unavailableOnce = retry;
    let missing = where === 'list';
    const calls = serve((route) => {
      if (route === removal) {
        lost = true;
        return Promise.reject(new Error('lost'));
      }
      if (lost && route === 'GET /spaces') {
        if (unavailableOnce) {
          unavailableOnce = false;
          return unavailable();
        }
        if (missing) {
          return Response.json({ items: [personal] });
        }
      }
      if (lost && route === 'GET /spaces/' + shared.id) {
        missing = true;
        return Response.json({ error: 'not_found' }, { status: 404 });
      }
      if (route === 'GET /me/tokens') {
        return Response.json({
          items: [lost && !active ? { ...grant, id: '9'.repeat(32) } : grant],
        });
      }
    });
    page();
    await screen.findByText('Actor ID');
    click('Research (shared)');
    const label = 'Revoke token Deploy in Research (shared)';
    await screen.findByRole('button', { name: label });
    click(label);
    if (retry) {
      await screen.findByRole('button', { name: 'Retry' });
      click('Retry');
    }
    await screen.findByText(/no longer have access to that space/, { selector: 'p' });
    await screen.findAllByText(
      active ? /That access is still active/ : /That access is no longer active/,
    );
    expect(screen.queryByLabelText('Token name')).toBeNull();
    expect(calls.at(-1)?.route).toBe('GET /me/tokens');
    expect(
      calls.filter(({ route }) => route.startsWith('DELETE')).map(({ route }) => route),
    ).toEqual([removal]);
  },
);

it('keeps the original membership ID when reselecting a team during verification', async () => {
  const started = Promise.withResolvers<void>();
  const checkMembers = Promise.withResolvers<Response>();
  const removal = 'DELETE ' + managed + '/members/' + '3'.repeat(32);
  let lost = false;
  const calls = serve((route) => {
    if (route === removal) {
      lost = true;
      return Promise.reject(new Error('lost'));
    }
    if (lost && route === 'GET ' + managed + '/access') {
      started.resolve();
      return checkMembers.promise;
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Manage spaces');
  const label = 'Remove south from Research';
  await screen.findByRole('button', { name: label });
  click(label);
  await started.promise;
  const pending = calls.at(-1);
  click('Research');
  click('Manage spaces');
  expect(pending?.init.signal?.aborted).toBe(false);
  checkMembers.resolve(
    Response.json({
      ...access,
      revision: 6,
      members: access.members.map((member) =>
        member.login === 'south' ? { ...member, membershipId: '9'.repeat(32) } : member,
      ),
    }),
  );
  await screen.findAllByText(/That access is no longer active/);
  expect(button(label)).toBeDefined();
  expect(calls.filter(({ route }) => route === 'GET ' + managed + '/access')).toHaveLength(2);
  expect(calls.filter(({ route }) => route.startsWith('DELETE')).map(({ route }) => route)).toEqual(
    [removal],
  );
});

it.each(['Account', 'Personal (private)'])(
  'does not interrupt a pending change on a second click on %s',
  async (selection) => {
    const reply = Promise.withResolvers<Response>();
    const calls = serve((route) => {
      if (route === 'GET /me/tokens') {
        return Response.json({ items: [token] });
      }
      if (route === 'DELETE /me/tokens/' + token.id) {
        return reply.promise;
      }
    });
    page();
    await screen.findByText('Actor ID');
    if (selection === 'Account') {
      click(selection);
      await screen.findByLabelText('SSH public key');
    }
    click('Revoke token Deploy in Personal (private)');
    const pending = calls.at(-1);
    click(selection);
    expect(pending?.init.signal?.aborted).toBe(false);
    reply.reject(new Error('lost'));
    await screen.findAllByText(/That access is still active/);
    expect(calls.filter(({ route }) => route.startsWith('DELETE'))).toHaveLength(1);
  },
);

it.each([true, false])(
  'confirms a successful DELETE even when the next list requires Retry, %s',
  async (failure) => {
    let removed = false;
    let fail = failure;
    const calls = serve((route) => {
      if (route === 'GET /me/tokens') {
        if (removed && fail) {
          return unavailable();
        }
        return Response.json({ items: removed ? [] : [token] });
      }
      if (route === 'DELETE /me/tokens/' + token.id) {
        removed = true;
        return ok();
      }
    });
    page();
    await screen.findByText('Actor ID');
    click('Revoke token Deploy in Personal (private)');
    if (failure) {
      await screen.findAllByText(/Access removed. Could not refresh the list/);
      expect(screen.queryByText(/change could not be confirmed/)).toBeNull();
      fail = false;
      click('Retry');
    }
    await screen.findAllByText('Access removed.');
    expect(
      screen.queryByRole('button', { name: 'Revoke token Deploy in Personal (private)' }),
    ).toBeNull();
    expect(calls.filter(({ route }) => route.startsWith('DELETE'))).toHaveLength(1);
  },
);

it.each(['201', '400'] as const)(
  'clears an invitation immediately and never applies a late %s response to a replacement link',
  async (lateOutcome) => {
    const replacement = 'y'.repeat(43);
    const pending = Promise.withResolvers<Response>();
    let posts = 0;
    const calls = serve((name) => {
      if (name === 'GET /session') {
        return unverified();
      }
      if (name === 'POST /invitations/accept') {
        posts += 1;
        return posts === 1
          ? pending.promise
          : issued({ actorId: colleague.actorId, login: colleague.login, spaceId: team.id });
      }
    });
    history.replaceState(null, '', '/#invite=' + secret);
    const client = page();
    expect(location.hash === '').toBe(true);
    await screen.findByLabelText('New password');
    input('New password', password);
    input('Confirm new password', password + 'x');
    click('Accept invitation');
    expect(screen.getAllByText('The passwords do not match.').length).toBeGreaterThan(0);
    expect(calls.some(({ route }) => route.startsWith('POST'))).toBe(false);
    input('Confirm new password', password);
    click('Accept invitation');
    await vi.waitFor(() => expect(calls.at(-1)?.route).toBe('POST /invitations/accept'));
    expect(header(calls.at(-1)?.init, 'X-Envalley-Request')).toBe('1');
    history.replaceState(null, '', '/#invite=' + replacement);
    act(() => client.openInvitation(takeInvitation()));
    expect(location.hash === '').toBe(true);
    await screen.findByLabelText('New password');
    await act(async () => {
      pending.resolve(
        lateOutcome === '400'
          ? Response.json({ error: 'invalid_request' }, { status: 400 })
          : issued({ actorId: colleague.actorId, login: colleague.login, spaceId: team.id }),
      );
      await pending.promise;
    });
    expect(screen.getByLabelText<HTMLInputElement>('New password').value === '').toBe(true);
    expect(screen.queryByText(/Account created/)).toBeNull();
    expect(screen.queryByText(/Choose a different password/)).toBeNull();
    expect(calls.filter(({ route }) => route.startsWith('POST'))).toHaveLength(1);
    if (lateOutcome === '400') {
      input('New password', password);
      input('Confirm new password', password);
      click('Accept invitation');
      await screen.findAllByText(/Account created for south/);
      const acceptPosts = calls.filter(({ route }) => route === 'POST /invitations/accept');
      expect(acceptPosts).toHaveLength(2);
      const rawBody = acceptPosts[1]?.init?.body;
      const secondBody = JSON.parse(typeof rawBody === 'string' ? rawBody : '{}') as {
        token?: string;
      };
      expect(secondBody.token === replacement).toBe(true);
    }
  },
);

it('does not apply an invitation to the current session', async () => {
  const calls = serve();
  const client = page();
  await screen.findByText('Actor ID');
  act(() => client.openInvitation(secret));
  await screen.findAllByText(/Sign out and open the invitation link again/);
  expect(calls.some(({ route }) => route.startsWith('POST'))).toBe(false);
});

it('sends the displayed revision, verifies invitation identity and hides the link on selection', async () => {
  const inviteUrl = location.origin + '/#invite=' + secret;
  const invitation = {
    id: '9'.repeat(32),
    login: 'west',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  let created = false;
  const calls = serve((name) => {
    if (name === 'POST ' + managed + '/invitations') {
      created = true;
      return issued({ ...invitation, inviteUrl });
    }
    if (created && name === 'GET ' + managed + '/access') {
      return Response.json({ ...access, revision: 5, invitations: [invitation] });
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Manage spaces');
  await screen.findByLabelText('Member login');
  input('Member login', 'west');
  click('Invite new');
  await expectSecretVisible(inviteUrl);
  const post = calls.find(({ route }) => route === 'POST ' + managed + '/invitations');
  expect(post?.init.body).toBe(JSON.stringify({ login: 'west', revision: 4 }));
  expect(button('Cancel invitation for west')).toBeDefined();
  fireEvent.click(
    within(screen.getByRole('navigation', { name: 'Your spaces' })).getByRole('button', {
      name: team.name + ' (shared)',
    }),
  );
  expectSecretHidden(inviteUrl);
  await screen.findByText(team.id);
});

it('discards an automation secret when the actor changes even if the token ID stays the same', async () => {
  const calls = serve((name) => {
    if (name === 'POST ' + managed + '/automations') {
      return issued({ ...access.automations[0], actorId: 'd'.repeat(32), token: secret });
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Manage spaces');
  await screen.findByLabelText('Automation name');
  input('Automation name', 'Build');
  click('Create automation');
  await screen.findAllByText(/No secret was shown/);
  expectSecretHidden(secret);
  expect(calls.filter(({ route }) => route.startsWith('POST'))).toHaveLength(1);
});

it.each(['account_exists', 'login_reserved', 'stale_access'])(
  'refreshes membership without replaying %s',
  async (code) => {
    const calls = serve((name) => {
      if (name === 'POST ' + managed + '/invitations') {
        return Response.json({ error: code }, { status: 409 });
      }
    });
    page();
    await screen.findByText('Actor ID');
    click('Manage spaces');
    await screen.findByLabelText('Member login');
    input('Member login', 'west');
    click('Invite new');
    await screen.findByRole('alert');
    await screen.findAllByText(
      code === 'account_exists'
        ? /Use Add existing/
        : code === 'login_reserved'
          ? /reserved/
          : /Access changed/,
    );
    expect(calls.filter(({ route }) => route.startsWith('POST'))).toHaveLength(1);
    expect(calls.filter(({ route }) => route === 'GET ' + managed + '/access')).toHaveLength(2);
  },
);
it.each([
  'Web Locks',
  'Web Locks SecurityError',
  'site storage',
  'site storage existing marker',
  'site storage getItem',
] as const)('blocks access when %s is unavailable', async (feature) => {
  const label = feature.startsWith('Web Locks') ? 'Web Locks' : 'site storage';
  const locks = navigator.locks;
  for (const scenario of ['plain', 'invited', 'hashchange', 'background-invited'] as const) {
    cleanup();
    localStorage.clear();
    Object.defineProperty(navigator, 'locks', { value: locks, configurable: true });
    const hidden = visibilityChange();
    const calls = serve();
    const getItemSpy = vi.spyOn(Storage.prototype, 'getItem');
    if (feature === 'site storage existing marker') {
      localStorage.setItem(marker, 'existing-generation');
    }
    if (feature === 'Web Locks') {
      Reflect.deleteProperty(navigator, 'locks');
    } else if (feature === 'Web Locks SecurityError') {
      Object.defineProperty(navigator, 'locks', {
        configurable: true,
        value: {
          request: () => Promise.reject(new DOMException('Denied', 'SecurityError')),
        },
      });
    } else if (feature === 'site storage' || feature === 'site storage existing marker') {
      vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
        throw new DOMException('Denied');
      });
    } else {
      getItemSpy.mockImplementation(() => {
        throw new DOMException('Denied');
      });
    }
    if (scenario === 'background-invited') {
      hidden(true);
    }
    if (scenario === 'invited' || scenario === 'background-invited') {
      history.replaceState(null, '', '/#invite=' + secret);
    }
    const client = page();
    await vi.waitFor(() => expect(calls.map(({ route }) => route)).toEqual(['GET /status']));
    if (scenario === 'background-invited') {
      if (feature === 'Web Locks' || feature === 'site storage getItem') {
        await screen.findAllByText(/open the invitation link again/);
      } else {
        // Wait until Client.connect() runs recheck() while hidden (3rd getItem: ClientApp + connect + recheck).
        await vi.waitFor(() =>
          expect(
            getItemSpy.mock.calls.filter(([key]) => key === marker).length,
          ).toBeGreaterThanOrEqual(3),
        );
      }
      hidden(false);
    }
    await screen.findAllByText(new RegExp(label));
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
    if (scenario === 'plain') {
      expect(screen.queryByText(/open the invitation link again/)).toBeNull();
    } else if (scenario === 'hashchange') {
      expect(screen.queryByText(/open the invitation link again/)).toBeNull();
      const unwatch = watchInvitations(client);
      history.replaceState(null, '', '/#invite=' + secret);
      act(() => {
        window.dispatchEvent(new HashChangeEvent('hashchange'));
      });
      unwatch();
      await screen.findAllByText(/open the invitation link again/);
    } else {
      await screen.findAllByText(/open the invitation link again/);
    }
    const beforeHide = safeView(client.snapshot());
    hidden(true);
    hidden(false);
    expect(safeView(client.snapshot())).toEqual(beforeHide);
    expect(calls.map(({ route }) => route)).toEqual(['GET /status']);
    expect(screen.queryByText(admin.actorId)).toBeNull();
    vi.restoreAllMocks();
  }
  Object.defineProperty(navigator, 'locks', { value: locks, configurable: true });
});

it('cancels the previous space read and never replaces an account with its late result', async () => {
  const pending = Promise.withResolvers<Response>();
  const started = Promise.withResolvers<void>();
  const calls = serve((name) => {
    if (name === 'GET /spaces/' + team.id) {
      started.resolve();
      return pending.promise;
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Research (shared)');
  await started.promise;
  click('Account');
  await screen.findByLabelText('SSH public key');
  expect(calls.find(({ route }) => route === 'GET /spaces/' + team.id)?.init.signal?.aborted).toBe(
    true,
  );
  await act(async () => {
    pending.resolve(Response.json(shared));
    await pending.promise;
  });
  expect(screen.getByLabelText('SSH public key')).toBeDefined();
  expect(screen.queryByText(team.id)).toBeNull();
});

it.each([
  { missing: 'list', moved: false },
  { missing: 'direct', moved: false },
  { missing: 'direct', moved: true },
  { missing: 'readmitted', moved: false },
])(
  'announces a disappearing space on $missing read and preserves user focus, moved $moved',
  async ({ missing, moved }) => {
    const user = userEvent.setup();
    const delayed = Promise.withResolvers<Response>();
    let navigating = false;
    let removed = false;
    serve((name) => {
      if (name === 'GET /spaces' && navigating && missing === 'list') {
        return delayed.promise;
      }
      if (name === 'GET /spaces/' + team.id) {
        removed = true;
        return delayed.promise;
      }
      if (name === 'GET /spaces' && removed) {
        return Response.json({
          items:
            missing === 'readmitted'
              ? [personal, { ...shared, membershipId: '9'.repeat(32) }]
              : [personal],
        });
      }
    });
    page();
    await screen.findByText('Actor ID');
    const select = button('Research (shared)');
    const live = document.querySelector<HTMLElement>('.unica-visually-hidden[role="status"]');
    expect(live).not.toBeNull();
    select.focus();
    navigating = true;
    await user.keyboard('{Enter}');
    expect(document.activeElement).toBe(select);
    if (moved) {
      button('Account').focus();
    }
    delayed.resolve(
      missing === 'list'
        ? Response.json({ items: [personal] })
        : Response.json({ error: 'not_found' }, { status: 404 }),
    );
    const expectedText =
      missing === 'readmitted'
        ? /Your access to that space changed\. Select it again/
        : /no longer have access/;
    const announcement = (
      await screen.findByText(expectedText, { selector: 'p' })
    ).closest<HTMLElement>('div[tabindex="-1"]');
    expect(announcement).not.toBeNull();
    const matchingStatuses = screen
      .queryAllByRole('status')
      .filter((node) => expectedText.test(node.textContent));
    expect(matchingStatuses).toEqual([live]);
    expect(document.activeElement).toBe(
      moved ? button('Account') : missing === 'readmitted' ? select : announcement,
    );
    if (missing === 'readmitted') {
      expect(screen.getByRole('button', { name: team.name + ' (shared)' })).toBeDefined();
      const hidden = visibilityChange();
      let reopened = false;
      serve((name) => {
        if (name === 'GET /spaces') {
          return Response.json({
            items: [personal, { ...shared, membershipId: '9'.repeat(32) }],
          });
        }
        if (name === 'GET /spaces/' + team.id) {
          reopened = true;
          return Response.json({ ...shared, membershipId: '9'.repeat(32) });
        }
      });
      hidden(true);
      hidden(false);
      const returnedNotice = (
        await screen.findByText(/Your access to that space changed\. Select it again/, {
          selector: 'p',
        })
      ).closest<HTMLElement>('div[tabindex="-1"]');
      expect(returnedNotice).not.toBeNull();
      expect(document.activeElement).toBe(returnedNotice);
      expect(reopened).toBe(false);
      expect(screen.queryByLabelText('Token name')).toBeNull();
      click(team.name + ' (shared)');
      await screen.findByLabelText('Token name');
      expect(reopened).toBe(true);
    } else {
      expect(screen.queryByRole('button', { name: team.name + ' (shared)' })).toBeNull();
      expect(screen.queryByLabelText('Token name')).toBeNull();
    }
  },
);

it('replaces a stale session without replaying the rejected change', async () => {
  let stale = false;
  const calls = serve((name) => {
    if (name === 'POST /me/tokens') {
      stale = true;
      return Response.json({ error: 'stale_session' }, { status: 403 });
    }
    if (name === 'GET /session' && stale) {
      return snapshot(colleague);
    }
  });
  page();
  await screen.findByText('Actor ID');
  input('Token name', token.name);
  click('Create token');
  await screen.findByText(colleague.actorId);
  expect(calls.filter(({ route }) => route === 'POST /me/tokens')).toHaveLength(1);
  expect(screen.queryByText(admin.actorId)).toBeNull();
  expect(screen.getByLabelText<HTMLInputElement>('Token name').value).toBe('');
});

it('loads a fresh snapshot after returning from the page cache', async () => {
  let returned = false;
  serve((name) => {
    if (returned && name === 'GET /session') {
      return unverified();
    }
  });
  page();
  await screen.findByText('Actor ID');
  act(() => {
    window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
  });
  expect(screen.queryByText(admin.actorId)).toBeNull();
  returned = true;
  act(() => {
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
  });
  await screen.findByLabelText('Login');
});

it('uses the accepted login without automatically signing in', async () => {
  const calls = serve((name) => {
    if (name === 'GET /session') {
      return unverified();
    }
    if (name === 'POST /invitations/accept') {
      return issued({ login: colleague.login, actorId: colleague.actorId, spaceId: team.id });
    }
  });
  history.replaceState(null, '', '/#invite=' + secret);
  page();
  await screen.findByLabelText('New password');
  input('New password', password);
  input('Confirm new password', password);
  click('Accept invitation');
  expect((await screen.findByLabelText<HTMLInputElement>('Login')).value).toBe(colleague.login);
  expect(screen.getByLabelText<HTMLInputElement>('Password').value === '').toBe(true);
  expect(calls.some(({ route }) => route === 'POST /session')).toBe(false);
});
function visibilityChange() {
  const hidden = vi.spyOn(document, 'hidden', 'get');
  return (value: boolean) => {
    hidden.mockReturnValue(value);
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
  };
}

it('never offers an invitation again after leaving during acceptance, even if a late 201 arrives', async () => {
  const hidden = visibilityChange();
  const response = Promise.withResolvers<Response>();
  const calls = serve((name) => {
    if (name === 'GET /session') {
      return unverified();
    }
    if (name === 'POST /invitations/accept') {
      return response.promise;
    }
  });
  history.replaceState(null, '', '/#invite=' + secret);
  page();
  await screen.findByLabelText('New password');
  input('New password', password);
  input('Confirm new password', password);
  click('Accept invitation');
  await vi.waitFor(() => expect(calls.at(-1)?.route).toBe('POST /invitations/accept'));
  hidden(true);
  expect(calls.at(-1)?.init.signal?.aborted).toBe(true);
  hidden(false);
  await screen.findByLabelText('Login');
  await act(async () => {
    response.resolve(
      issued({ login: colleague.login, actorId: colleague.actorId, spaceId: team.id }),
    );
    await response.promise;
  });
  await screen.findAllByText(/Try signing in with your agreed login or ask your administrator/);
  expect(screen.queryByRole('button', { name: 'Accept invitation' })).toBeNull();
  expect(screen.getByLabelText<HTMLInputElement>('Login').value).toBe('');
  expect(calls.filter(({ route }) => route.startsWith('POST'))).toHaveLength(1);
});

it('discards an unsent invitation when another window signed in and out while hidden', async () => {
  const hidden = visibilityChange();
  localStorage.setItem(marker, 'first');
  const calls = serve((name) => (name === 'GET /session' ? unverified() : undefined));
  history.replaceState(null, '', '/#invite=' + secret);
  const client = page();
  await screen.findByLabelText('New password');
  input('New password', password);
  hidden(true);
  localStorage.setItem(marker, 'signed-in');
  localStorage.setItem(marker, 'signed-out');
  hidden(false);
  await screen.findByLabelText('Login');
  expect(screen.queryByRole('button', { name: 'Accept invitation' })).toBeNull();
  expect(calls.filter(({ route }) => route.startsWith('POST'))).toHaveLength(0);
  history.replaceState(null, '', '/#invite=' + secret);
  act(() => client.openInvitation(takeInvitation()));
  expect((await screen.findByLabelText<HTMLInputElement>('New password')).value === '').toBe(true);
});

it('warns about an interrupted password change after the next session check returns 401', async () => {
  const hidden = visibilityChange();
  const response = Promise.withResolvers<Response>();
  const started = Promise.withResolvers<void>();
  let sent = false;
  const calls = serve((name) => {
    if (name === 'GET /session' && sent) {
      return unverified();
    }
    if (name === 'PUT /me/password') {
      sent = true;
      started.resolve();
      return response.promise;
    }
  });
  const client = page();
  await screen.findByText('Actor ID');
  act(() =>
    client.changeCookie({
      kind: 'password',
      currentPassword: password,
      newPassword: password + '2',
    }),
  );
  await started.promise;
  hidden(true);
  response.reject(new Error('lost'));
  hidden(false);
  await screen.findAllByText(
    /password change could not be confirmed.*try signing in with the new password/,
  );
  expect(button('Sign in')).toBeDefined();
  expect(screen.queryByText(/Password changed/)).toBeNull();
  expect(calls.filter(({ route }) => route.startsWith('PUT'))).toHaveLength(1);
});

it.each(['active', 'rejoined', 'new session'])(
  'retries a failed membership check after a lost DELETE, %s',
  async (state) => {
    const removal = 'DELETE ' + managed + '/members/' + '3'.repeat(32);
    let lost = false;
    let retry = false;
    const calls = serve((name) => {
      if (name === removal) {
        lost = true;
        return Promise.reject(new Error('lost'));
      }
      if (lost && name === 'GET ' + managed + '/access') {
        if (!retry) {
          return unavailable();
        }
        if (state === 'rejoined') {
          return Response.json({
            ...access,
            revision: 6,
            members: access.members.map((member) =>
              member.login === 'south' ? { ...member, membershipId: '9'.repeat(32) } : member,
            ),
          });
        }
      }
      if (retry && state === 'new session' && name === 'GET /session') {
        return snapshot({ ...admin, csrfToken: 'd'.repeat(43) });
      }
    });
    page();
    await screen.findByText('Actor ID');
    click('Manage spaces');
    const label = 'Remove south from Research';
    await screen.findByRole('button', { name: label });
    click(label);
    await screen.findByRole('button', { name: 'Retry' });
    retry = true;
    click('Retry');
    if (state === 'new session') {
      await screen.findByText('Actor ID');
      expect(screen.queryByText(/access is .*active/)).toBeNull();
      expect(screen.queryByRole('button', { name: label })).toBeNull();
    } else {
      await screen.findAllByText(
        state === 'active' ? /access is still active/ : /access is no longer active/,
      );
      expect(button(label)).toBeDefined();
    }
    expect(
      calls.filter(({ route }) => route.startsWith('DELETE')).map(({ route }) => route),
    ).toEqual([removal]);
  },
);

it('recovers the list after an issuance read failed, without recovering or replaying the secret', async () => {
  let created = false;
  let retry = false;
  const calls = serve((name) => {
    if (name === 'POST /me/tokens') {
      created = true;
      return issued({ ...token, token: secret });
    }
    if (name === 'GET /me/tokens' && created) {
      return retry ? Response.json({ items: [token] }) : unavailable();
    }
  });
  page();
  await screen.findByLabelText('Token name');
  input('Token name', token.name);
  click('Create token');
  await screen.findAllByText(/result could not be verified/);
  expectSecretHidden(secret);
  retry = true;
  click('Retry');
  await screen.findByText(token.name);
  await screen.findAllByText(/revoke any unwanted access/);
  expectSecretHidden(secret);
  expect(screen.queryByRole('button', { name: 'Copy' })).toBeNull();
  expect(calls.filter(({ route }) => route.startsWith('POST'))).toHaveLength(1);
});
it('distinguishes Personal and a shared space of the same name when revoking like-named tokens', async () => {
  const other = { ...shared, name: personal.name };
  const sharedToken = { ...token, spaceId: other.id, id: '9'.repeat(32) };
  let revoked = false;
  const calls = serve((name) => {
    if (name === 'GET /spaces') {
      return Response.json({ items: [personal, other] });
    }
    if (name === 'GET /me/tokens') {
      return Response.json({ items: revoked ? [token] : [token, sharedToken] });
    }
    if (name === 'DELETE /me/tokens/' + sharedToken.id) {
      revoked = true;
      return ok();
    }
  });
  page();
  await screen.findByText('Actor ID');
  const choices = within(screen.getByRole('navigation', { name: 'Your spaces' }));
  expect(choices.getByRole('button', { name: 'Personal (private)' })).toBeDefined();
  expect(choices.getByRole('button', { name: 'Personal (shared)' })).toBeDefined();
  click('Account');
  await screen.findByLabelText('SSH public key');
  const label = 'Revoke token Deploy in Personal ';
  expect(button(label + '(private)').closest('li')?.textContent).toContain('Personal (private)');
  expect(button(label + '(shared)').closest('li')?.textContent).toContain('Personal (shared)');
  click(label + '(shared)');
  await vi.waitFor(() =>
    expect(screen.queryByRole('button', { name: label + '(shared)' })).toBeNull(),
  );
  expect(button(label + '(private)')).toBeDefined();
  expect(calls.filter(({ route }) => route.startsWith('DELETE')).map(({ route }) => route)).toEqual(
    ['DELETE /me/tokens/' + sharedToken.id],
  );
});

it('keeps focus on the team chooser and clears previous controls while the next team loads', async () => {
  const user = userEvent.setup();
  const next = { ...team, name: 'North team', id: '9'.repeat(32) };
  const delayed = Promise.withResolvers<Response>();
  serve((name) => {
    if (name === 'GET /admin/spaces') {
      return Response.json({ items: [team, next] });
    }
    if (name === 'GET /admin/spaces/' + next.id + '/access') {
      return delayed.promise;
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Manage spaces');
  await screen.findByLabelText('Member login');
  const live = document.querySelector<HTMLElement>('span.unica-visually-hidden[role="status"]');
  expect(live).not.toBeNull();
  const select = button(next.name);
  select.focus();
  await user.keyboard('{Enter}');
  expect(screen.getByText('Loading members…', { selector: 'p' })).toBeDefined();
  expect(
    screen.queryAllByRole('status').filter((node) => node.textContent.includes('Loading members')),
  ).toEqual([live]);
  expect(document.activeElement).toBe(select);
  expect(screen.queryByLabelText('Member login')).toBeNull();
  expect(screen.queryByRole('button', { name: 'Remove south from Research' })).toBeNull();
  delayed.resolve(Response.json({ ...access, members: [] }));
  await screen.findByText('This space has no members.');
  expect(document.activeElement).toBe(select);
  expect(select.getAttribute('aria-current')).toBe('true');
});

it.each(['Space', 'Automation', 'Token'])(
  'keeps invalid %s names for editing and counts Unicode characters after trimming',
  async (kind) => {
    const calls = serve((route) =>
      route.startsWith('POST') ? Response.json({ error: 'conflict' }, { status: 409 }) : undefined,
    );
    page();
    await screen.findByText('Actor ID');
    if (kind !== 'Token') {
      click('Manage spaces');
    }
    const label = kind + ' name';
    const submit = 'Create ' + kind.toLowerCase();
    const field = await screen.findByLabelText<HTMLInputElement>(label);
    const valid = '🍃'.repeat(80);
    for (const invalid of ['\u2000 \u0085', 'bad\u0007name', valid + 'n']) {
      input(label, invalid);
      click(submit);
      expect(screen.getAllByText(/Use 1–80 characters/).length).toBeGreaterThan(0);
      expect(field.value).toBe(invalid);
      expect(document.activeElement).toBe(field);
    }
    expect(calls.filter(({ route }) => route.startsWith('POST'))).toHaveLength(0);
    input(label, '\u2000' + valid + '\u0085');
    click(submit);
    await screen.findAllByText(/already in use/);
    const posts = calls.filter(({ route }) => route.startsWith('POST'));
    expect(posts).toHaveLength(1);
    expect(posts[0]?.init.body).toContain(JSON.stringify(valid));
  },
);
it('coordinates an old window with a new one after replacing the store at this origin', async () => {
  const replacement = { storeId: '0'.repeat(32), runId: '1'.repeat(32) };
  let replaced = false;
  let signedOut = false;
  let created = false;
  const calls = serve((name) => {
    if (name === 'GET /status' && replaced) {
      return Response.json(replacement);
    }
    if (name === 'GET /session' && replaced) {
      return signedOut ? unverified() : snapshot({ ...colleague, storeId: replacement.storeId });
    }
    if (name === 'POST /me/tokens') {
      created = true;
      return issued({ ...token, token: secret });
    }
    if (name === 'GET /me/tokens' && created) {
      return Response.json({ items: [token] });
    }
    if (name === 'DELETE /session') {
      signedOut = true;
      return ok();
    }
  });
  const first = page();
  await screen.findByText(admin.actorId);
  replaced = true;
  click('Refresh');
  await screen.findByText(colleague.actorId);
  expect(screen.getByText(replacement.storeId)).toBeDefined();
  expect(screen.getByText(replacement.runId)).toBeDefined();
  expect(screen.queryByText(status.storeId)).toBeNull();
  expect(screen.queryByText(status.runId)).toBeNull();
  input('Token name', token.name);
  click('Create token');
  await expectSecretVisible(secret);
  const oldMarker = localStorage.getItem(marker);
  const second = page();
  await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
  expect(screen.getAllByText(replacement.storeId)).toHaveLength(2);
  act(() => second.changeCookie({ kind: 'logout' }));
  await screen.findByLabelText('Login');
  expect(localStorage.length).toBe(1);
  expect(localStorage.getItem(marker)).not.toBe(oldMarker);
  act(() => {
    window.dispatchEvent(new StorageEvent('storage', { key: marker }));
  });
  expectSecretHidden(secret);
  await vi.waitFor(() => expect(first.snapshot().kind).toBe('guest'));
  act(() => first.change({ kind: 'token', name: 'Stale action' }));
  expect(calls.filter(({ route }) => route.startsWith('POST'))).toHaveLength(1);
});

const serverStart = Date.UTC(2030, 0, 1);

it.each([-60_000, 60_000])(
  'hides a token by the Hub deadline with a %i ms wall clock offset, including an early refresh',
  async (offset) => {
    vi.useFakeTimers();
    vi.setSystemTime(serverStart + offset);
    const start = performance.now();
    const expiresAt = new Date(serverStart + 5000).toISOString();
    const calls = serve((route) => {
      if (route === 'GET /session') {
        const elapsed = performance.now() - start;
        return elapsed >= 5000
          ? unverified()
          : snapshot({ ...admin, expiresAt }, new Date(serverStart + elapsed));
      }
      if (route === 'POST /me/tokens') {
        return issued({ ...token, token: secret });
      }
      if (route === 'GET /me/tokens') {
        return Response.json({ items: [token] });
      }
    });
    const client = open();
    await vi.advanceTimersByTimeAsync(0);
    client.change({ kind: 'token', name: token.name });
    await vi.advanceTimersByTimeAsync(0);
    const view = client.snapshot();
    expect(view.kind === 'dashboard' && view.secret?.value === secret).toBe(true);
    await vi.advanceTimersByTimeAsync(4000);
    expect(client.snapshot().kind).toBe('waiting');
    expect(calls.filter(({ route }) => route === 'GET /session')).toHaveLength(3);
    await vi.advanceTimersByTimeAsync(1000);
    expect(client.snapshot().kind).toBe('guest');
    expect(calls.filter(({ route }) => route === 'GET /session')).toHaveLength(4);
  },
);

it.each(['session', 'invitation'])(
  'checks the %s deadline once more before copying a link when the timer has not run yet',
  async (expires) => {
    const copy = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: copy },
      configurable: true,
    });
    vi.useFakeTimers();
    vi.setSystemTime(serverStart - 60_000);
    const liveUntil = (kind: string) =>
      new Date(serverStart + (kind === expires ? 5000 : 600_000)).toISOString();
    const invitation = { id: '9'.repeat(32), login: 'west', expiresAt: liveUntil('invitation') };
    const inviteUrl = location.origin + '/#invite=' + secret;
    serve((route) => {
      if (route === 'GET /session') {
        return snapshot({ ...admin, expiresAt: liveUntil('session') }, new Date(serverStart));
      }
      if (route === 'POST ' + managed + '/invitations') {
        return issued({ ...invitation, inviteUrl });
      }
      if (route === 'GET ' + managed + '/access') {
        return Response.json({ ...access, invitations: [invitation] });
      }
    });
    const client = open();
    await vi.advanceTimersByTimeAsync(0);
    client.navigate({ kind: 'manage' });
    await vi.advanceTimersByTimeAsync(0);
    client.change({ kind: 'invitation', login: invitation.login });
    await vi.advanceTimersByTimeAsync(0);
    const view = client.snapshot();
    if (view.kind !== 'dashboard' || !view.secret) {
      throw new Error('Expected a verified invitation');
    }
    expect(view.secret.value === inviteUrl).toBe(true);
    vi.setSystemTime(serverStart - 60_000 + 5000);
    await expect(client.copy(view.secret)).rejects.toThrow(/expired/);
    expect(copy.mock.calls.length).toBe(0);
    const after = client.snapshot();
    expect(after.kind).toBe(expires === 'session' ? 'waiting' : 'dashboard');
    if (after.kind === 'dashboard') {
      expect(after.secret === null).toBe(true);
    }
  },
);

it('fails closed when the session response has no usable Date', async () => {
  const calls = serve((route) => (route === 'GET /session' ? Response.json(admin) : undefined));
  page();
  await screen.findByRole('button', { name: 'Retry' });
  expect(screen.queryByText('Actor ID')).toBeNull();
  expect(calls.map(({ route }) => route)).toEqual(['GET /status', 'GET /session']);
});
it('limits automatic reads if the Hub keeps reporting a session in its last second', async () => {
  vi.useFakeTimers();
  const ending = { ...admin, expiresAt: new Date(serverStart + 900).toISOString() };
  const calls = serve((route) =>
    route === 'GET /session' ? snapshot(ending, new Date(serverStart)) : undefined,
  );
  const client = open();
  await vi.advanceTimersByTimeAsync(0);
  expect(client.snapshot().kind).toBe('waiting');
  await vi.advanceTimersByTimeAsync(60_000);
  expect(safeView(client.snapshot())).toMatchObject({ kind: 'problem', retry: true });
  expect(calls.map(({ route }) => route)).toEqual(['GET /session', 'GET /status', 'GET /session']);
});

it('does not disclose a link whose time elapsed during final session verification', async () => {
  vi.useFakeTimers();
  const pending = Promise.withResolvers<Response>();
  const inviteUrl = location.origin + '/#invite=' + secret;
  const invitation = {
    id: '9'.repeat(32),
    login: 'west',
    expiresAt: new Date(serverStart + 5000).toISOString(),
  };
  const session = { ...admin, expiresAt: new Date(serverStart + 60_000).toISOString() };
  let created = false;
  const calls = serve((route) => {
    if (route === 'GET /session') {
      return created ? pending.promise : snapshot(session, new Date(serverStart));
    }
    if (route === 'POST ' + managed + '/invitations') {
      created = true;
      return issued({ ...invitation, inviteUrl });
    }
    if (route === 'GET ' + managed + '/access') {
      return Response.json({ ...access, invitations: [invitation] });
    }
  });
  const client = open();
  await vi.advanceTimersByTimeAsync(0);
  client.navigate({ kind: 'manage' });
  await vi.advanceTimersByTimeAsync(0);
  client.change({ kind: 'invitation', login: invitation.login });
  await vi.advanceTimersByTimeAsync(0);
  expect(calls.at(-1)?.route).toBe('GET /session');
  await vi.advanceTimersByTimeAsync(5100);
  pending.resolve(snapshot(session, new Date(serverStart)));
  await vi.advanceTimersByTimeAsync(0);
  expect(safeView(client.snapshot())).toMatchObject({
    kind: 'dashboard',
    hasSecret: false,
    notice: { text: 'This invitation has expired.' },
  });
});

it('does not carry a lost password result to a different account', async () => {
  let replaced = false;
  const calls = serve((route) => {
    if (route === 'PUT /me/password') {
      replaced = true;
      return Promise.reject(new Error('lost'));
    }
    if (route === 'GET /session' && replaced) {
      return snapshot(colleague);
    }
  });
  const client = open();
  await vi.waitFor(() => expect(client.snapshot().kind).toBe('dashboard'));
  client.changeCookie({ kind: 'password', currentPassword: password, newPassword: password + '2' });
  await vi.waitFor(() =>
    expect(safeView(client.snapshot())).toMatchObject({
      kind: 'dashboard',
      session: { actorId: colleague.actorId },
      notice: { text: 'Your session changed. Check the account before continuing.' },
    }),
  );
  expect(calls.filter(({ route }) => route.startsWith('PUT'))).toHaveLength(1);
});
it.each(['removed', 'read failed', 'moved focus'])(
  'returns keyboard focus to the removal result unless the user moved on, %s',
  async (outcome) => {
    const user = userEvent.setup();
    const response = Promise.withResolvers<Response>();
    let deleted = false;
    serve((route) => {
      if (route === 'GET /me/tokens') {
        return deleted && outcome === 'read failed'
          ? unavailable()
          : Response.json({ items: deleted ? [] : [token] });
      }
      if (route === 'DELETE /me/tokens/' + token.id) {
        deleted = true;
        return response.promise;
      }
    });
    page();
    await screen.findByText('Actor ID');
    const remove = button('Revoke token Deploy in Personal (private)');
    remove.focus();
    await user.keyboard('{Enter}');
    expect(deleted).toBe(true);
    if (outcome === 'moved focus') {
      button('Account').focus();
    }
    response.resolve(ok());
    await screen.findAllByText(/Access removed/);
    if (outcome === 'moved focus') {
      expect(document.activeElement).toBe(button('Account'));
    } else {
      expect(document.activeElement).not.toBe(document.body);
      expect(document.activeElement?.textContent).toContain('Access removed.');
      expect(document.activeElement?.getAttribute('tabindex')).toBe('-1');
    }
  },
);

it('disambiguates complete token labels only when names and spaces read alike', async () => {
  const qa = { ...shared, id: '9'.repeat(32), name: 'QA in Research' };
  const one = { ...token, name: 'Deploy in QA', spaceId: shared.id };
  const two = { ...token, id: '3'.repeat(32), spaceId: qa.id };
  let removed = false;
  const calls = serve((route) => {
    if (route === 'GET /spaces') {
      return Response.json({ items: [personal, shared, qa] });
    }
    if (route === 'GET /me/tokens') {
      return Response.json({ items: removed ? [one] : [one, two] });
    }
    if (route === 'DELETE /me/tokens/' + two.id) {
      removed = true;
      return ok();
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Account');
  await screen.findByLabelText('SSH public key');
  const label = 'Revoke token Deploy in QA in Research (shared)';
  expect(button(label + ' · ' + one.id).closest('li')?.textContent).toContain(one.id);
  expect(button(label + ' · ' + two.id).closest('li')?.textContent).toContain(two.id);
  click(label + ' · ' + two.id);
  await screen.findAllByText('Access removed.');
  expect(button(label)).toBeDefined();
  expect(calls.filter(({ route }) => route.startsWith('DELETE')).map(({ route }) => route)).toEqual(
    ['DELETE /me/tokens/' + two.id],
  );
});

it('distinguishes spaces, tokens and automations whose whitespace collapses in accessible names', async () => {
  const one = { ...team, name: 'Data Lab' };
  const two = { ...team, id: '9'.repeat(32), name: 'Data  Lab' };
  const secondSpace = { ...two, membershipId: '3'.repeat(32) };
  const automation = {
    name: 'Build tool',
    id: '2'.repeat(32),
    actorId: 'b'.repeat(32),
    spaceId: two.id,
    createdAt: token.createdAt,
  };
  const similar = {
    ...automation,
    name: 'Build  tool',
    id: '4'.repeat(32),
    actorId: 'c'.repeat(32),
  };
  const first = { ...token, spaceId: two.id, name: 'Deploy QA' };
  const second = { ...first, id: 'e'.repeat(32), name: 'Deploy  QA' };
  let revoked = false;
  const calls = serve((route) => {
    if (route === 'GET /spaces') {
      return Response.json({ items: [personal, { ...shared, name: one.name }, secondSpace] });
    }
    if (route === 'GET /spaces/' + two.id) {
      return Response.json(secondSpace);
    }
    if (route === 'GET /admin/spaces') {
      return Response.json({ items: [one, two] });
    }
    if (route === 'GET /admin/spaces/' + two.id + '/access') {
      return Response.json({
        ...access,
        automations: revoked ? [automation] : [automation, similar],
      });
    }
    if (route === 'GET /me/tokens') {
      return Response.json({ items: [first, second] });
    }
    if (route === 'DELETE /admin/spaces/' + two.id + '/automations/' + similar.actorId) {
      revoked = true;
      return ok();
    }
  });
  page();
  await screen.findByText('Actor ID');
  expect(button('Data Lab (shared) · ' + one.id)).toBeDefined();
  click('Data Lab (shared) · ' + two.id);
  await screen.findByText(two.id);
  const revokeToken = 'Revoke token Deploy QA in Data Lab (shared) · ' + two.id + ' · ';
  expect(button(revokeToken + first.id)).toBeDefined();
  expect(button(revokeToken + second.id)).toBeDefined();
  click('Manage spaces');
  await screen.findByLabelText('Member login');
  expect(button('Data Lab · ' + one.id)).toBeDefined();
  click('Data Lab · ' + two.id);
  await screen.findByText(similar.actorId);
  const revokeAutomation = 'Revoke automation Build tool in Data Lab · ' + two.id + ' · ';
  expect(button(revokeAutomation + automation.actorId)).toBeDefined();
  click(revokeAutomation + similar.actorId);
  await screen.findAllByText('Access removed.');
  expect(calls.filter(({ route }) => route.startsWith('DELETE')).map(({ route }) => route)).toEqual(
    ['DELETE /admin/spaces/' + two.id + '/automations/' + similar.actorId],
  );
});

it('distinguishes names that already include the ID of another team', async () => {
  const one = { ...team, name: 'Data Lab' };
  const two = { ...team, id: '9'.repeat(32), name: 'Data  Lab' };
  const three = { ...team, id: '7'.repeat(32), name: one.name + ' · ' + one.id };
  const four = { ...team, id: 'b'.repeat(32), name: three.name + ' · ' + three.id };
  const accessPath = '/admin/spaces/' + four.id + '/access';
  const calls = serve((route) => {
    if (route === 'GET /admin/spaces') {
      return Response.json({ items: [one, four, three, two] });
    }
    if (route === 'GET ' + accessPath) {
      return Response.json(access);
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Manage spaces');
  await screen.findByLabelText('Member login');
  const chooser = within(screen.getByRole('navigation', { name: 'Shared spaces' }));
  for (const item of [one, two, three, four]) {
    const name = item.name.replace(/ {2,}/g, ' ') + ' · ' + item.id;
    expect(chooser.getByRole('button', { name })).toBeDefined();
  }
  const target = four.name + ' · ' + four.id;
  click(target);
  await screen.findByRole('button', { name: 'Remove south from ' + target });
  expect(calls.at(-1)?.route).toBe('GET ' + accessPath);
  expect(button(target).getAttribute('aria-current')).toBe('true');
});

it('uses the navigation scope for like-named tokens in shared spaces with colliding labels', async () => {
  const one = { ...shared, name: 'Data Lab' };
  const two = { ...shared, id: '9'.repeat(32), membershipId: '4'.repeat(32), name: 'Data  Lab' };
  const first = { ...token, spaceId: one.id };
  const second = { ...token, id: 'e'.repeat(32), spaceId: two.id };
  let removed = false;
  const calls = serve((route) => {
    if (route === 'GET /spaces') {
      return Response.json({ items: [personal, one, two] });
    }
    if (route === 'GET /me/tokens') {
      return Response.json({ items: removed ? [first] : [first, second] });
    }
    if (route === 'DELETE /me/tokens/' + second.id) {
      removed = true;
      return ok();
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Account');
  await screen.findByLabelText('SSH public key');
  const prefix = 'Revoke token Deploy in Data Lab (shared) · ';
  for (const space of [one, two]) {
    const scope = space.name + ' (shared) · ' + space.id;
    expect(button('Data Lab (shared) · ' + space.id).textContent).toContain(scope);
    const entry = button(prefix + space.id).closest('li');
    expect(entry?.textContent).toContain(scope);
  }
  click(prefix + two.id);
  await screen.findAllByText('Access removed.');
  expect(button(prefix + one.id)).toBeDefined();
  expect(calls.filter(({ route }) => route.startsWith('DELETE')).map(({ route }) => route)).toEqual(
    ['DELETE /me/tokens/' + second.id],
  );
});

it('identifies an SSH key by its fingerprint and account scope', async () => {
  const key = {
    id: '9'.repeat(32),
    fingerprint: 'SHA256:' + 'x'.repeat(43),
    createdAt: token.createdAt,
  };
  let removed = false;
  const calls = serve((route) => {
    if (route === 'GET /me/ssh-keys') {
      return Response.json({ items: removed ? [] : [key] });
    }
    if (route === 'DELETE /me/ssh-keys/' + key.id) {
      removed = true;
      return ok();
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Account');
  await screen.findByText(/Keys belong to your account across all your spaces/);
  click('Remove key ' + key.fingerprint + ' from account ' + admin.login);
  await screen.findAllByText('Access removed.');
  expect(calls.filter(({ route }) => route.startsWith('DELETE')).map(({ route }) => route)).toEqual(
    ['DELETE /me/ssh-keys/' + key.id],
  );
});
it.each(['Add existing', 'Invite new', 'Sign in'])(
  'keeps pasted logins intact and rejects 65 characters before %s',
  async (action) => {
    const user = userEvent.setup();
    const signingIn = action === 'Sign in';
    const calls = serve((route) => {
      if (signingIn && route === 'GET /session') {
        return unverified();
      }
      if (route.startsWith('POST')) {
        return Response.json({ error: 'invalid_request' }, { status: 400 });
      }
    });
    page();
    if (!signingIn) {
      await screen.findByText('Actor ID');
      click('Manage spaces');
    }
    const label = signingIn ? 'Login' : 'Member login';
    const field = await screen.findByLabelText<HTMLInputElement>(label);
    if (signingIn) {
      input('Password', password);
    }
    const valid = 'n'.repeat(64);
    field.focus();
    await user.paste(valid + 'x');
    click(action);
    expect(field.value).toBe(valid + 'x');
    expect(screen.getAllByText(/Use 1–64 ASCII characters/).length).toBeGreaterThan(0);
    expect(calls.some(({ route }) => route.startsWith('POST'))).toBe(false);
    input(label, valid);
    click(action);
    await screen.findAllByText(/Check the values/);
    const body = calls.find(({ route }) => route.startsWith('POST'))?.init.body;
    expect(typeof body === 'string' && body.includes(JSON.stringify(valid))).toBe(true);
  },
);

it.each(['Password', 'Current password'])('explains the input limits for %s', async (label) => {
  const signingIn = label === 'Password';
  serve((route) => (signingIn && route === 'GET /session' ? unverified() : undefined));
  page();
  if (!signingIn) {
    await screen.findByText('Actor ID');
    click('Account');
  }
  const field = await screen.findByLabelText(label);
  const described = field.getAttribute('aria-describedby');
  const description = described ? document.getElementById(described)?.textContent : null;
  expect(description).toMatch(
    /15–256 Unicode scalar values after NFC normalization.*line breaks or null characters/,
  );
});

it('explains the invitation password rule without exposing the login and allows a corrected password', async () => {
  const login = 'agreed-login-for-invite';
  let rejected = false;
  const calls = serve((route) => {
    if (route === 'GET /session') {
      return unverified();
    }
    if (route === 'POST /invitations/accept') {
      if (!rejected) {
        rejected = true;
        return Response.json({ error: 'invalid_request' }, { status: 400 });
      }
      return issued({ actorId: colleague.actorId, login, spaceId: team.id });
    }
  });
  history.replaceState(null, '', '/#invite=' + secret);
  page();
  await screen.findByLabelText('New password');
  expect(screen.getByText(/must differ from your login/)).toBeDefined();
  input('New password', login);
  input('Confirm new password', login);
  click('Accept invitation');
  await screen.findAllByText(/Choose a different password.*agreed login/);
  expect(screen.queryByText(login)).toBeNull();
  expect(screen.getByLabelText<HTMLInputElement>('New password').value === '').toBe(true);
  input('New password', password);
  input('Confirm new password', password);
  click('Accept invitation');
  expect((await screen.findByLabelText<HTMLInputElement>('Login')).value).toBe(login);
  const attempts = calls.filter(({ route }) => route.startsWith('POST'));
  expect(attempts.length).toBe(2);
  expect(attempts[0]?.init.body === JSON.stringify({ token: secret, password: login })).toBe(true);
  expect(attempts[1]?.init.body === JSON.stringify({ token: secret, password })).toBe(true);
});

const replacementHub = { storeId: '0'.repeat(32), runId: '1'.repeat(32) };

it.each(['same context', 'new generation', 'new store'])(
  'keeps sign-out from a background login only in the same context, %s',
  async (context) => {
    const hidden = visibilityChange();
    const response = Promise.withResolvers<Response>();
    let posted = false;
    const calls = serve((route) => {
      if (route === 'GET /session') {
        return posted ? unavailable() : unverified();
      }
      if (route === 'POST /session') {
        posted = true;
        return response.promise;
      }
      if (posted && route === 'GET /status' && context === 'new store') {
        return Response.json(replacementHub);
      }
      if (route === 'DELETE /session') {
        return ok();
      }
    });
    const client = page();
    await screen.findByLabelText('Login');
    act(() => client.changeCookie({ kind: 'login', login: admin.login, password }));
    await vi.waitFor(() => expect(posted).toBe(true));
    hidden(true);
    expect(calls.at(-1)?.init.signal?.aborted).toBe(false);
    if (context === 'new generation') {
      localStorage.setItem(marker, 'another-window');
    }
    response.resolve(snapshot(admin));
    await navigator.locks.request(marker, {}, () => Promise.resolve());
    expect(client.snapshot().kind).toBe('waiting');
    hidden(false);
    await screen.findByRole('button', { name: 'Retry' });
    expect(screen.queryByText(admin.actorId)).toBeNull();
    expect(calls.some(({ route }) => route === 'GET /spaces')).toBe(false);
    if (context !== 'same context') {
      expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
      return;
    }
    const before = calls.length;
    click('Sign out');
    await screen.findByLabelText('Login');
    const signOutCalls = calls.slice(before);
    expect(
      signOutCalls.map(({ route, locked, init }) => ({
        route,
        locked,
        request: header(init, 'X-Envalley-Request'),
      })),
    ).toEqual([{ route: 'DELETE /session', locked: true, request: '1' }]);
    expect(header(signOutCalls[0]?.init, 'X-CSRF-Token') === admin.csrfToken).toBe(true);
  },
);

it.each(['POST /session', 'POST /invitations/accept'])(
  'binds %s to the displayed store and checks both IDs on a forbidden reply',
  async (post) => {
    let replaced = false;
    const calls = serve((route) => {
      if (route === 'GET /session') {
        return unverified();
      }
      if (route === post) {
        replaced = true;
        return Response.json({ error: 'forbidden' }, { status: 403 });
      }
      if (replaced && route === 'GET /status') {
        return Response.json(replacementHub);
      }
    });
    if (post === 'POST /invitations/accept') {
      history.replaceState(null, '', '/#invite=' + secret);
    }
    const client = page();
    if (post === 'POST /invitations/accept') {
      await screen.findByLabelText('New password');
      act(() => client.accept(password));
    } else {
      await screen.findByLabelText('Login');
      act(() => client.changeCookie({ kind: 'login', login: admin.login, password }));
    }
    await screen.findAllByText(/different Hub/);
    expect(screen.getByText(replacementHub.storeId)).toBeDefined();
    expect(screen.getByText(replacementHub.runId)).toBeDefined();
    expect(screen.getByLabelText<HTMLInputElement>('Login').value).toBe('');
    expect(screen.queryByRole('button', { name: 'Accept invitation' })).toBeNull();
    expect(
      calls
        .filter(({ route }) => route.startsWith('POST'))
        .map(({ route, locked, init }) => ({
          route,
          locked,
          request: header(init, 'X-Envalley-Request'),
          store: header(init, 'X-Envalley-Store'),
        })),
    ).toEqual([{ route: post, locked: true, request: '1', store: status.storeId }]);
    expect(calls.slice(-2).map(({ route }) => route)).toEqual(['GET /status', 'GET /session']);
  },
);

it('checks both Hub IDs when the session is missing before a password change', async () => {
  let replaced = false;
  const calls = serve((route) => {
    if (replaced && route === 'GET /session') {
      return unverified();
    }
    if (replaced && route === 'GET /status') {
      return Response.json(replacementHub);
    }
  });
  const client = page();
  await screen.findByText(admin.actorId);
  replaced = true;
  act(() =>
    client.changeCookie({
      kind: 'password',
      currentPassword: password,
      newPassword: password + '2',
    }),
  );
  await screen.findAllByText(/different Hub/);
  expect(screen.getByText(replacementHub.storeId)).toBeDefined();
  expect(screen.getByText(replacementHub.runId)).toBeDefined();
  expect(calls.some(({ route }) => route.startsWith('PUT'))).toBe(false);
});

it.each([false, true])(
  'checks for a restart when the login cookie is missing, background %s',
  async (background) => {
    const hidden = visibilityChange();
    const reply = Promise.withResolvers<Response>();
    let posted = false;
    const calls = serve((route) => {
      if (route === 'GET /session') {
        return unverified();
      }
      if (route === 'POST /session') {
        posted = true;
        return reply.promise;
      }
      if (posted && route === 'GET /status') {
        return Response.json({ ...status, runId: replacementHub.runId });
      }
    });
    const client = page();
    await screen.findByLabelText('Login');
    act(() => client.changeCookie({ kind: 'login', login: admin.login, password }));
    await vi.waitFor(() => expect(posted).toBe(true));
    if (background) {
      hidden(true);
    }
    reply.resolve(snapshot(admin));
    if (background) {
      hidden(false);
    }
    await screen.findAllByText(/Hub restarted/);
    expect(screen.getByText(replacementHub.runId)).toBeDefined();
    expect(screen.queryByText(/Enable cookies/)).toBeNull();
    expect(calls.filter(({ route }) => route.startsWith('POST'))).toHaveLength(1);
  },
);

it.each([false, true])(
  'retains a generic removal warning across a restart, retry %s',
  async (retry) => {
    let lost = false;
    const calls = serve((route) => {
      if (route === 'DELETE /me/tokens/' + token.id) {
        lost = true;
        return Promise.reject(new Error('lost'));
      }
      if (route === 'GET /me/tokens') {
        return lost ? (retry ? unavailable() : unverified()) : Response.json({ items: [token] });
      }
      if (lost && route === 'GET /session') {
        return unverified();
      }
      if (lost && route === 'GET /status') {
        return Response.json({ ...status, runId: replacementHub.runId });
      }
    });
    const client = page();
    await screen.findByText(admin.actorId);
    act(() => client.change({ kind: 'remove', resource: 'tokens', id: token.id }));
    if (retry) {
      await screen.findByRole('button', { name: 'Retry' });
      click('Retry');
    }
    await screen.findByLabelText('Login');
    await screen.findAllByText(/removal could not be confirmed.*after signing in/);
    expect(screen.getByText(replacementHub.runId)).toBeDefined();
    expect(document.body.textContent).not.toContain(token.id);
    expect(document.body.textContent).not.toContain(token.name);
    expect(calls.filter(({ route }) => route.startsWith('DELETE'))).toHaveLength(1);
  },
);

const sshKey = {
  id: '7'.repeat(32),
  fingerprint: 'SHA256:' + 's'.repeat(43),
  createdAt: token.createdAt,
};

it.each([
  { resource: 'tokens', active: true },
  { resource: 'tokens', active: false },
  { resource: 'ssh-keys', active: true },
  { resource: 'ssh-keys', active: false },
] as const)(
  'checks the exact $resource ID despite an unrelated account read failure, active $active',
  async ({ resource, active }) => {
    const target = resource === 'tokens' ? token : sshKey;
    const list = 'GET /me/' + resource;
    const removal = 'DELETE /me/' + resource + '/' + target.id;
    let lost = false;
    let retry = false;
    const calls = serve((route) => {
      if (route === removal) {
        lost = true;
        return Promise.reject(new Error('lost'));
      }
      if (route === list) {
        return Response.json({
          items: [lost && (!active || retry) ? { ...target, id: '9'.repeat(32) } : target],
        });
      }
      if (lost && !retry && (route === 'GET /me/tokens' || route === 'GET /me/ssh-keys')) {
        return unavailable();
      }
    });
    const client = page();
    await screen.findByText('Actor ID');
    click('Account');
    await screen.findByLabelText('SSH public key');
    const before = calls.length;
    act(() => client.change({ kind: 'remove', resource, id: target.id }));
    await screen.findByRole('button', { name: 'Retry' });
    const result = active ? /That access is still active/ : /That access is no longer active/;
    await screen.findAllByText(result);
    await screen.findAllByText(/Could not refresh the list/);
    expect(screen.queryByText(admin.actorId)).toBeNull();
    expect(calls.slice(before).filter(({ route }) => route === list)).toHaveLength(1);
    retry = true;
    click('Retry');
    await screen.findByLabelText('SSH public key');
    await screen.findAllByText(/That access is no longer active/);
    expect(screen.queryByText(/That access is still active/)).toBeNull();
    expect(screen.queryByText(/Could not refresh the list/)).toBeNull();
    expect(calls.filter(({ route }) => route.startsWith('DELETE'))).toHaveLength(1);
  },
);

it.each([401, 403])(
  'rechecks the session when keys fail with 503 and tokens with %i',
  async (code) => {
    let expired = false;
    const calls = serve((route) => {
      if (expired && route === 'GET /me/ssh-keys') {
        return unavailable();
      }
      if (expired && route === 'GET /me/tokens') {
        return code === 401
          ? unverified()
          : Response.json({ error: 'stale_session' }, { status: code });
      }
      if (expired && route === 'GET /session') {
        return unverified();
      }
    });
    page();
    await screen.findByText(admin.actorId);
    expired = true;
    click('Account');
    await screen.findByLabelText('Login');
    expect(calls.at(-1)?.route).toBe('GET /session');
    expect(screen.queryByText(admin.actorId)).toBeNull();
  },
);

it('reports a rejected password change separately from the failed session refresh', async () => {
  let rejected = false;
  const calls = serve((route) => {
    if (route === 'PUT /me/password') {
      rejected = true;
      return Response.json({ error: 'invalid_password' }, { status: 403 });
    }
    if (rejected && route === 'GET /session') {
      return unavailable();
    }
  });
  const client = page();
  await screen.findByText(admin.actorId);
  act(() =>
    client.changeCookie({
      kind: 'password',
      currentPassword: password,
      newPassword: password + '2',
    }),
  );
  await screen.findByRole('button', { name: 'Retry' });
  await screen.findAllByText(/current password is incorrect.*Could not verify access/);
  expect(screen.queryByText(/new password/)).toBeNull();
  expect(calls.filter(({ route }) => route.startsWith('PUT'))).toHaveLength(1);
});

it.each(['team', 'member', 'key'])(
  'retains a confirmed %s creation and selection when the list needs a retry',
  async (kind) => {
    const createdTeam = { ...team, id: '9'.repeat(32), name: 'New team' };
    const member = { membershipId: '5'.repeat(32), actorId: '6'.repeat(32), login: 'west' };
    let created = false;
    let retry = false;
    const calls = serve((route) => {
      if (route === 'POST /admin/spaces') {
        created = true;
        return issued(createdTeam);
      }
      if (route === 'POST ' + managed + '/members') {
        created = true;
        return issued(member);
      }
      if (route === 'POST /me/ssh-keys') {
        created = true;
        return issued(sshKey);
      }
      if (!created) {
        return;
      }
      if (kind === 'team' && route === 'GET /admin/spaces') {
        return retry ? Response.json({ items: [team, createdTeam] }) : unavailable();
      }
      if (route === 'GET /admin/spaces/' + createdTeam.id + '/access') {
        return Response.json(access);
      }
      if (kind === 'member' && route === 'GET ' + managed + '/access') {
        return retry
          ? Response.json({ ...access, members: [...access.members, member] })
          : unavailable();
      }
      if (kind === 'key' && route === 'GET /me/ssh-keys') {
        return retry ? Response.json({ items: [sshKey] }) : unavailable();
      }
    });
    const client = page();
    await screen.findByText(admin.actorId);
    click(kind === 'key' ? 'Account' : 'Manage spaces');
    await screen.findByLabelText(kind === 'key' ? 'SSH public key' : 'Space name');
    if (kind === 'team') {
      act(() => client.change({ kind: 'team', name: createdTeam.name }));
    } else if (kind === 'member') {
      act(() => client.change({ kind: 'member', login: member.login }));
    } else {
      act(() => client.change({ kind: 'key', publicKey: 'ssh-ed25519 example' }));
    }
    await screen.findByRole('button', { name: 'Retry' });
    const message =
      kind === 'team'
        ? 'Shared space created.'
        : kind === 'member'
          ? 'Member added.'
          : 'SSH key registered.';
    await screen.findAllByText(
      message + ' Could not refresh the list. Retry to see current access.',
    );
    expect(screen.queryByText(/could not be confirmed/)).toBeNull();
    retry = true;
    click('Retry');
    await screen.findAllByText(message);
    if (kind === 'team') {
      expect(safeView(client.snapshot())).toMatchObject({
        pane: { selected: { team: createdTeam } },
      });
    } else if (kind === 'member') {
      await screen.findByText(member.login);
    } else {
      await screen.findByText(sshKey.fingerprint);
    }
    expect(calls.filter(({ route }) => route.startsWith('POST'))).toHaveLength(1);
  },
);

it.each(['1', '60'])('does not assume a fixed delay for Retry-After %s', async (delay) => {
  serve((route) => {
    if (route === 'GET /session') {
      return unverified();
    }
    if (route === 'POST /session') {
      return Response.json(
        { error: 'rate_limited' },
        { status: 429, headers: { 'Retry-After': delay } },
      );
    }
  });
  const client = page();
  await screen.findByLabelText('Login');
  act(() => client.changeCookie({ kind: 'login', login: admin.login, password }));
  await screen.findAllByText('Too many requests. Try again later.');
});

it.each(['POST /session', 'POST /invitations/accept'])(
  'handles 409 session_active on %s without name-conflict copy and preserves notice across 503',
  async (post) => {
    let phase: 'guest' | 'unavailable' | 'recovered' = 'guest';
    const calls = serve((route) => {
      if (route === 'GET /session') {
        return phase === 'guest'
          ? unverified()
          : phase === 'unavailable'
            ? unavailable()
            : snapshot(colleague);
      }
      if (route === post) {
        phase = 'unavailable';
        return Response.json({ error: 'session_active' }, { status: 409 });
      }
    });
    if (post === 'POST /invitations/accept') {
      history.replaceState(null, '', '/#invite=' + secret);
    }
    const client = page();
    if (post === 'POST /session') {
      await screen.findByLabelText('Login');
      act(() => client.changeCookie({ kind: 'login', login: admin.login, password }));
    } else {
      await screen.findByLabelText('New password');
      act(() => client.accept(password));
    }
    await screen.findAllByText(/Your session changed.*Could not verify access/);
    expect(screen.queryByText(/already in use/)).toBeNull();
    phase = 'recovered';
    click('Retry');
    await screen.findByText(colleague.actorId);
    await screen.findAllByText(/Your session changed/);
    expect(screen.queryByRole('button', { name: 'Accept invitation' })).toBeNull();
    expect(calls.filter(({ route }) => route === post)).toHaveLength(1);
  },
);

it.each(['404', 'lost'])(
  'warns to check Members when invitation cancellation ends with %s and the invite is gone',
  async (outcome) => {
    let cancelled = false;
    const [invitation] = access.invitations;
    if (!invitation) {
      throw new Error('Expected invitation fixture');
    }
    serve((route) => {
      if (route === 'DELETE ' + managed + '/invitations/' + invitation.id) {
        cancelled = true;
        return outcome === '404'
          ? Response.json({ error: 'not_found' }, { status: 404 })
          : Promise.reject(new Error('lost'));
      }
      if (route === 'GET ' + managed + '/access' && cancelled) {
        return Response.json({ ...access, invitations: [] });
      }
    });
    page();
    await screen.findByText('Actor ID');
    click('Manage spaces');
    await screen.findByRole('button', { name: 'Cancel invitation for ' + invitation.login });
    click('Cancel invitation for ' + invitation.login);
    await screen.findAllByText(/no longer pending\. Check Members/);
    expect(screen.queryByText('That access is no longer active.')).toBeNull();
  },
);

it('preserves a confirmed 4xx rejection across a failed list refresh and Retry', async () => {
  let phase: 'initial' | 'failed' | 'retry' = 'initial';
  serve((route) => {
    if (route === 'POST ' + managed + '/invitations') {
      phase = 'failed';
      return Response.json({ error: 'account_exists' }, { status: 409 });
    }
    if (route === 'GET ' + managed + '/access') {
      return phase === 'failed' ? unavailable() : Response.json(access);
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Manage spaces');
  await screen.findByLabelText('Member login');
  input('Member login', 'north');
  click('Invite new');
  await screen.findAllByText(/Use Add existing\. Could not refresh the list/);
  expect(screen.queryByText(/could not be confirmed/)).toBeNull();
  phase = 'retry';
  click('Retry');
  await screen.findAllByText(/Use Add existing\./);
});

it('clears a stale partial removal result when a subsequent Retry fails to read the target list', async () => {
  let phase: 'ready' | 'partial' | 'retry' = 'ready';
  serve((route) => {
    if (route === 'DELETE /me/tokens/' + token.id) {
      phase = 'partial';
      return Promise.reject(new Error('lost'));
    }
    if (route === 'GET /me/tokens') {
      return phase === 'retry' ? unavailable() : Response.json({ items: [token] });
    }
    if (route === 'GET /me/ssh-keys') {
      return phase === 'partial' ? unavailable() : Response.json({ items: [] });
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Account');
  await screen.findByRole('button', { name: /Revoke token Deploy/ });
  click('Revoke token Deploy in Personal (private)');
  await screen.findAllByText(/That access is still active/);
  phase = 'retry';
  click('Retry');
  await screen.findAllByText(/change could not be confirmed/);
  expect(screen.queryByText(/That access is still active/)).toBeNull();
});

it.each(['team', 'member', 'key'])(
  'keeps an uncertain warning across 401 after a lost %s creation reply',
  async (kind) => {
    let lost = false;
    serve((route) => {
      if (lost && (route === 'GET /spaces' || route === 'GET /session')) {
        return unverified();
      }
      if (
        route === 'POST /admin/spaces' ||
        route === 'POST ' + managed + '/members' ||
        route === 'POST /me/ssh-keys'
      ) {
        lost = true;
        return Promise.reject(new Error('lost'));
      }
    });
    const client = page();
    await screen.findByText('Actor ID');
    click(kind === 'key' ? 'Account' : 'Manage spaces');
    await screen.findByLabelText(kind === 'key' ? 'SSH public key' : 'Space name');
    act(() => {
      if (kind === 'team') {
        client.change({ kind: 'team', name: 'New team' });
      } else if (kind === 'member') {
        client.change({ kind: 'member', login: 'west' });
      } else {
        client.change({ kind: 'key', publicKey: 'ssh-ed25519 example' });
      }
    });
    await screen.findByLabelText('Login');
    await screen.findAllByText(/change could not be confirmed/);
  },
);

it.each(['password', 'logout'])(
  'preserves a confirmed background 204 for %s without showing a lost warning or Sign out',
  async (kind) => {
    const hidden = visibilityChange();
    const reply = Promise.withResolvers<Response>();
    let finished = false;
    let sessionUnavailable = false;
    serve((route) => {
      if (route === 'GET /session' && finished) {
        return sessionUnavailable ? unavailable() : unverified();
      }
      if (route === 'PUT /me/password' || route === 'DELETE /session') {
        finished = true;
        return reply.promise;
      }
    });
    const client = page();
    await screen.findByText('Actor ID');
    act(() => {
      if (kind === 'password') {
        client.changeCookie({
          kind: 'password',
          currentPassword: password,
          newPassword: password + '2',
        });
      } else {
        client.changeCookie({ kind: 'logout' });
      }
    });
    await vi.waitFor(() => expect(finished).toBe(true));
    hidden(true);
    reply.resolve(ok());
    await navigator.locks.request(marker, {}, () => Promise.resolve());
    sessionUnavailable = true;
    hidden(false);
    const expected = kind === 'password' ? 'Password changed. Sign in again.' : 'Signed out.';
    await screen.findByRole('button', { name: 'Retry' });
    await screen.findAllByText(new RegExp(expected + ' Could not verify access'));
    expect(screen.queryByText(/password change could not be confirmed/)).toBeNull();
    expect(screen.queryByText(/Could not confirm sign-out/)).toBeNull();
    expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
    sessionUnavailable = false;
    click('Retry');
    await screen.findByLabelText('Login');
    await screen.findAllByText(expected);
    expect(screen.queryByText(/could not be confirmed/)).toBeNull();
    expect(screen.queryByText(/Could not confirm sign-out/)).toBeNull();
  },
);

it('updates store IDs and preserves switched banner when store changes before logout and GET /session or GET /spaces fails', async () => {
  for (const failAt of ['session', 'spaces'] as const) {
    cleanup();
    let swapped = false;
    let failing = true;
    serve((route) => {
      if (route === 'DELETE /session') {
        swapped = true;
        return Response.json({ error: 'stale_session' }, { status: 403 });
      }
      if (swapped && route === 'GET /status') {
        return Response.json(replacementHub);
      }
      if (swapped && route === 'GET /session') {
        return failAt === 'session' && failing
          ? unavailable()
          : snapshot({ ...colleague, storeId: replacementHub.storeId });
      }
      if (swapped && route === 'GET /spaces' && failAt === 'spaces' && failing) {
        return unavailable();
      }
    });
    page();
    await screen.findByText('Actor ID');
    click('Sign out');
    await screen.findByRole('button', { name: 'Retry' });
    expect(screen.getByText(replacementHub.storeId)).toBeDefined();
    await screen.findAllByText(/different Hub.*Could not verify access/);
    failing = false;
    click('Retry');
    await screen.findAllByText(/different Hub/);
    expect(screen.getByText(colleague.actorId)).toBeDefined();
  }
});

it('shows session-changed warning after a storage event arrives while hidden, even across an initial 503', async () => {
  const hidden = visibilityChange();
  let switchedUser = false;
  let sessionFails = false;
  serve((route) => {
    if (switchedUser && route === 'GET /session') {
      return sessionFails ? unavailable() : snapshot(colleague);
    }
  });
  page();
  await screen.findByText(admin.actorId);
  hidden(true);
  switchedUser = true;
  sessionFails = true;
  localStorage.setItem(marker, 'other-tab-generation');
  act(() => {
    window.dispatchEvent(new StorageEvent('storage', { key: marker }));
  });
  hidden(false);
  await screen.findByRole('button', { name: 'Retry' });
  await screen.findAllByText(/Your session changed.*Could not verify access/);
  sessionFails = false;
  click('Retry');
  await screen.findByText(colleague.actorId);
  await screen.findAllByText(/Your session changed/);
});

it('does not warn on cold start of two tabs on empty storage and keeps context on real non-invite hashchange', async () => {
  localStorage.clear();
  const calls = serve((route) => (route === 'GET /session' ? unverified() : undefined));
  const first = open();
  const second = open();
  await vi.waitFor(() =>
    expect([first.snapshot().kind, second.snapshot().kind]).toEqual(['guest', 'guest']),
  );
  expect(safeView(second.snapshot())).toMatchObject({ kind: 'guest', notice: null });
  const unwatch = watchInvitations(first);
  const before = calls.length;
  history.replaceState(null, '', '/#section');
  act(() => {
    window.dispatchEvent(new HashChangeEvent('hashchange'));
  });
  expect(calls.length).toBe(before);
  expect(safeView(first.snapshot())).toMatchObject({ kind: 'guest', notice: null });
  expect(window.location.hash).toBe('#section');
  history.replaceState(null, '', '/#invite=' + secret);
  act(() => {
    window.dispatchEvent(new HashChangeEvent('hashchange'));
  });
  expect(window.location.hash === '').toBe(true);
  await vi.waitFor(() =>
    expect(safeView(first.snapshot())).toMatchObject({ kind: 'guest', invited: true }),
  );
  unwatch();
  history.replaceState(null, '', '/#invite=' + 'y'.repeat(43));
  act(() => {
    window.dispatchEvent(new HashChangeEvent('hashchange'));
  });
  expect(window.location.hash === '/#invite='.slice(1) + 'y'.repeat(43)).toBe(true);
  history.replaceState(null, '', '/');
});

it('announces reveal via persistent status without secret, respects moved focus, and restores focus on keyboard and mouse Dismiss', async () => {
  const user = userEvent.setup();
  for (const dismissBy of ['keyboard', 'mouse'] as const) {
    cleanup();
    const pending = Promise.withResolvers<Response>();
    let created = false;
    serve((route) => {
      if (route === 'POST /me/tokens') {
        created = true;
        return pending.promise;
      }
      if (route === 'GET /me/tokens') {
        return Response.json({ items: created ? [token] : [] });
      }
    });
    page();
    await screen.findByText('Actor ID');
    const liveStatus = document.querySelector<HTMLElement>(
      'span.unica-visually-hidden[role="status"]',
    );
    expect(liveStatus !== null).toBe(true);
    expect(screen.queryAllByRole('status').includes(liveStatus!)).toBe(true);
    expect(liveStatus?.textContent === '').toBe(true);
    const accountButton = button('Account');
    input('Token name', token.name);
    if (dismissBy === 'keyboard') {
      click('Create token');
      accountButton.focus();
    } else {
      const submit = button('Create token');
      submit.focus();
      click('Create token');
    }
    pending.resolve(issued({ ...token, token: secret }));
    const expectedTitle = 'API token for ' + token.name;
    await vi.waitFor(() =>
      expect(document.querySelector('h2')?.textContent === expectedTitle).toBe(true),
    );
    const heading = document.querySelector('h2');
    expect(liveStatus?.isConnected).toBe(true);
    expect(screen.queryAllByRole('status').includes(liveStatus!)).toBe(true);
    expect(liveStatus?.textContent === expectedTitle).toBe(true);
    const statuses = screen.queryAllByRole('status');
    expect(statuses.every((node) => !(node.textContent ?? '').includes(secret))).toBe(true);
    if (dismissBy === 'keyboard') {
      expect(document.activeElement === accountButton).toBe(true);
      const dismiss = document.querySelector<HTMLButtonElement>('button[data-dismiss]');
      expect(dismiss !== null).toBe(true);
      dismiss!.focus();
      await user.keyboard('{Enter}');
    } else {
      expect(document.activeElement === heading).toBe(true);
      const dismiss = document.querySelector<HTMLButtonElement>('button[data-dismiss]');
      expect(dismiss !== null).toBe(true);
      await user.click(dismiss!);
    }
    expect(document.querySelector('code.secret') === null).toBe(true);
    expect(liveStatus?.isConnected).toBe(true);
    expect(screen.queryAllByRole('status').includes(liveStatus!)).toBe(true);
    expect(liveStatus?.textContent === '').toBe(true);
    expect(document.activeElement).toBe(screen.getByRole('heading', { level: 1 }));
  }
});

it('distinguishes canonically equivalent Unicode, mixed whitespace, default-ignorable and invisible names across spaces and tokens', async () => {
  const nfc = { ...team, id: '1'.repeat(32), name: 'Caf\u00e9' };
  const nfd = { ...team, id: '2'.repeat(32), name: 'Cafe\u0301' };
  const nbsp = { ...team, id: '3'.repeat(32), name: 'Data \u00A0Lab' };
  const plain = { ...team, id: '4'.repeat(32), name: 'Data Lab' };
  const bom = { ...team, id: '5'.repeat(32), name: '\uFEFF' };
  const cgj = { ...team, id: '6'.repeat(32), name: 'QA\u034F' };
  const qa = { ...team, id: '7'.repeat(32), name: 'QA' };
  const vs16 = { ...team, id: '8'.repeat(32), name: '\uFE0F' };
  const invisibleSpace = {
    id: vs16.id,
    membershipId: 'd'.repeat(32),
    name: '\uFE0F',
    kind: 'shared' as const,
  };
  const invisibleToken = {
    ...token,
    id: 'e'.repeat(32),
    spaceId: invisibleSpace.id,
    name: '\uFEFF',
  };
  serve((route) => {
    if (route === 'GET /spaces') {
      return Response.json({ items: [personal, invisibleSpace] });
    }
    if (route === 'GET /spaces/' + invisibleSpace.id) {
      return Response.json(invisibleSpace);
    }
    if (route === 'GET /me/tokens') {
      return Response.json({ items: [invisibleToken] });
    }
    if (route === 'GET /admin/spaces') {
      return Response.json({ items: [nfc, nfd, nbsp, plain, bom, cgj, qa, vs16] });
    }
    if (route.startsWith('GET /admin/spaces/')) {
      return Response.json(access);
    }
  });
  page();
  await screen.findByText('Actor ID');
  const sidebar = screen.getByRole('navigation', { name: 'Your spaces' });
  const spaceButton = within(sidebar).getByRole('button', { name: new RegExp(invisibleSpace.id) });
  fireEvent.click(spaceButton);
  await vi.waitFor(() =>
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(invisibleSpace.id),
  );
  expect(screen.getByText(invisibleToken.id)).toBeDefined();
  click('Manage spaces');
  const nav = await screen.findByRole('navigation', { name: 'Shared spaces' });
  for (const item of [nfc, nfd, nbsp, plain, bom, cgj, qa, vs16]) {
    expect(within(nav).getByText(new RegExp(item.id))).toBeDefined();
  }
});

it('binds PasswordForm validation errors to FormField, clears on edit, and confirms 204 password change', async () => {
  const calls = serve((route) => {
    if (route === 'PUT /me/password') {
      return ok();
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Account');
  const newPass = await screen.findByLabelText<HTMLInputElement>('New password');
  const confirmPass = screen.getByLabelText<HTMLInputElement>('Confirm new password');
  const repeated = '🙂'.repeat(20);
  input('Current password', password);
  input('New password', repeated);
  input('Confirm new password', repeated + 'x');
  click('Change password');
  expect(confirmPass.getAttribute('aria-invalid')).toBe('true');
  expect(document.activeElement).toBe(confirmPass);
  expect(screen.getByRole('alert').textContent).toMatch(/do not match/);
  input('Confirm new password', repeated);
  expect(screen.queryByRole('alert')).toBeNull();
  click('Change password');
  expect(newPass.getAttribute('aria-invalid')).toBe('true');
  expect(document.activeElement).toBe(newPass);
  expect(screen.getByRole('alert').textContent).toMatch(/repeated copies of one character/);
  expect(calls.some(({ route }) => route === 'PUT /me/password')).toBe(false);
  input('New password', password + '2');
  expect(screen.queryByRole('alert')).toBeNull();
  input('Confirm new password', password + '2');
  click('Change password');
  await screen.findAllByText('Password changed. Sign in again.');
  expect(document.activeElement).toBe(screen.getByRole('heading', { level: 1, name: 'Sign in' }));
  const putBody = calls.find(({ route }) => route === 'PUT /me/password')?.init.body;
  expect(
    putBody === JSON.stringify({ currentPassword: password, newPassword: password + '2' }),
  ).toBe(true);
});

it('completes a queued Sign out in the background when the tab hides while waiting for Web Lock', async () => {
  const hidden = visibilityChange();
  let signedOut = false;
  const calls = serve((route) => {
    if (route === 'DELETE /session') {
      signedOut = true;
      return ok();
    }
    if (route === 'GET /session' && signedOut) {
      return unverified();
    }
  });
  page();
  await screen.findByText('Actor ID');
  const gate = Promise.withResolvers<void>();
  const lock = navigator.locks.request(marker, {}, () => gate.promise);
  click('Sign out');
  hidden(true);
  gate.resolve();
  await lock;
  await navigator.locks.request(marker, {}, () => Promise.resolve());
  expect(calls.some(({ route }) => route === 'DELETE /session')).toBe(true);
  hidden(false);
  await screen.findByLabelText('Login');
  await screen.findAllByText('Signed out.');
});

it('preserves confirmed 403 invalid_password across background tab hide and list 503', async () => {
  const hidden = visibilityChange();
  for (const mode of ['background', 'list503'] as const) {
    cleanup();
    const reply = Promise.withResolvers<Response>();
    let sent = false;
    let spacesFail = mode === 'list503';
    serve((route) => {
      if (route === 'PUT /me/password') {
        sent = true;
        return reply.promise;
      }
      if (sent && route === 'GET /spaces' && spacesFail) {
        return unavailable();
      }
    });
    const client = page();
    await screen.findByText('Actor ID');
    act(() =>
      client.changeCookie({
        kind: 'password',
        currentPassword: password,
        newPassword: password + '2',
      }),
    );
    await vi.waitFor(() => expect(sent).toBe(true));
    if (mode === 'background') {
      hidden(true);
      reply.resolve(Response.json({ error: 'invalid_password' }, { status: 403 }));
      await navigator.locks.request(marker, {}, () => Promise.resolve());
      hidden(false);
      await screen.findByText('Actor ID');
      await screen.findAllByText('The current password is incorrect.');
    } else {
      reply.resolve(Response.json({ error: 'invalid_password' }, { status: 403 }));
      await screen.findByRole('button', { name: 'Retry' });
      await screen.findAllByText(/current password is incorrect.*Could not verify access/);
      spacesFail = false;
      click('Retry');
      await screen.findByText('Actor ID');
      await screen.findAllByText('The current password is incorrect.');
    }
  }
});

it('keeps an invitation intact when a hidden cold-start tab sees another tab sign out', async () => {
  const hidden = visibilityChange();
  localStorage.setItem(marker, 'tab1-signed-in');
  const getItem = vi.spyOn(Storage.prototype, 'getItem');
  const calls = serve((route) => (route === 'GET /session' ? unverified() : undefined));
  hidden(true);
  history.replaceState(null, '', '/#invite=' + secret);
  page();
  await vi.waitFor(() =>
    expect(getItem.mock.calls.filter(([key]) => key === marker).length).toBeGreaterThanOrEqual(3),
  );
  expect(calls.some(({ route }) => route === 'GET /session')).toBe(false);
  localStorage.setItem(marker, 'tab1-signed-out');
  act(() => {
    window.dispatchEvent(new StorageEvent('storage', { key: marker }));
  });
  hidden(false);
  await screen.findByRole('button', { name: 'Accept invitation' });
  expect(screen.queryByText(/Your session changed/)).toBeNull();
  getItem.mockRestore();
});

it('updates store ID on login when store switched and GET /session fails, and clears Sign out on 401 before checkStore fails', async () => {
  // 1. Login on switched store with GET /session 503 updates Store ID immediately.
  let swapped = false;
  serve((route) => {
    if (route === 'GET /status') {
      return Response.json(swapped ? replacementHub : status);
    }
    if (route === 'GET /session') {
      return swapped ? unavailable() : unverified();
    }
  });
  page();
  await screen.findByLabelText('Login');
  swapped = true;
  input('Login', admin.login);
  input('Password', password);
  click('Sign in');
  await screen.findByRole('button', { name: 'Retry' });
  expect(screen.getByText(replacementHub.storeId)).toBeDefined();
  await screen.findAllByText(/different Hub.*Could not verify access/);

  // 2. Preflight 401 or colleague swap before checkStore failure removes Sign out button and preserves "Your session changed" after Retry.
  for (const replacedBy of ['guest', 'colleague'] as const) {
    cleanup();
    let changedBeforePut = false;
    let statusFailed = false;
    const passwordCalls = serve((route) => {
      if (changedBeforePut && route === 'GET /session') {
        return replacedBy === 'guest' ? unverified() : snapshot(colleague);
      }
      if (statusFailed && route === 'GET /status') {
        return unavailable();
      }
    });
    const client = page();
    await screen.findByText('Actor ID');
    changedBeforePut = true;
    statusFailed = true;
    act(() =>
      client.changeCookie({
        kind: 'password',
        currentPassword: password,
        newPassword: password + '2',
      }),
    );
    await screen.findByRole('button', { name: 'Retry' });
    expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
    await screen.findAllByText(/Your session changed.*Could not verify access/);
    statusFailed = false;
    click('Retry');
    if (replacedBy === 'guest') {
      await screen.findByLabelText('Login');
    } else {
      await screen.findByText(colleague.actorId);
    }
    await screen.findAllByText(/Your session changed/);
    expect(passwordCalls.some(({ route }) => route === 'PUT /me/password')).toBe(false);
  }
});

it('clears pending and stale switched notices on explicit sign-out and preserves server-detected session changes and active-session invitation warnings across 503', async () => {
  // 1. Store switch clears pending state, and explicit Sign out from a switched-store problem reports "Signed out." cleanly.
  let swapped = false;
  let spacesDown = false;
  let signedOut = false;
  serve((route) => {
    if (route === 'GET /status') {
      return Response.json(swapped ? replacementHub : status);
    }
    if (route === 'POST /admin/spaces') {
      spacesDown = true;
      return unavailable();
    }
    if (route === 'GET /spaces' && spacesDown) {
      return unavailable();
    }
    if (route === 'DELETE /session') {
      signedOut = true;
      return ok();
    }
    if (route === 'GET /session') {
      return signedOut
        ? unverified()
        : snapshot(swapped ? { ...admin, storeId: replacementHub.storeId } : admin);
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Manage spaces');
  await screen.findByLabelText('Space name');
  input('Space name', 'Orbit');
  click('Create space');
  await screen.findByRole('button', { name: 'Retry' });
  swapped = true;
  click('Retry');
  await screen.findByRole('button', { name: 'Retry' });
  await screen.findAllByText(/different Hub.*Could not verify access/);
  click('Sign out');
  await screen.findByLabelText('Login');
  await screen.findAllByText('Signed out.');
  expect(screen.queryByText(/different Hub|could not be confirmed/)).toBeNull();

  // 2. Server-detected 401 -> GET /session 503 -> Retry keeps "Your session changed".
  cleanup();
  let stale = false;
  let sessionDown = false;
  let activeUser = admin;
  serve((route) => {
    if (stale && route === 'GET /spaces') {
      return unverified();
    }
    if (route === 'GET /session') {
      return sessionDown ? unavailable() : snapshot(activeUser);
    }
  });
  page();
  await screen.findByText(admin.actorId);
  stale = true;
  sessionDown = true;
  activeUser = colleague;
  click('Manage spaces');
  await screen.findByRole('button', { name: 'Retry' });
  await screen.findAllByText(/Your session changed.*Could not verify access/);
  sessionDown = false;
  stale = false;
  click('Retry');
  await screen.findByText(colleague.actorId);
  await screen.findAllByText(/Your session changed/);

  // 3. Active-session invitation warning survives GET /spaces 503 and adapts if session expires before Retry.
  for (const expiresBeforeRetry of [false, true]) {
    cleanup();
    let failSpaces = false;
    let sessionExpired = false;
    serve((route) => {
      if (failSpaces && route === 'GET /spaces') {
        return unavailable();
      }
      if (sessionExpired && route === 'GET /session') {
        return unverified();
      }
    });
    const activeClient = page();
    await screen.findByText(admin.actorId);
    failSpaces = true;
    act(() => activeClient.openInvitation(secret));
    await screen.findByRole('button', { name: 'Retry' });
    await screen.findAllByText(
      /Sign out and open the invitation link again.*Could not verify access/,
    );
    failSpaces = false;
    sessionExpired = expiresBeforeRetry;
    click('Retry');
    if (expiresBeforeRetry) {
      await screen.findByLabelText('Login');
      await screen.findAllByText(
        /^Open the invitation link again to create a different account\.$/,
      );
      expect(screen.queryByText(/Sign out and open/)).toBeNull();
    } else {
      await screen.findByText(admin.actorId);
      await screen.findAllByText(/Sign out and open the invitation link again/);
    }
  }
});

it('preserves background logout 503, background login 409 session_active, and a hidden-tab invitation after another tab signs out', async () => {
  const hidden = visibilityChange();

  // 1. Background logout 503 warns on return when still signed in, or confirms signed out if server cleared it.
  for (const serverCleared of [false, true]) {
    cleanup();
    const reply = Promise.withResolvers<Response>();
    let sent = false;
    serve((route) => {
      if (route === 'DELETE /session') {
        sent = true;
        return reply.promise;
      }
      if (route === 'GET /session') {
        return sent && serverCleared ? unverified() : snapshot(admin);
      }
    });
    page();
    await screen.findByText(admin.actorId);
    click('Sign out');
    await vi.waitFor(() => expect(sent).toBe(true));
    hidden(true);
    reply.resolve(unavailable());
    await navigator.locks.request(marker, {}, () => Promise.resolve());
    hidden(false);
    if (serverCleared) {
      await screen.findByLabelText('Login');
      await screen.findAllByText('There is no active session.');
    } else {
      await screen.findByText(admin.actorId);
      await screen.findAllByText(/Could not confirm sign-out/);
    }
  }

  // 2. Background login 409 session_active shows "Your session changed" on tab return.
  cleanup();
  const loginReply = Promise.withResolvers<Response>();
  let loginSent = false;
  serve((route) => {
    if (route === 'POST /session') {
      loginSent = true;
      return loginReply.promise;
    }
    if (route === 'GET /session') {
      return loginSent ? snapshot(colleague) : unverified();
    }
  });
  page();
  await screen.findByLabelText('Login');
  input('Login', admin.login);
  input('Password', password);
  click('Sign in');
  await vi.waitFor(() => expect(loginSent).toBe(true));
  hidden(true);
  loginReply.resolve(Response.json({ error: 'session_active' }, { status: 409 }));
  await navigator.locks.request(marker, {}, () => Promise.resolve());
  hidden(false);
  await screen.findByText(colleague.actorId);
  await screen.findAllByText(/Your session changed/);

  // 3. Hidden warm tab receives storage change, then opens a new #invite= while still hidden.
  cleanup();
  let loggedOut = false;
  serve((route) =>
    route === 'GET /session' ? (loggedOut ? unverified() : snapshot(admin)) : undefined,
  );
  const warm = page();
  await screen.findByText(admin.actorId);
  hidden(true);
  loggedOut = true;
  localStorage.setItem(marker, 'other-tab-logged-out');
  act(() => {
    window.dispatchEvent(new StorageEvent('storage', { key: marker }));
  });
  act(() => warm.openInvitation(secret));
  hidden(false);
  await screen.findByRole('button', { name: 'Accept invitation' });
  // 4. Background logout 403 stale_session preserves "Your session changed" on tab return.
  cleanup();
  const staleReply = Promise.withResolvers<Response>();
  let logoutSent = false;
  serve((route) => {
    if (route === 'DELETE /session') {
      logoutSent = true;
      return staleReply.promise;
    }
    if (route === 'GET /session') {
      return logoutSent ? snapshot(colleague) : snapshot(admin);
    }
  });
  page();
  await screen.findByText(admin.actorId);
  click('Sign out');
  await vi.waitFor(() => expect(logoutSent).toBe(true));
  hidden(true);
  staleReply.resolve(Response.json({ error: 'stale_session' }, { status: 403 }));
  await navigator.locks.request(marker, {}, () => Promise.resolve());
  hidden(false);
  await screen.findByText(colleague.actorId);
  await screen.findAllByText(/Your session changed/);

  // 5. Background login 401, 429 and 503 preserve their explanations on tab return.
  for (const [response, expected] of [
    [
      Response.json({ error: 'invalid_credentials' }, { status: 401 }),
      /Check your login and password/,
    ],
    [Response.json({ error: 'rate_limited' }, { status: 429 }), /Too many requests/],
    [unavailable(), /Could not confirm sign-in/],
  ] as const) {
    cleanup();
    const bgLogin = Promise.withResolvers<Response>();
    let sentBgLogin = false;
    serve((route) => {
      if (route === 'POST /session') {
        sentBgLogin = true;
        return bgLogin.promise;
      }
      if (route === 'GET /session') {
        return unverified();
      }
    });
    page();
    await screen.findByLabelText('Login');
    input('Login', admin.login);
    input('Password', password);
    click('Sign in');
    await vi.waitFor(() => expect(sentBgLogin).toBe(true));
    hidden(true);
    bgLogin.resolve(response);
    await navigator.locks.request(marker, {}, () => Promise.resolve());
    hidden(false);
    await screen.findByLabelText('Login');
    await screen.findAllByText(expected);
  }
});

it('clears Sign out and hides stale dashboard after 401 before checkStore, and keeps login cookie diagnostics across Retry', async () => {
  // 1. update() 401 after POST /me/tokens hides stale dashboard immediately while GET /status is pending, then hides Sign out on 503.
  let issuedToken = false;
  const statusGate = Promise.withResolvers<Response>();
  serve((route) => {
    if (route === 'POST /me/tokens') {
      issuedToken = true;
      return issued({ ...token, token: secret });
    }
    if (route === 'GET /me/tokens') {
      return Response.json({ items: issuedToken ? [token] : [] });
    }
    if (issuedToken && route === 'GET /session') {
      return unverified();
    }
    if (issuedToken && route === 'GET /status') {
      return statusGate.promise;
    }
  });
  page();
  await screen.findByText(admin.actorId);
  input('Token name', token.name);
  click('Create token');
  await vi.waitFor(() => expect(screen.queryByText(admin.actorId)).toBeNull());
  expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
  statusGate.resolve(unavailable());
  await screen.findByRole('button', { name: 'Retry' });
  expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();

  // 2. Confirmed 401 unauthenticated from DELETE /session or PUT /me/password clears Sign out before checkStore fails.
  for (const kind of ['logout', 'password'] as const) {
    cleanup();
    let called = false;
    serve((route) => {
      if (route === 'DELETE /session' || route === 'PUT /me/password') {
        called = true;
        return unverified();
      }
      if (called && route === 'GET /status') {
        return unavailable();
      }
    });
    const client = page();
    await screen.findByText(admin.actorId);
    act(() =>
      client.changeCookie(
        kind === 'logout'
          ? { kind: 'logout' }
          : { kind: 'password', currentPassword: password, newPassword: password + '2' },
      ),
    );
    await screen.findByRole('button', { name: 'Retry' });
    expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
  }

  // 3. login 200 + GET /session 401 + GET /status 503 hides Sign out, and Retry still diagnoses cookie drop vs Hub restart.
  for (const restarted of [false, true]) {
    cleanup();
    let loggedIn = false;
    let statusDown = true;
    serve((route) => {
      if (route === 'POST /session') {
        loggedIn = true;
        return snapshot(admin);
      }
      if (route === 'GET /session') {
        return unverified();
      }
      if (loggedIn && route === 'GET /status') {
        if (statusDown) {
          return unavailable();
        }
        return Response.json(restarted ? { ...status, runId: 'f'.repeat(32) } : status);
      }
    });
    page();
    await screen.findByLabelText('Login');
    input('Login', admin.login);
    input('Password', password);
    click('Sign in');
    await screen.findByRole('button', { name: 'Retry' });
    expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
    statusDown = false;
    click('Retry');
    await screen.findAllByText(
      restarted ? /Hub restarted/ : /did not keep the secure session cookie/,
    );
  }
});

it('disambiguates bidi-control, colliding and invisible names across spaces, automations and reveal titles, validates current password, and focuses feedback across waiting and conflict', async () => {
  const plainSpace = {
    id: '3'.repeat(32),
    membershipId: '5'.repeat(32),
    name: 'LAB',
    kind: 'shared' as const,
  };
  const bidiSpace = {
    id: '0123456789abcdef0123456789abcdef',
    membershipId: '7'.repeat(32),
    name: 'L\u202EBA',
    kind: 'shared' as const,
  };
  const invisibleAuto = {
    id: 'a'.repeat(32),
    actorId: 'b'.repeat(32),
    spaceId: team.id,
    name: '\uFEFF',
    createdAt: '2026-01-01T10:00:00Z',
  };
  const existingTok = {
    ...token,
    id: 'e'.repeat(32),
    spaceId: personal.id,
    name: 'Deploy QA',
  };
  const collidingTok = {
    ...token,
    id: '1234567890abcdef1234567890abcdef',
    spaceId: personal.id,
    name: 'Deploy  QA',
  };
  const invisibleTok = {
    ...token,
    id: 'c'.repeat(32),
    spaceId: personal.id,
    name: '\uFEFF',
  };
  let createdTokens: (typeof token)[] = [existingTok];
  let createdAuto = false;
  const passwordReply = Promise.withResolvers<Response>();
  const calls = serve((route, init) => {
    if (route === 'GET /spaces') {
      return Response.json({ items: [personal, plainSpace, bidiSpace] });
    }
    if (route === 'GET /spaces/' + bidiSpace.id) {
      return Response.json(bidiSpace);
    }
    if (route === 'GET /me/tokens') {
      return Response.json({ items: createdTokens });
    }
    if (route === 'POST /me/tokens') {
      const body = JSON.parse(typeof init.body === 'string' ? init.body : '{}') as {
        name: string;
      };
      const next = body.name === '\uFEFF' ? invisibleTok : collidingTok;
      createdTokens = [...createdTokens, next];
      return issued({ ...next, token: secret });
    }
    if (route === 'GET ' + managed + '/access') {
      return Response.json({
        ...access,
        revision: createdAuto ? access.revision + 1 : access.revision,
        automations: createdAuto ? [invisibleAuto] : [],
      });
    }
    if (route === 'POST ' + managed + '/automations') {
      createdAuto = true;
      return issued({ ...invisibleAuto, token: secret });
    }
    if (route === 'POST /admin/spaces') {
      return Response.json({ error: 'conflict' }, { status: 409 });
    }
    if (route === 'PUT /me/password') {
      return passwordReply.promise;
    }
  });
  page();
  await screen.findByText('Actor ID');

  // 1. Unclosed bidi-control space label strips bidi control and appends non-palindromic ID in sidebar and heading.
  const sidebar = screen.getByRole('navigation', { name: 'Your spaces' });
  const bidiButton = within(sidebar).getByRole('button', { name: new RegExp(bidiSpace.id) });
  expect(/\p{Bidi_Control}/u.test(bidiButton.textContent ?? '')).toBe(false);
  fireEvent.click(bidiButton);
  await vi.waitFor(() => {
    const h1 = screen.getByRole('heading', { level: 1 }).textContent ?? '';
    expect(h1.includes(bidiSpace.id)).toBe(true);
    expect(/\p{Bidi_Control}/u.test(h1)).toBe(false);
  });

  // 2. Invisible and visually colliding personal token reveal titles include the exact token ID.
  fireEvent.click(within(sidebar).getByRole('button', { name: /Personal/ }));
  await screen.findByLabelText('Token name');
  input('Token name', '\uFEFF');
  click('Create token');
  await vi.waitFor(() =>
    expect(document.querySelector('h2')?.textContent === 'API token for ' + invisibleTok.id).toBe(
      true,
    ),
  );
  await expectSecretVisible(secret);
  fireEvent.click(document.querySelector('button[data-dismiss]')!);

  input('Token name', 'Deploy  QA');
  click('Create token');
  await vi.waitFor(() =>
    expect(
      document.querySelector('h2')?.textContent === 'API token for Deploy  QA · ' + collidingTok.id,
    ).toBe(true),
  );
  fireEvent.click(document.querySelector('button[data-dismiss]')!);

  // 3. Invisible automation uses realistic empty->created list, includes actorId in reveal and Revoke, and form 409 focuses feedback.
  click('Manage spaces');
  await screen.findByLabelText('Automation name');
  input('Automation name', '\uFEFF');
  click('Create automation');
  await vi.waitFor(() =>
    expect(
      document.querySelector('h2')?.textContent === 'Automation token for ' + invisibleAuto.actorId,
    ).toBe(true),
  );
  await expectSecretVisible(secret);
  fireEvent.click(document.querySelector('button[data-dismiss]')!);
  expect(
    screen.getByRole('button', { name: new RegExp('Revoke automation.*' + invisibleAuto.actorId) }),
  ).toBeDefined();

  input('Space name', 'Duplicate');
  const createSpace = button('Create space');
  createSpace.focus();
  click('Create space');
  await screen.findAllByText('That name is already in use.');
  expect(document.activeElement?.textContent).toContain('That name is already in use.');
  expect(document.activeElement?.getAttribute('tabindex')).toBe('-1');

  // 4. Current password short-length error binds to FormField; server 403 invalid_password restores focus across waiting.
  click('Account');
  const currentPass = await screen.findByLabelText<HTMLInputElement>('Current password');
  input('Current password', 'short');
  input('New password', password + '2');
  input('Confirm new password', password + '2');
  click('Change password');
  expect(currentPass.getAttribute('aria-invalid')).toBe('true');
  expect(document.activeElement).toBe(currentPass);
  expect(screen.getByRole('alert').textContent).toMatch(/15–256/);
  expect(calls.some(({ route }) => route === 'PUT /me/password')).toBe(false);
  input('Current password', password);
  expect(screen.queryByRole('alert')).toBeNull();
  const changeButton = button('Change password');
  changeButton.focus();
  click('Change password');
  await screen.findByLabelText('Checking access');
  passwordReply.resolve(Response.json({ error: 'invalid_password' }, { status: 403 }));
  await screen.findAllByText('The current password is incorrect.');
  expect(document.activeElement?.textContent).toContain('The current password is incorrect.');
  expect(document.activeElement?.getAttribute('tabindex')).toBe('-1');
});

it('handles list 401 before status 503, post-check session changes across 503, bidi-stripped rows, colliding automation reveals, and keyboard Refresh focus', async () => {
  const user = userEvent.setup();

  // 1. POST /me/tokens 201 -> GET /me/tokens 401 -> GET /status 503 hides Sign out and keeps lostSecret across Retry.
  let posted = false;
  let statusDown = false;
  let tokens401 = false;
  serve((route) => {
    if (route === 'POST /me/tokens') {
      posted = true;
      tokens401 = true;
      statusDown = true;
      return issued({ ...token, token: secret });
    }
    if (route === 'GET /me/tokens') {
      return tokens401 ? unverified() : Response.json({ items: posted ? [token] : [] });
    }
    if (statusDown && route === 'GET /status') {
      return unavailable();
    }
  });
  page();
  await screen.findByText(admin.actorId);
  input('Token name', token.name);
  click('Create token');
  await screen.findByRole('button', { name: 'Retry' });
  expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
  await screen.findAllByText(/result could not be verified/);
  statusDown = false;
  tokens401 = false;
  click('Retry');
  await screen.findByText(admin.actorId);
  await screen.findAllByText(/result could not be verified/);
  statusDown = true;
  click('Refresh');
  await screen.findByRole('button', { name: 'Retry' });
  expect(screen.getByRole('button', { name: 'Sign out' })).toBeDefined();

  // 2. Active-session invitation -> GET /spaces 401 -> GET /status 503 hides Sign out and adjusts invite wording across Retry.
  for (const sessionGone of [true, false]) {
    cleanup();
    let spaces401 = false;
    let inviteStatusDown = false;
    let signedOut = false;
    serve((route) => {
      if (spaces401 && route === 'GET /spaces') {
        inviteStatusDown = true;
        return unverified();
      }
      if (inviteStatusDown && route === 'GET /status') {
        return unavailable();
      }
      if (signedOut && route === 'GET /session') {
        return unverified();
      }
    });
    const inviteClient = page();
    await screen.findByText(admin.actorId);
    spaces401 = true;
    act(() => inviteClient.openInvitation(secret));
    await screen.findByRole('button', { name: 'Retry' });
    expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
    await screen.findAllByText(
      /^Open the invitation link again to create a different account\..*Could not verify access/,
    );
    expect(screen.queryByText(/Sign out and open/)).toBeNull();
    inviteStatusDown = false;
    spaces401 = false;
    signedOut = sessionGone;
    click('Retry');
    if (sessionGone) {
      await screen.findByLabelText('Login');
      await screen.findAllByText(
        /^Open the invitation link again to create a different account\.$/,
      );
    } else {
      await screen.findByText(admin.actorId);
      await screen.findAllByText(
        /^Sign out and open the invitation link again to create a different account\.$/,
      );
    }
  }

  // 3. update() post-issuance GET /session -> colleague + GET /status 503 hides Sign out and stale pending, keeps "Your session changed".
  cleanup();
  let issuedForSwap = false;
  let swapStatusDown = false;
  serve((route) => {
    if (route === 'POST /me/tokens') {
      issuedForSwap = true;
      swapStatusDown = true;
      return issued({ ...token, token: secret });
    }
    if (route === 'GET /me/tokens') {
      return Response.json({ items: issuedForSwap ? [token] : [] });
    }
    if (issuedForSwap && route === 'GET /session') {
      return snapshot(colleague);
    }
    if (swapStatusDown && route === 'GET /status') {
      return unavailable();
    }
  });
  page();
  await screen.findByText(admin.actorId);
  input('Token name', token.name);
  click('Create token');
  await screen.findByRole('button', { name: 'Retry' });
  expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
  await screen.findAllByText(/Your session changed\..*Could not verify access/);
  expect(screen.queryByText(/result could not be verified/)).toBeNull();
  swapStatusDown = false;
  click('Retry');
  await screen.findByText(colleague.actorId);
  await screen.findAllByText(/Your session changed/);

  // 4. changeCookie() PUT /me/password 503 -> GET /session -> colleague + GET /status 503 hides Sign out and stale pending, keeps "Your session changed".
  cleanup();
  let pwSent = false;
  let pwStatusDown = false;
  serve((route) => {
    if (route === 'PUT /me/password') {
      pwSent = true;
      pwStatusDown = true;
      return unavailable();
    }
    if (pwSent && route === 'GET /session') {
      return snapshot(colleague);
    }
    if (pwStatusDown && route === 'GET /status') {
      return unavailable();
    }
  });
  const pwClient = page();
  await screen.findByText(admin.actorId);
  act(() =>
    pwClient.changeCookie({
      kind: 'password',
      currentPassword: password,
      newPassword: password + '2',
    }),
  );
  await screen.findByRole('button', { name: 'Retry' });
  expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
  await screen.findAllByText(/Your session changed\..*Could not verify access/);
  expect(screen.queryByText(/password change could not be confirmed/i)).toBeNull();
  pwStatusDown = false;
  click('Retry');
  await screen.findByText(colleague.actorId);
  await screen.findAllByText(/Your session changed/);

  // 5. Visible rows strip Bidi_Control, colliding automation reveal includes actorId, and keyboard Refresh restores focus.
  cleanup();
  const bidiTok = {
    ...token,
    id: '11111111222222223333333344444444',
    spaceId: personal.id,
    name: 'L\u202EBA',
  };
  const autoExisting = {
    id: '22222222333333334444444455555555',
    actorId: '33333333444444445555555566666666',
    spaceId: team.id,
    name: 'Build tool',
    createdAt: '2026-01-01T10:00:00Z',
  };
  const autoBidi = {
    id: '44444444555555556666666677777777',
    actorId: '55555555666666667777777788888888',
    spaceId: team.id,
    name: 'L\u202EBA',
    createdAt: '2026-01-01T10:00:00Z',
  };
  const autoColliding = {
    id: '66666666777777778888888899999999',
    actorId: '777777778888888899999999aaaaaaaa',
    spaceId: team.id,
    name: 'Build  tool',
    createdAt: '2026-01-01T10:00:00Z',
  };
  let createdColliding = false;
  serve((route) => {
    if (route === 'GET /me/tokens') {
      return Response.json({ items: [bidiTok] });
    }
    if (route === 'GET ' + managed + '/access') {
      return Response.json({
        ...access,
        revision: createdColliding ? access.revision + 1 : access.revision,
        automations: createdColliding
          ? [autoExisting, autoBidi, autoColliding]
          : [autoExisting, autoBidi],
      });
    }
    if (route === 'POST ' + managed + '/automations') {
      createdColliding = true;
      return issued({ ...autoColliding, token: secret });
    }
  });
  page();
  await screen.findByText(admin.actorId);
  const tokenItem = screen.getByText(bidiTok.id).closest('li');
  expect(tokenItem !== null).toBe(true);
  expect(/\p{Bidi_Control}/u.test(tokenItem?.textContent ?? '')).toBe(false);
  expect((tokenItem?.textContent ?? '').includes('LBA')).toBe(true);

  click('Manage spaces');
  await screen.findByLabelText('Automation name');
  const autoItem = screen.getByText(autoBidi.actorId).closest('li');
  expect(autoItem !== null).toBe(true);
  expect(/\p{Bidi_Control}/u.test(autoItem?.textContent ?? '')).toBe(false);
  expect((autoItem?.textContent ?? '').includes('LBA')).toBe(true);

  input('Automation name', 'Build  tool');
  click('Create automation');
  await vi.waitFor(() =>
    expect(
      document.querySelector('h2')?.textContent ===
        'Automation token for Build  tool · ' + autoColliding.actorId,
    ).toBe(true),
  );
  fireEvent.click(document.querySelector('button[data-dismiss]')!);

  click('Account');
  await screen.findByRole('heading', { level: 1, name: 'Account' });
  const refresh = button('Refresh');
  refresh.focus();
  await user.keyboard('{Enter}');
  await screen.findByRole('heading', { level: 1, name: 'Account' });
  expect(document.activeElement).toBe(screen.getByRole('heading', { level: 1, name: 'Account' }));
});

it('guards stale sessions, in-flight mutations, private SSH key paste, parallel 401 reads, and SignIn Refresh focus', async () => {
  const user = userEvent.setup();

  // 1. GET /session 503 after issuance -> Retry returns colleague -> shows "Your session changed."
  let issuedRetry = false;
  let failSession = false;
  serve((route) => {
    if (route === 'POST /me/tokens') {
      issuedRetry = true;
      failSession = true;
      return issued({ ...token, token: secret });
    }
    if (route === 'GET /me/tokens') {
      return Response.json({ items: issuedRetry ? [token] : [] });
    }
    if (issuedRetry && route === 'GET /session') {
      return failSession ? unavailable() : snapshot(colleague);
    }
  });
  page();
  await screen.findByText(admin.actorId);
  input('Token name', token.name);
  click('Create token');
  await screen.findByRole('button', { name: 'Retry' });
  failSession = false;
  click('Retry');
  await screen.findByText(colleague.actorId);
  await screen.findAllByText(/Your session changed/);

  // 2. DELETE /session 403 stale_session -> GET /status 503 hides stale Sign out.
  cleanup();
  let statusDown = false;
  serve((route) => {
    if (route === 'DELETE /session') {
      statusDown = true;
      return Response.json({ error: 'stale_session' }, { status: 403 });
    }
    if (statusDown && route === 'GET /status') {
      return unavailable();
    }
  });
  page();
  await screen.findByText(admin.actorId);
  click('Sign out');
  await screen.findByRole('button', { name: 'Retry' });
  expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
  await screen.findAllByText(/Your session changed\..*Could not verify access/);

  // 3. Switching teams while invitation-cancel 404 refresh or unverified member removal is in flight carries the warning without blocking navigation.
  cleanup();
  const otherTeam = { id: '7'.repeat(32), name: 'Platform', kind: 'shared' };
  const otherAccess = { revision: 1, members: [], invitations: [], automations: [] };
  const slowAccess = Promise.withResolvers<Response>();
  let cancelledInvite = false;
  const invite = access.invitations[0];
  expect(invite).toBeDefined();
  const inviteCalls = serve((route) => {
    if (route === 'GET /admin/spaces') {
      return Response.json({ items: [team, otherTeam] });
    }
    if (route === 'GET /admin/spaces/' + otherTeam.id + '/access') {
      return Response.json(otherAccess);
    }
    if (route === 'DELETE ' + managed + '/invitations/' + invite!.id) {
      cancelledInvite = true;
      return Response.json({ error: 'not_found' }, { status: 404 });
    }
    if (cancelledInvite && route === 'GET ' + managed + '/access') {
      return slowAccess.promise;
    }
  });
  page();
  await screen.findByText(admin.actorId);
  click('Manage spaces');
  await screen.findByRole('button', { name: 'Cancel invitation for east' });
  click('Cancel invitation for east');
  await vi.waitFor(() =>
    expect(inviteCalls.filter(({ route }) => route === 'GET ' + managed + '/access')).toHaveLength(
      2,
    ),
  );
  click('Platform');
  await screen.findAllByText(
    /This invitation is no longer pending\. Check Members in the original space/,
  );
  expect(inviteCalls.filter(({ route }) => route.includes(otherTeam.id))).toHaveLength(1);
  slowAccess.resolve(Response.json({ ...access, invitations: [] }));

  // 4. Switching teams while member removal or Add existing is in flight carries the warning, and Manage displays membershipId.
  cleanup();
  const slowDelete = Promise.withResolvers<Response>();
  const slowAdd = Promise.withResolvers<Response>();
  serve((route) => {
    if (route === 'GET /admin/spaces') {
      return Response.json({ items: [team, otherTeam] });
    }
    if (route === 'GET /admin/spaces/' + otherTeam.id + '/access') {
      return Response.json(otherAccess);
    }
    if (route === 'DELETE ' + managed + '/members/' + access.members[1]!.membershipId) {
      return slowDelete.promise;
    }
    if (route === 'POST ' + managed + '/members') {
      return slowAdd.promise;
    }
  });
  page();
  await screen.findByText(admin.actorId);
  click('Manage spaces');
  await screen.findByRole('button', { name: 'Remove south from Research' });
  expect(screen.getByText(access.members[1]!.membershipId)).toBeDefined();
  click('Remove south from Research');
  click('Platform');
  await screen.findAllByText(/The removal could not be confirmed\. Check the original list/);
  slowDelete.resolve(new Response(null, { status: 204 }));
  click('Research');
  await screen.findByLabelText('Member login');
  input('Member login', 'west');
  click('Add existing');
  click('Platform');
  await screen.findAllByText(/The change could not be confirmed\. Check the original list/);
  slowAdd.resolve(issued({ membershipId: '9'.repeat(32), actorId: '6'.repeat(32), login: 'west' }));

  // 5. Name and SSH key forms announce local validation errors via live alert, clear on edit, and submit once when valid.
  cleanup();
  const keyCalls = serve((route) => {
    if (route === 'POST /me/ssh-keys') {
      return issued({
        id: '5'.repeat(32),
        fingerprint: 'SHA256:' + 'k'.repeat(43),
        createdAt: token.createdAt,
      });
    }
  });
  page();
  await screen.findByText(admin.actorId);
  const tokenName = screen.getByLabelText('Token name');
  input('Token name', '   ');
  tokenName.focus();
  await user.keyboard('{Enter}');
  expect(screen.getByRole('alert').textContent).toMatch(/Use 1–80 characters/);
  expect(document.activeElement).toBe(tokenName);
  input('Token name', 'cli');
  expect(screen.queryByRole('alert')).toBeNull();
  click('Account');
  const keyField = await screen.findByLabelText('SSH public key');
  input('SSH public key', 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ synthetic');
  click('Add key');
  await screen.findAllByText(/single-line ssh-ed25519 public key/);
  expect(screen.getByRole('alert').textContent).toMatch(/single-line ssh-ed25519 public key/);
  expect(keyField.getAttribute('aria-invalid')).toBe('true');
  expect(document.activeElement).toBe(keyField);
  input(
    'SSH public key',
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey\n-----BEGIN OPENSSH PRIVATE KEY-----',
  );
  expect(keyField.getAttribute('aria-invalid')).not.toBe('true');
  expect(screen.queryByRole('alert')).toBeNull();
  click('Add key');
  await screen.findAllByText(/single-line ssh-ed25519 public key/);
  expect(screen.getByRole('alert').textContent).toMatch(/single-line ssh-ed25519 public key/);
  expect(document.activeElement).toBe(keyField);
  expect(keyCalls.filter(({ route }) => route === 'POST /me/ssh-keys')).toHaveLength(0);
  const validPublicKey =
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC synthetic';
  input('SSH public key', validPublicKey);
  expect(screen.queryByText(/single-line ssh-ed25519 public key/)).toBeNull();
  expect(screen.queryByRole('alert')).toBeNull();
  click('Add key');
  await screen.findAllByText('SSH key registered.');
  const keyPosts = keyCalls.filter(({ route }) => route === 'POST /me/ssh-keys');
  expect(keyPosts).toHaveLength(1);
  expect(keyPosts[0]?.init.body === JSON.stringify({ publicKey: validPublicKey })).toBe(true);

  // 6. Parallel Account read reacts immediately to 401 from either endpoint while sibling hangs, aborts sibling before /status resolves, and rechecks after visibilitychange.
  for (const failing of ['ssh-keys', 'tokens'] as const) {
    cleanup();
    const hidden = visibilityChange();
    const hanging = Promise.withResolvers<Response>();
    const holdStatus = Promise.withResolvers<Response>();
    let removedKey = false;
    let statusCalls = 0;
    let hangingSignal: AbortSignal | undefined;
    const keyId = '5'.repeat(32);
    const fingerprint = 'SHA256:' + 's'.repeat(43);
    serve((route, init) => {
      if (route === 'DELETE /me/ssh-keys/' + keyId) {
        removedKey = true;
        return new Response(null, { status: 204 });
      }
      if (route === 'GET /me/ssh-keys') {
        if (!removedKey) {
          return Response.json({
            items: [{ id: keyId, fingerprint, createdAt: token.createdAt }],
          });
        }
        if (failing === 'ssh-keys') {
          return unverified();
        }
        hangingSignal = init.signal ?? undefined;
        return hanging.promise;
      }
      if (route === 'GET /me/tokens') {
        if (!removedKey) {
          return Response.json({ items: [] });
        }
        if (failing === 'tokens') {
          return unverified();
        }
        hangingSignal = init.signal ?? undefined;
        return hanging.promise;
      }
      if (removedKey && route === 'GET /status') {
        statusCalls += 1;
        return statusCalls === 1 ? holdStatus.promise : unavailable();
      }
    });
    page();
    await screen.findByText(admin.actorId);
    click('Account');
    const removeKeyLabel = 'Remove key ' + fingerprint + ' from account north';
    await screen.findByRole('button', { name: removeKeyLabel });
    click(removeKeyLabel);
    await vi.waitFor(() => {
      expect(statusCalls).toBe(1);
      expect(hangingSignal?.aborted).toBe(true);
    });
    holdStatus.resolve(unavailable());
    await screen.findByRole('button', { name: 'Retry' });
    expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
    hidden(true);
    hidden(false);
    await vi.waitFor(() => expect(statusCalls).toBe(2));
    await screen.findByRole('button', { name: 'Retry' });
    expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
  }

  // 7. Keyboard Refresh, Account -> 401, Sign out, Sign in, Retry, Back to sign in, and initial /status Retry restore focus cleanly.
  for (const trigger of ['Refresh', 'Account', 'Sign out'] as const) {
    cleanup();
    let ended = false;
    serve((route) => {
      if (route === 'DELETE /session') {
        ended = true;
        return ok();
      }
      if (ended && (route === 'GET /session' || route === 'GET /spaces')) {
        return unverified();
      }
    });
    page();
    await screen.findByText(admin.actorId);
    if (trigger !== 'Sign out') {
      ended = true;
    }
    const control = button(trigger);
    control.focus();
    await user.keyboard('{Enter}');
    const signInHeading = await screen.findByRole('heading', { level: 1, name: 'Sign in' });
    expect(document.activeElement).toBe(signInHeading);
  }
  // Keyboard Sign in -> dashboard focuses the Personal heading; Retry after 503 focuses Account heading.
  cleanup();
  let signedInNow = false;
  let failOnce = false;
  serve((route) => {
    if (route === 'POST /session') {
      signedInNow = true;
      return snapshot(admin);
    }
    if (route === 'GET /session') {
      return signedInNow ? snapshot(admin) : unverified();
    }
    if (failOnce && route === 'GET /me/ssh-keys') {
      failOnce = false;
      return unavailable();
    }
  });
  page();
  await screen.findByLabelText('Login');
  input('Login', admin.login);
  const pwInput = screen.getByLabelText('Password');
  input('Password', password);
  pwInput.focus();
  await user.keyboard('{Enter}');
  const personalHeading = await screen.findByRole('heading', { level: 1, name: 'Personal' });
  expect(document.activeElement).toBe(personalHeading);
  failOnce = true;
  click('Account');
  const retryBtn = await screen.findByRole('button', { name: 'Retry' });
  retryBtn.focus();
  await user.keyboard('{Enter}');
  const accountHeading = await screen.findByRole('heading', { level: 1, name: 'Account' });
  expect(document.activeElement).toBe(accountHeading);
  // Keyboard Back to sign in from invitation form and keyboard Retry after initial /status failure both focus Sign in heading.
  cleanup();
  serve((route) => (route === 'GET /session' ? unverified() : undefined));
  history.replaceState(null, '', '/#invite=' + secret);
  page();
  const backButton = await screen.findByRole('button', { name: 'Back to sign in' });
  backButton.focus();
  await user.keyboard('{Enter}');
  const backHeading = await screen.findByRole('heading', { level: 1, name: 'Sign in' });
  expect(document.activeElement).toBe(backHeading);

  cleanup();
  let statusAttempts = 0;
  serve((route) => {
    if (route === 'GET /status') {
      statusAttempts += 1;
      return statusAttempts <= 2 ? unavailable() : Response.json(status);
    }
    if (route === 'GET /session') {
      return unverified();
    }
  });
  page();
  const initialRetry = await screen.findByRole('button', { name: 'Retry' });
  initialRetry.focus();
  await user.keyboard('{Enter}');
  const secondRetry = await screen.findByRole('button', { name: 'Retry' });
  expect(statusAttempts).toBe(2);
  expect(document.activeElement).toBe(secondRetry);
  await user.keyboard('{Enter}');
  const recoveredHeading = await screen.findByRole('heading', { level: 1, name: 'Sign in' });
  expect(document.activeElement).toBe(recoveredHeading);
});

it('verifies token removal symmetrically across Space and Account, shows non-secret IDs, handles Hub restart stale Sign out, and redacts secret DOM dumps', async () => {
  // 1. Navigating Space -> Account, Account -> original Space, and Account -> other Space during a lost token DELETE verifies the exact token ID and space boundary, and rows show non-secret IDs.
  const replacementToken = { ...token, id: '6'.repeat(32) };
  const sshKeyId = '5'.repeat(32);
  const fingerprint = 'SHA256:' + 's'.repeat(43);
  for (const dir of [
    'space-to-account',
    'account-to-space-deleted',
    'account-to-space-active',
    'account-to-other-space',
  ] as const) {
    cleanup();
    let deleted = false;
    serve((route) => {
      if (route === 'GET /me/tokens') {
        const items =
          deleted && (dir === 'space-to-account' || dir === 'account-to-space-deleted')
            ? [replacementToken]
            : [token];
        return Response.json({ items });
      }
      if (route === 'GET /me/ssh-keys') {
        return Response.json({
          items: [{ id: sshKeyId, fingerprint, createdAt: token.createdAt }],
        });
      }
      if (route === 'DELETE /me/tokens/' + token.id) {
        deleted = true;
        return Promise.reject(new Error('lost'));
      }
    });
    page();
    await screen.findByText(admin.actorId);
    expect(screen.getByText(token.id)).toBeDefined();
    if (dir === 'space-to-account') {
      click('Revoke token ' + token.name + ' in Personal (private)');
      click('Account');
      await screen.findAllByText(/That access is no longer active/);
      expect(screen.getByText(sshKeyId)).toBeDefined();
    } else if (dir === 'account-to-other-space') {
      click('Account');
      await screen.findByText(sshKeyId);
      click('Revoke token ' + token.name + ' in Personal (private)');
      click('Research (shared)');
      await screen.findByRole('heading', { level: 1, name: 'Research' });
      expect(button('Research (shared)').getAttribute('aria-current')).toBe('true');
      await screen.findAllByText(/The removal could not be confirmed\. Check the original list/);
      expect(screen.queryByText(/no longer active/)).toBeNull();
    } else {
      click('Account');
      await screen.findByText(sshKeyId);
      click('Revoke token ' + token.name + ' in Personal (private)');
      click('Personal (private)');
      await screen.findByRole('heading', { level: 1, name: 'Personal' });
      expect(button('Personal (private)').getAttribute('aria-current')).toBe('true');
      await screen.findAllByText(
        dir === 'account-to-space-active'
          ? /That access is still active/
          : /That access is no longer active/,
      );
    }
  }
  // Invitation rows in Manage also display their non-secret invitation ID.
  cleanup();
  serve();
  page();
  await screen.findByText(admin.actorId);
  click('Manage spaces');
  await screen.findByText(access.invitations[0]!.id);

  // 2. Hub restart (new runId, same storeId) followed by GET /session 503 hides dead Sign out, including when localStorage rotates mid-status.
  for (const rotateDuringStatus of [false, true] as const) {
    cleanup();
    localStorage.clear();
    let restarted = false;
    let statusHeld = false;
    const heldStatus = Promise.withResolvers<Response>();
    serve((route) => {
      if (restarted && route === 'GET /status') {
        if (rotateDuringStatus && !statusHeld) {
          statusHeld = true;
          return heldStatus.promise;
        }
        return Response.json({ ...status, runId: 'f'.repeat(32) });
      }
      if (restarted && route === 'GET /session') {
        return unavailable();
      }
    });
    page();
    await screen.findByText(admin.actorId);
    restarted = true;
    click('Refresh');
    if (rotateDuringStatus) {
      await vi.waitFor(() => expect(statusHeld).toBe(true));
      localStorage.setItem(marker, 'sibling-rotated-mid-status');
      heldStatus.resolve(Response.json({ ...status, runId: 'f'.repeat(32) }));
    }
    await screen.findByRole('button', { name: 'Retry' });
    expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
    expect(screen.getByText('f'.repeat(32))).toBeDefined();
  }

  // 3. Testing Library getElementError redacts code.secret from both document-root and secret-root failures.
  cleanup();
  serve((route) => {
    if (route === 'POST /me/tokens') {
      return issued({ ...token, token: secret });
    }
    if (route === 'GET /me/tokens') {
      return Response.json({ items: [token] });
    }
  });
  page();
  await screen.findByText(admin.actorId);
  input('Token name', token.name);
  click('Create token');
  await vi.waitFor(() =>
    expect(document.querySelector('code.secret')?.textContent === secret).toBe(true),
  );
  const secretEl = document.querySelector<HTMLElement>('code.secret')!;
  let docMessage = '';
  try {
    screen.getByText('nonexistent-marker');
  } catch (error) {
    docMessage = error instanceof Error ? error.message : '';
  }
  let rootMessage = '';
  try {
    within(secretEl).getByText('nonexistent-marker');
  } catch (error) {
    rootMessage = error instanceof Error ? error.message : '';
  }
  expect(docMessage.includes(secret)).toBe(false);
  expect(rootMessage.includes(secret)).toBe(false);
  expect(rootMessage.includes('[redacted secret]')).toBe(true);
});

it.each([
  'audit-down',
  'rejected-password',
  'pre-click-rotation',
  'pre-click-storage-audit-down',
  'colleague-swap',
  'colleague-swap-after-storage',
  'retry-from-problem-after-503',
  'storage-delete-503',
] as const)('handles concurrent two-tab Sign out reliably (%s)', async (mode) => {
  const holdPut = Promise.withResolvers<Response>();
  const putStarted = Promise.withResolvers<void>();
  let activeSession: typeof admin | typeof colleague | null = admin;
  let auditDown = false;
  let deleteFails = false;
  const calls = serve((route, init) => {
    if (route === 'GET /session') {
      if (auditDown) {
        return unavailable();
      }
      return activeSession ? snapshot(activeSession) : unverified();
    }
    if (route === 'POST /session') {
      activeSession = colleague;
      if (mode === 'colleague-swap' || mode === 'colleague-swap-after-storage') {
        auditDown = true;
      }
      return snapshot(colleague);
    }
    if (route === 'PUT /me/password') {
      putStarted.resolve();
      return holdPut.promise;
    }
    if (route === 'DELETE /session') {
      const csrf = header(init, 'X-CSRF-Token');
      if (deleteFails) {
        deleteFails = false;
        return unavailable();
      }
      if (!activeSession) {
        return unverified();
      }
      if (csrf !== activeSession.csrfToken) {
        return Response.json({ error: 'stale_session' }, { status: 403 });
      }
      activeSession = null;
      return ok();
    }
  });
  const tabA = open();
  await vi.waitFor(() => expect(tabA.snapshot().kind).toBe('dashboard'));
  const tabB = open();
  await vi.waitFor(() => expect(tabB.snapshot().kind).toBe('dashboard'));

  if (mode === 'pre-click-rotation') {
    localStorage.setItem(marker, 'rotated-before-click');
    const start = calls.length;
    act(() => tabB.changeCookie({ kind: 'logout' }));
    await vi.waitFor(() => expect(tabB.snapshot().kind).toBe('guest'));
    const after = calls.slice(start);
    expect(after.map(({ route }) => route)).toEqual(['DELETE /session']);
    expect(after[0]?.locked).toBe(true);
    expect(header(after[0]!.init, 'X-CSRF-Token') === admin.csrfToken).toBe(true);
    expect(localStorage.getItem(marker)).not.toBe('rotated-before-click');
    return;
  }

  if (mode === 'pre-click-storage-audit-down') {
    auditDown = true;
    localStorage.setItem(marker, 'tab-a-put-failed');
    act(() => {
      window.dispatchEvent(new StorageEvent('storage', { key: marker }));
    });
    await vi.waitFor(() => {
      const snap = tabB.snapshot();
      expect(snap.kind === 'problem' && snap.canSignOut).toBe(true);
    });
    const start = calls.length;
    act(() => tabB.changeCookie({ kind: 'logout' }));
    await vi.waitFor(() => expect(tabB.snapshot().kind).toBe('guest'));
    const after = calls.slice(start);
    expect(after.map(({ route }) => route)).toEqual(['DELETE /session']);
    expect(after[0]?.locked).toBe(true);
    expect(header(after[0]!.init, 'X-CSRF-Token') === admin.csrfToken).toBe(true);
    expect(localStorage.getItem(marker)).not.toBe('tab-a-put-failed');
    return;
  }

  if (mode === 'colleague-swap' || mode === 'colleague-swap-after-storage') {
    // Tab A switches to colleague, then audit fails while A is still signed in as colleague.
    activeSession = null;
    act(() => tabA.refresh());
    await vi.waitFor(() => expect(tabA.snapshot().kind).toBe('guest'));
    act(() => tabA.changeCookie({ kind: 'login', login: colleague.login, password }));
    await vi.waitFor(() => {
      const snap = tabA.snapshot();
      expect(snap.kind === 'problem' && snap.canSignOut).toBe(true);
    });
    const colleagueMarker = localStorage.getItem(marker);
    expect(colleagueMarker).not.toBeNull();
    if (mode === 'colleague-swap-after-storage') {
      // Deliver real StorageEvent so Tab B adopts colleagueMarker and lands on problem before clicking Sign out.
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await vi.waitFor(() => {
        const snap = tabB.snapshot();
        expect(snap.kind === 'problem' && snap.canSignOut).toBe(true);
      });
    }
    // Stale Tab B sends DELETE with admin's CSRF directly -> 403 stale_session without rotating marker or disturbing Tab A.
    const start = calls.length;
    act(() => tabB.changeCookie({ kind: 'logout' }));
    await vi.waitFor(() => {
      const snap = tabB.snapshot();
      expect(snap.kind === 'problem' && !snap.canSignOut).toBe(true);
    });
    const staleCalls = calls.slice(start);
    expect(staleCalls[0]?.route).toBe('DELETE /session');
    expect(staleCalls[0]?.locked).toBe(true);
    expect(header(staleCalls[0]!.init, 'X-CSRF-Token') === admin.csrfToken).toBe(true);
    expect(staleCalls.filter(({ route }) => route === 'DELETE /session')).toHaveLength(1);
    expect(localStorage.getItem(marker)).toBe(colleagueMarker);
    // Colleague in Tab A still has live Sign out and can end the colleague session while audit stays down.
    const snapA = tabA.snapshot();
    expect(snapA.kind === 'problem' && snapA.canSignOut).toBe(true);
    act(() => tabA.changeCookie({ kind: 'logout' }));
    await vi.waitFor(() => expect(tabA.snapshot().kind).toBe('guest'));
    expect(activeSession === null).toBe(true);
    // Delivering the logout StorageEvent to already-stale Tab B must never resurrect canSignOut.
    act(() => {
      window.dispatchEvent(new StorageEvent('storage', { key: marker }));
    });
    await vi.waitFor(() => {
      const snap = tabB.snapshot();
      expect(snap.kind === 'problem' && !snap.canSignOut).toBe(true);
    });
    return;
  }

  if (mode === 'retry-from-problem-after-503') {
    // Tab A switches to colleague; Tab B gets storage + 503, retries Sign out after DELETE 503 + GET 503, and second DELETE 403 must not rotate marker.
    activeSession = colleague;
    auditDown = true;
    localStorage.setItem(marker, 'colleague-generation');
    act(() => {
      window.dispatchEvent(new StorageEvent('storage', { key: marker }));
    });
    await vi.waitFor(() => {
      const snap = tabB.snapshot();
      expect(snap.kind === 'problem' && snap.canSignOut).toBe(true);
    });
    deleteFails = true;
    act(() => tabB.changeCookie({ kind: 'logout' }));
    await vi.waitFor(() => {
      const snap = tabB.snapshot();
      expect(
        snap.kind === 'problem' &&
          snap.canSignOut &&
          snap.message.includes('Could not confirm sign-out'),
      ).toBe(true);
    });
    const markerAfterFirst = localStorage.getItem(marker);
    expect(markerAfterFirst).not.toBe('colleague-generation');
    // Second Sign out attempt from problem gets 403 stale_session and must not pre-rotate marker.
    const start = calls.length;
    act(() => tabB.changeCookie({ kind: 'logout' }));
    await vi.waitFor(() => {
      const snap = tabB.snapshot();
      expect(snap.kind === 'problem' && !snap.canSignOut).toBe(true);
    });
    const retryCalls = calls.slice(start);
    expect(retryCalls[0]?.route).toBe('DELETE /session');
    expect(header(retryCalls[0]!.init, 'X-CSRF-Token') === admin.csrfToken).toBe(true);
    expect(localStorage.getItem(marker)).toBe(markerAfterFirst);
    return;
  }

  act(() =>
    tabA.changeCookie({
      kind: 'password',
      currentPassword: password,
      newPassword: password + '2',
    }),
  );
  await putStarted.promise;
  const markerAfterPut = localStorage.getItem(marker);
  expect(markerAfterPut).not.toBeNull();
  if (mode === 'storage-delete-503') {
    deleteFails = true;
  }
  const beforeLogout = calls.length;
  act(() => tabB.changeCookie({ kind: 'logout' }));
  if (mode === 'storage-delete-503') {
    act(() => {
      window.dispatchEvent(new StorageEvent('storage', { key: marker }));
    });
  }
  if (mode === 'audit-down') {
    auditDown = true;
    holdPut.resolve(unavailable());
  } else {
    holdPut.resolve(Response.json({ error: 'invalid_password' }, { status: 403 }));
  }
  if (mode === 'storage-delete-503') {
    await vi.waitFor(() => {
      const snap = tabB.snapshot();
      expect(
        snap.kind === 'dashboard' &&
          Boolean(snap.notice?.text.includes('Could not confirm sign-out')),
      ).toBe(true);
    });
    expect(localStorage.getItem(marker)).not.toBe(markerAfterPut);
  } else {
    await vi.waitFor(() => expect(tabB.snapshot().kind).toBe('guest'));
  }
  expect(calls.filter(({ route }) => route === 'PUT /me/password')).toHaveLength(1);
  const deleteCalls = calls.slice(beforeLogout).filter(({ route }) => route === 'DELETE /session');
  expect(deleteCalls).toHaveLength(1);
  expect(deleteCalls[0]?.locked).toBe(true);
  expect(header(deleteCalls[0]!.init, 'X-CSRF-Token') === admin.csrfToken).toBe(true);
});

it('detects Hub switch during cold start with or without localStorage change, and fails closed when upstream flaps', async () => {
  const hubB = { storeId: 'b'.repeat(32), runId: 'e'.repeat(32) };
  const colleagueB = { ...colleague, storeId: hubB.storeId };

  // 1. Cold start with empty localStorage where another tab wrote a marker during delayed initial GET /status.
  expect(localStorage.getItem(marker)).toBeNull();
  const initialStatus = Promise.withResolvers<Response>();
  let statusCount = 0;
  serve((route) => {
    if (route === 'GET /status') {
      statusCount += 1;
      return statusCount === 1 ? initialStatus.promise : Response.json(hubB);
    }
    if (route === 'GET /session') {
      return snapshot(colleagueB);
    }
  });
  page();
  localStorage.setItem(marker, 'other-tab-login');
  initialStatus.resolve(Response.json(status));
  await screen.findByText(colleagueB.actorId);
  expect(screen.getByText(hubB.storeId)).toBeDefined();
  await screen.findAllByText(/different Hub/);

  // 2. Upstream switches between initial GET /status (Hub A) and GET /session (Hub B) without any localStorage marker change.
  cleanup();
  let statusReads = 0;
  serve((route) => {
    if (route === 'GET /status') {
      statusReads += 1;
      return Response.json(statusReads === 1 ? status : hubB);
    }
    if (route === 'GET /session') {
      return snapshot(colleagueB);
    }
  });
  page();
  await screen.findByText(colleagueB.actorId);
  expect(screen.getByText(hubB.storeId)).toBeDefined();
  expect(screen.getByText(hubB.runId)).toBeDefined();
  expect(screen.queryByText(status.storeId)).toBeNull();
  await screen.findAllByText(/different Hub/);

  // 3. 1-hop flapping upstream (GET /status -> Hub A, GET /session -> Hub B, recheck GET /status -> Hub A) fails closed without opening Hub B under Hub A IDs.
  cleanup();
  serve((route) => {
    if (route === 'GET /status') {
      return Response.json(status);
    }
    if (route === 'GET /session') {
      return snapshot(colleagueB);
    }
  });
  page();
  await screen.findByRole('button', { name: 'Retry' });
  expect(screen.queryByText(colleagueB.actorId)).toBeNull();
  expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();

  // 4. 2-hop flapping upstream (status A -> session B -> status B -> session A) stops after 1 switch hop and fails closed to Retry.
  cleanup();
  let flapStatus = 0;
  let flapSession = 0;
  serve((route) => {
    if (route === 'GET /status') {
      flapStatus += 1;
      if (flapStatus > 2) {
        return unavailable();
      }
      return Response.json(flapStatus % 2 === 1 ? status : hubB);
    }
    if (route === 'GET /session') {
      flapSession += 1;
      return snapshot(flapSession % 2 === 1 ? colleagueB : admin);
    }
  });
  page();
  await screen.findByRole('button', { name: 'Retry' });
  expect(flapStatus).toBe(2);
  expect(flapSession).toBe(2);
  expect(screen.queryByText(admin.actorId)).toBeNull();
  expect(screen.queryByText(colleagueB.actorId)).toBeNull();
  expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();

  // 5. Alternating Hub A/A/B and B/B/A on GET /spaces stops after one switch instead of looping forever,
  // and the first recheck=true failure must not spend syncInvalidated before the second recheck=false failure.
  cleanup();
  localStorage.clear();
  let altStatus = 0;
  let altSession = 0;
  let altSpaces = 0;
  let markerOnSecondSpaces: string | null = null;
  serve((route) => {
    if (route === 'GET /status') {
      altStatus += 1;
      if (altStatus > 2) {
        return unavailable();
      }
      return Response.json(altStatus % 2 === 1 ? status : hubB);
    }
    if (route === 'GET /session') {
      altSession += 1;
      return snapshot(altSession % 2 === 1 ? admin : colleagueB);
    }
    if (route === 'GET /spaces') {
      altSpaces += 1;
      if (altSpaces === 2) {
        markerOnSecondSpaces = localStorage.getItem(marker);
      }
      return Response.json({ error: 'stale_session' }, { status: 403 });
    }
  });
  page();
  await screen.findByRole('button', { name: 'Retry' });
  expect(altStatus).toBe(2);
  expect(altSession).toBe(2);
  expect(altSpaces).toBe(2);
  expect(markerOnSecondSpaces).not.toBeNull();
  expect(localStorage.getItem(marker)).not.toBe(markerOnSecondSpaces);
  expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();

  // 6. Store switch detected during update() reveal-check hides Hub A dashboard immediately before GET /status or second GET /session resolves.
  cleanup();
  const holdSwitchStatus = Promise.withResolvers<Response>();
  const holdSwitchSession = Promise.withResolvers<Response>();
  let createdToken = false;
  let statusHeld = false;
  let revealChecks = 0;
  const switchCalls = serve((route) => {
    if (route === 'POST /me/tokens') {
      createdToken = true;
      return issued({ ...token, token: secret });
    }
    if (route === 'GET /me/tokens') {
      return Response.json({ items: createdToken ? [token] : [] });
    }
    if (createdToken && route === 'GET /status') {
      statusHeld = true;
      return holdSwitchStatus.promise;
    }
    if (createdToken && route === 'GET /session') {
      revealChecks += 1;
      return revealChecks === 1 ? snapshot(colleagueB) : holdSwitchSession.promise;
    }
  });
  page();
  await screen.findByText(admin.actorId);
  input('Token name', token.name);
  click('Create token');
  await vi.waitFor(() => expect(statusHeld).toBe(true));
  expect(screen.queryByText(admin.actorId)).toBeNull();
  expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
  expectSecretHidden(secret);
  holdSwitchStatus.resolve(Response.json(hubB));
  await vi.waitFor(() => expect(revealChecks).toBe(2));
  expect(screen.getByText(hubB.storeId)).toBeDefined();
  expect(screen.queryByText(admin.actorId)).toBeNull();
  expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
  expectSecretHidden(secret);
  holdSwitchSession.resolve(snapshot(colleagueB));
  await screen.findByText(colleagueB.actorId);
  await screen.findAllByText(/different Hub/);
  expect(switchCalls.filter(({ route }) => route === 'POST /me/tokens')).toHaveLength(1);
});

it('still sends DELETE /session, invalidates sibling windows, checks Hub switch on 401, and preserves outcomes when localStorage fails mid-session', async () => {
  const hubB = { storeId: 'e'.repeat(32), runId: 'f'.repeat(32) };

  // 1. Two visible windows: setItem throws QuotaExceededError while removeItem works -> sibling secret is hidden before DELETE resolves (both active copy() and passive StorageEvent).
  for (const checkMode of ['copy', 'storage'] as const) {
    cleanup();
    localStorage.clear();
    const copy = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: copy },
      configurable: true,
    });
    const pendingDelete = Promise.withResolvers<Response>();
    let issuedToken = false;
    let deleteStarted = false;
    const twoWindowCalls = serve((route) => {
      if (route === 'POST /me/tokens') {
        issuedToken = true;
        return issued({ ...token, token: secret });
      }
      if (route === 'GET /me/tokens') {
        return Response.json({ items: issuedToken ? [token] : [] });
      }
      if (route === 'DELETE /session') {
        deleteStarted = true;
        return pendingDelete.promise;
      }
    });
    const first = page();
    await screen.findByText(admin.actorId);
    input('Token name', token.name);
    click('Create token');
    await expectSecretVisible(secret);
    const revealed = first.snapshot();
    if (revealed.kind !== 'dashboard' || !revealed.secret) {
      throw new Error('Expected revealed secret in first window');
    }
    const second = open();
    await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('Quota exceeded', 'QuotaExceededError');
    });
    act(() => second.changeCookie({ kind: 'logout' }));
    await vi.waitFor(() => expect(deleteStarted).toBe(true));
    expect(localStorage.getItem(marker)).toBeNull();
    if (checkMode === 'copy') {
      await expect(first.copy(revealed.secret)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
    } else {
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      expect(safeView(first.snapshot())).toEqual({ kind: 'waiting' });
      expectSecretHidden(secret);
    }
    pendingDelete.resolve(ok());
    await vi.waitFor(() =>
      expect(safeView(second.snapshot())).toEqual({
        kind: 'problem',
        message: 'Signed out. Allow site storage in your browser and reload this page.',
        retry: false,
        canSignOut: false,
      }),
    );
    if (checkMode === 'storage') {
      await vi.waitFor(() =>
        expect(safeView(first.snapshot())).toEqual({
          kind: 'problem',
          message: 'Allow site storage in your browser and reload this page.',
          retry: false,
          canSignOut: false,
        }),
      );
    }
    const deletes = twoWindowCalls.filter(({ route }) => route === 'DELETE /session');
    expect(deletes).toHaveLength(1);
    expect(header(deletes[0]?.init, 'X-CSRF-Token') === admin.csrfToken).toBe(true);
    vi.restoreAllMocks();
    for (const close of stop.splice(0)) {
      close();
    }
  }

  // 2. Complete storage failure (setItem + removeItem both throw) warns to close other open windows on 204, 503, and 401 (same Hub, replaced Hub, status 503).
  for (const outcome of [
    '204',
    '503',
    '401-same-hub',
    '401-replaced-hub',
    '401-status-503',
  ] as const) {
    cleanup();
    localStorage.clear();
    let deleteSent = false;
    const calls = serve((route) => {
      if (route === 'DELETE /session') {
        deleteSent = true;
        if (outcome === '503') {
          return unavailable();
        }
        return outcome.startsWith('401') ? unverified() : ok();
      }
      if (deleteSent && route === 'GET /status') {
        if (outcome === '401-replaced-hub') {
          return Response.json(hubB);
        }
        if (outcome === '401-status-503') {
          return unavailable();
        }
        return Response.json({ ...status, runId: '9'.repeat(32) });
      }
    });
    page();
    await screen.findByText(admin.actorId);
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('Denied', 'SecurityError');
    });
    vi.spyOn(Storage.prototype, 'removeItem').mockImplementation(() => {
      throw new DOMException('Denied', 'SecurityError');
    });
    click('Sign out');
    const expectedMessage =
      outcome === '204'
        ? 'Signed out. Close any other open windows for this address. Allow site storage in your browser and reload this page.'
        : outcome === '401-same-hub'
          ? 'There is no active session. Close any other open windows for this address. Allow site storage in your browser and reload this page.'
          : outcome === '401-replaced-hub'
            ? 'This address now serves a different Hub. Check the Store ID before continuing. Close any other open windows for this address. Allow site storage in your browser and reload this page.'
            : 'Could not confirm sign-out. Check your session or sign out again. Close any other open windows for this address. Allow site storage in your browser and reload this page.';
    await screen.findByText(expectedMessage);
    if (outcome === '401-replaced-hub') {
      expect(screen.getByText(hubB.storeId)).toBeDefined();
      expect(screen.queryByText(/There is no active session/)).toBeNull();
    }
    const deletes = calls.filter(({ route }) => route === 'DELETE /session');
    expect(deletes).toHaveLength(1);
    expect(header(deletes[0]?.init, 'X-CSRF-Token') === admin.csrfToken).toBe(true);
    expect(screen.queryByText(admin.actorId)).toBeNull();
    vi.restoreAllMocks();
  }

  // 3. DELETE /session 401 under QuotaExceededError (removeItem works) checks GET /status without warning to close other windows.
  for (const mode of ['same-hub', 'replaced-hub', 'status-503'] as const) {
    cleanup();
    localStorage.clear();
    let deleteSent = false;
    const calls = serve((route) => {
      if (route === 'DELETE /session') {
        deleteSent = true;
        return unverified();
      }
      if (deleteSent && route === 'GET /status') {
        if (mode === 'replaced-hub') {
          return Response.json(hubB);
        }
        if (mode === 'status-503') {
          return unavailable();
        }
        return Response.json(status);
      }
    });
    page();
    await screen.findByText(admin.actorId);
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('Quota exceeded', 'QuotaExceededError');
    });
    click('Sign out');
    const expectedMessage =
      mode === 'same-hub'
        ? 'There is no active session. Allow site storage in your browser and reload this page.'
        : mode === 'replaced-hub'
          ? 'This address now serves a different Hub. Check the Store ID before continuing. Allow site storage in your browser and reload this page.'
          : 'Could not confirm sign-out. Check your session or sign out again. Allow site storage in your browser and reload this page.';
    await screen.findByText(expectedMessage);
    if (mode === 'replaced-hub') {
      expect(screen.getByText(hubB.storeId)).toBeDefined();
      expect(screen.queryByText(/There is no active session/)).toBeNull();
    }
    const deletes = calls.filter(({ route }) => route === 'DELETE /session');
    expect(deletes).toHaveLength(1);
    expect(header(deletes[0]?.init, 'X-CSRF-Token') === admin.csrfToken).toBe(true);
    vi.restoreAllMocks();
  }

  // 4. Sign out from problem view with 401 rotates marker immediately on restart, follow-up GET /session 503, Hub replacement, hidden tab, or late storage failure.
  for (const mode of [
    'restart-401',
    'restart-session-503',
    'replaced-hub',
    'hidden-tab',
    'late-storage-error',
  ] as const) {
    cleanup();
    localStorage.clear();
    const hidden = visibilityChange();
    const copy = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: copy },
      configurable: true,
    });
    const pendingDelete = Promise.withResolvers<Response>();
    let issuedToken = false;
    let hubDown = false;
    let hubRestarted = false;
    let deleteStarted = false;
    let sessionUnavailable = mode === 'restart-session-503';
    const restartCalls = serve((route) => {
      if (route === 'POST /me/tokens') {
        issuedToken = true;
        return issued({ ...token, token: secret });
      }
      if (route === 'GET /me/tokens') {
        return Response.json({ items: issuedToken ? [token] : [] });
      }
      if (hubDown && route === 'GET /spaces') {
        return unavailable();
      }
      if (hubRestarted && route === 'GET /status') {
        return Response.json(mode === 'replaced-hub' ? hubB : { ...status, runId: '9'.repeat(32) });
      }
      if (hubRestarted && route === 'DELETE /session') {
        deleteStarted = true;
        return mode === 'hidden-tab' || mode === 'late-storage-error'
          ? pendingDelete.promise
          : unverified();
      }
      if (hubRestarted && route === 'GET /session') {
        return sessionUnavailable ? unavailable() : unverified();
      }
    });
    const first = page();
    await screen.findByText(admin.actorId);
    input('Token name', token.name);
    click('Create token');
    await expectSecretVisible(secret);
    const revealed = first.snapshot();
    if (revealed.kind !== 'dashboard' || !revealed.secret) {
      throw new Error('Expected revealed secret');
    }
    const second = open();
    await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
    hubDown = true;
    act(() => second.navigate({ kind: 'account' }));
    await vi.waitFor(() =>
      expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', canSignOut: true }),
    );
    const markerBefore = localStorage.getItem(marker);
    hubDown = false;
    hubRestarted = true;
    act(() => second.changeCookie({ kind: 'logout' }));
    if (mode === 'hidden-tab') {
      await vi.waitFor(() => expect(deleteStarted).toBe(true));
      hidden(true);
      pendingDelete.resolve(unverified());
      await navigator.locks.request(marker, {}, () => Promise.resolve());
      expect(localStorage.getItem(marker)).not.toBe(markerBefore);
      await expect(first.copy(revealed.secret)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
    } else if (mode === 'late-storage-error') {
      await vi.waitFor(() => expect(deleteStarted).toBe(true));
      vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
      vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
      vi.spyOn(Storage.prototype, 'removeItem').mockImplementation(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
      pendingDelete.resolve(unverified());
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toEqual({
          kind: 'problem',
          message:
            'There is no active session. Close any other open windows for this address. Allow site storage in your browser and reload this page.',
          retry: false,
          canSignOut: false,
        }),
      );
    } else if (mode === 'restart-session-503') {
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({
          kind: 'problem',
          retry: true,
          canSignOut: false,
        }),
      );
      expect(localStorage.getItem(marker)).not.toBe(markerBefore);
      await expect(first.copy(revealed.secret)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
      sessionUnavailable = false;
      act(() => second.refresh());
      await vi.waitFor(() => expect(safeView(second.snapshot())).toMatchObject({ kind: 'guest' }));
    } else if (mode === 'replaced-hub') {
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({
          kind: 'guest',
          notice: { text: /different Hub/ },
        }),
      );
      expect(localStorage.getItem(marker)).not.toBe(markerBefore);
      await expect(first.copy(revealed.secret)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
    } else {
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({
          kind: 'guest',
          notice: { text: 'There is no active session.' },
        }),
      );
      expect(localStorage.getItem(marker)).not.toBe(markerBefore);
      await expect(first.copy(revealed.secret)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
    }
    expect(restartCalls.filter(({ route }) => route === 'DELETE /session')).toHaveLength(1);
    vi.restoreAllMocks();
    for (const close of stop.splice(0)) {
      close();
    }
  }

  // 5. Late getItem failures: during DELETE/PUT, once during hashchange, during follow-up GET /session, on hidden-tab return after 204, and during GET /status Hub switch; plus Web Locks SecurityError on logout.
  for (const kind of [
    'logout-204',
    'logout-503',
    'logout-204-invited',
    'logout-204-invited-once',
    'password-204',
    'password-503',
    'password-403-during-get-session',
    'password-503-during-get-session',
    'password-204-background-return',
    'logout-401-switch-during-status',
    'logout-locks-security-error',
  ] as const) {
    cleanup();
    localStorage.clear();
    const hidden = visibilityChange();
    const reply = Promise.withResolvers<Response>();
    const followUp = Promise.withResolvers<Response>();
    let sent = false;
    let followUpStarted = false;
    const calls = serve((route) => {
      if (route === 'DELETE /session' || route === 'PUT /me/password') {
        sent = true;
        return reply.promise;
      }
      if (
        sent &&
        (kind === 'password-403-during-get-session' ||
          kind === 'password-503-during-get-session') &&
        route === 'GET /session'
      ) {
        followUpStarted = true;
        return followUp.promise;
      }
      if (sent && kind === 'logout-401-switch-during-status' && route === 'GET /status') {
        followUpStarted = true;
        return followUp.promise;
      }
    });
    const client = page();
    await screen.findByText(admin.actorId);
    if (kind === 'logout-locks-security-error') {
      const prevLocks = navigator.locks;
      Object.defineProperty(navigator, 'locks', {
        configurable: true,
        value: {
          request: () => Promise.reject(new DOMException('Denied', 'SecurityError')),
        },
      });
      click('Sign out');
      await screen.findByText('Use a browser with Web Locks on HTTPS or localhost.');
      expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
      expect(calls.filter(({ route }) => route === 'DELETE /session')).toHaveLength(0);
      Object.defineProperty(navigator, 'locks', { value: prevLocks, configurable: true });
      vi.restoreAllMocks();
      continue;
    }
    act(() => {
      if (kind.startsWith('password')) {
        client.changeCookie({
          kind: 'password',
          currentPassword: password,
          newPassword: password + '2',
        });
      } else {
        client.changeCookie({ kind: 'logout' });
      }
    });
    await vi.waitFor(() => expect(sent).toBe(true));
    if (kind === 'password-204-background-return') {
      hidden(true);
      reply.resolve(ok());
      await navigator.locks.request(marker, {}, () => Promise.resolve());
      vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
      hidden(false);
      await screen.findByText(
        'Password changed. Sign in again. Allow site storage in your browser and reload this page.',
      );
      vi.restoreAllMocks();
      continue;
    }
    if (
      kind === 'password-403-during-get-session' ||
      kind === 'password-503-during-get-session' ||
      kind === 'logout-401-switch-during-status'
    ) {
      reply.resolve(
        kind === 'password-403-during-get-session'
          ? Response.json({ error: 'invalid_password' }, { status: 403 })
          : kind === 'password-503-during-get-session'
            ? unavailable()
            : unverified(),
      );
      await vi.waitFor(() => expect(followUpStarted).toBe(true));
      vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
      followUp.resolve(
        kind === 'logout-401-switch-during-status' ? Response.json(hubB) : snapshot(admin),
      );
      const expectedMessage =
        kind === 'password-403-during-get-session'
          ? 'The current password is incorrect. Allow site storage in your browser and reload this page.'
          : kind === 'password-503-during-get-session'
            ? 'The password change could not be confirmed. Sign out if needed and try signing in with the new password. If you cannot sign in, contact the local operator. Allow site storage in your browser and reload this page.'
            : 'This address now serves a different Hub. Check the Store ID before continuing. Allow site storage in your browser and reload this page.';
      await screen.findByText(expectedMessage);
      if (kind === 'logout-401-switch-during-status') {
        expect(screen.getByText(hubB.storeId)).toBeDefined();
      }
      vi.restoreAllMocks();
      continue;
    }
    if (kind === 'logout-204-invited-once') {
      vi.spyOn(Storage.prototype, 'getItem').mockImplementationOnce(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
    } else {
      vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
    }
    if (kind === 'logout-204-invited' || kind === 'logout-204-invited-once') {
      const unwatch = watchInvitations(client);
      history.replaceState(null, '', '/#invite=' + secret);
      act(() => {
        window.dispatchEvent(new HashChangeEvent('hashchange'));
      });
      unwatch();
      await screen.findByText(
        'Allow site storage in your browser, then open the invitation link again.',
      );
    }
    reply.resolve(kind.endsWith('503') ? unavailable() : ok());
    const expectedMessage =
      kind === 'logout-204'
        ? 'Signed out. Allow site storage in your browser and reload this page.'
        : kind === 'logout-503'
          ? 'Could not confirm sign-out. Check your session or sign out again. Allow site storage in your browser and reload this page.'
          : kind === 'logout-204-invited' || kind === 'logout-204-invited-once'
            ? 'Signed out. Allow site storage in your browser, then open the invitation link again.'
            : kind === 'password-204'
              ? 'Password changed. Sign in again. Allow site storage in your browser and reload this page.'
              : 'The password change could not be confirmed. Sign out if needed and try signing in with the new password. If you cannot sign in, contact the local operator. Allow site storage in your browser and reload this page.';
    await screen.findByText(expectedMessage);
    vi.restoreAllMocks();
  }

  // 6. Preserves uncertain password recovery across concurrent hashchange, and preserves issue/login/invitation-400 guidance on late storage failure.
  for (const mode of [
    'password-503-hashchange-401',
    'password-503-hashchange-storage',
    'issue-201-storage',
    'login-200-storage',
    'accept-400-storage',
  ] as const) {
    cleanup();
    localStorage.clear();
    const pending = Promise.withResolvers<Response>();
    let started = false;
    let passwordSent = false;
    let signedIn = false;
    serve((route) => {
      if (mode.startsWith('password-503-hashchange')) {
        if (route === 'PUT /me/password') {
          passwordSent = true;
          return unavailable();
        }
        if (passwordSent && route === 'GET /session') {
          if (!started) {
            started = true;
            return pending.promise;
          }
          return unverified();
        }
      } else if (mode === 'issue-201-storage') {
        if (route === 'POST /me/tokens') {
          started = true;
          return pending.promise;
        }
      } else if (mode === 'login-200-storage') {
        if (route === 'GET /session') {
          if (!signedIn) {
            return unverified();
          }
          started = true;
          return pending.promise;
        }
        if (route === 'POST /session') {
          signedIn = true;
          return snapshot(admin);
        }
      } else if (mode === 'accept-400-storage') {
        if (route === 'GET /session') {
          return unverified();
        }
        if (route === 'POST /invitations/accept') {
          started = true;
          return pending.promise;
        }
      }
    });
    if (mode === 'accept-400-storage') {
      history.replaceState(null, '', '/#invite=' + secret);
    }
    const client = page();
    if (mode === 'login-200-storage') {
      await screen.findByLabelText('Login');
      input('Login', admin.login);
      input('Password', password);
      click('Sign in');
      await vi.waitFor(() => expect(started).toBe(true));
      vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
      pending.resolve(snapshot(admin));
      await screen.findByText(
        'Could not confirm sign-in. Check your session and try again. Allow site storage in your browser and reload this page.',
      );
    } else if (mode === 'accept-400-storage') {
      await screen.findByLabelText('New password');
      input('New password', password);
      input('Confirm new password', password);
      click('Accept invitation');
      await vi.waitFor(() => expect(started).toBe(true));
      vi.spyOn(Storage.prototype, 'getItem').mockImplementationOnce(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
      pending.resolve(Response.json({ error: 'invalid_request' }, { status: 400 }));
      await screen.findByText(
        'Choose a different password. Avoid your agreed login and repeated copies of one character. Allow site storage in your browser, then open the invitation link again.',
      );
    } else if (mode === 'issue-201-storage') {
      await screen.findByText(admin.actorId);
      input('Token name', token.name);
      click('Create token');
      await vi.waitFor(() => expect(started).toBe(true));
      vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
      pending.resolve(issued({ ...token, token: secret }));
      await screen.findByText(
        'The result could not be verified. Check the list, revoke any unwanted access and create a replacement. Allow site storage in your browser and reload this page.',
      );
      expectSecretHidden(secret);
    } else {
      await screen.findByText(admin.actorId);
      act(() =>
        client.changeCookie({
          kind: 'password',
          currentPassword: password,
          newPassword: password + '2',
        }),
      );
      await vi.waitFor(() => expect(started).toBe(true));
      if (mode === 'password-503-hashchange-storage') {
        vi.spyOn(Storage.prototype, 'getItem').mockImplementationOnce(() => {
          throw new DOMException('Denied', 'SecurityError');
        });
      }
      const unwatch = watchInvitations(client);
      history.replaceState(null, '', '/#invite=' + secret);
      act(() => {
        window.dispatchEvent(new HashChangeEvent('hashchange'));
      });
      unwatch();
      if (mode === 'password-503-hashchange-storage') {
        await screen.findByText(
          'The password change could not be confirmed. Sign out if needed and try signing in with the new password. If you cannot sign in, contact the local operator. Allow site storage in your browser, then open the invitation link again.',
        );
        pending.resolve(unverified());
      } else {
        pending.resolve(unverified());
        await screen.findByRole('button', { name: 'Accept invitation' });
        await screen.findByText(
          'The password change could not be confirmed. Sign out if needed and try signing in with the new password. If you cannot sign in, contact the local operator.',
        );
      }
    }
    vi.restoreAllMocks();
  }
});

it('does not install a session or schedule expiry timers after disconnecting during readSession return hop', async () => {
  for (const mode of ['normal', 'last-second'] as const) {
    vi.useFakeTimers();
    localStorage.clear();
    const pending = Promise.withResolvers<Response>();
    const calls = serve((route) => (route === 'GET /session' ? pending.promise : undefined));
    const client = new Client(null);
    const disconnect = client.connect(status, vi.fn(), sessionMarker());
    await vi.advanceTimersByTimeAsync(0);
    expect(calls.map(({ route }) => route)).toEqual(['GET /session']);

    // Intercept readSession()'s synchronous this.current(signal) check right before
    // `return { ok: true, session }`, and disconnect in the microtask strictly before
    // recheck() resumes after `await this.readSession(signal)`.
    let disconnected = false;
    const spy = vi.spyOn(Storage.prototype, 'getItem').mockImplementation(function (
      this: Storage,
      key: string,
    ) {
      spy.mockRestore();
      queueMicrotask(() => {
        disconnected = true;
        disconnect();
      });
      return this.getItem(key);
    });

    const body =
      mode === 'last-second'
        ? { ...admin, expiresAt: new Date(serverStart + 900).toISOString() }
        : { ...admin, expiresAt: new Date(serverStart + 60_000).toISOString() };
    pending.resolve(snapshot(body, new Date(serverStart)));
    await vi.advanceTimersByTimeAsync(0);
    expect(disconnected).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
    expect(client.snapshot().kind).toBe('waiting');
    expect(calls.map(({ route }) => route)).toEqual(['GET /session']);
    await vi.advanceTimersByTimeAsync(5000);
    expect(calls.map(({ route }) => route)).toEqual(['GET /session']);
    vi.useRealTimers();
  }
});

it.each([
  'refresh-restart',
  'refresh-remote-revoke',
  'refresh-200-session-swap',
  'navigate-401-restart',
  'navigate-401-status-503-retry',
  'navigate-403-session-swap',
  'password-preflight-401-restart',
  'password-preflight-401-revoke',
  'issued-verify-401-restart',
  'issued-verify-401-revoke',
  'readsession-store-switch',
  'stale-quota-remove-fallback',
  'restart-getItem-warn-others',
  'navigate-401-getItem-warn-others',
  'change-401-getItem-warn-others',
  'recheck-stale-getItem-warn-others',
  'readsession-switch-getItem-warn-others',
  'readsession-same-store-swap-getItem-warn-others',
  'recheck-null-marker-503-retry',
  'logout-problem-503-retry-restart',
  'logout-stale-marker-503-retry-colleague',
  'dashboard-logout-403-503-retry-colleague',
  'password-403-503-retry-colleague',
  'logout-403-forbidden-401-status-503',
  'logout-403-session-swap',
  'logout-403-null-marker-restores-marker',
  'logout-403-null-marker-hub-switch',
  'failed-recheck-false-invalidates-sibling',
  'failed-recheck-false-hidden-under-lock',
  'failed-recheck-false-unhide-under-lock',
  'failed-recheck-false-locks-denied-warn-others',
  'failed-recheck-false-contended-sibling-swap',
  'navigate-401-hidden-under-lock',
  'navigate-403-hidden-under-lock-preserves-notice',
  'failed-recheck-false-hub-switch-via-storage',
  'recheck-true-does-not-spend-sync-invalidated',
  'sibling-relogin-503-retry',
  'logout-403-then-401',
  'logout-401-external-marker-swap',
] as const)(
  'invalidates sibling windows on Hub restart and dead sessions without clobbering newer markers (%s)',
  async (mode) => {
    localStorage.clear();
    const copy = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: copy },
      configurable: true,
    });
    const restartedStatus = { ...status, runId: '9'.repeat(32) };
    const hubB = { storeId: 'b'.repeat(32), runId: 'e'.repeat(32) };
    const colleagueB: Session = { ...colleague, storeId: hubB.storeId };
    const secondToken = { ...token, id: 'e'.repeat(32), name: 'Second' };
    let currentStatus = status;
    let active: Session | null = admin;
    let issuedToken = false;
    let issuedSecondToken = false;
    let failAccountRead: 'unauthenticated' | 'stale' | false = false;
    let holdAccountRead = false;
    let accountReadHeld = false;
    let holdNextSpaces = false;
    let spacesHeld = false;
    let holdNextTokenPost = false;
    let tokenPostHeld = false;
    let statusUnavailable = false;
    let sessionUnavailable = false;
    let failDelete: 'unavailable' | 'forbidden' | 'stale' | false = false;
    let failPassword = false;
    let deleteStarted = false;
    let holdNextSession = false;
    let sessionHeld = false;
    let holdNextStatus = false;
    let statusHeld = false;
    let switchSessionOnNextRead = false;
    let restartOnNextSession = false;
    let revokeOnNextSession = false;
    const pendingDelete = Promise.withResolvers<Response>();
    const pendingSession = Promise.withResolvers<Response>();
    const pendingStatus = Promise.withResolvers<Response>();
    let pendingSpaces = Promise.withResolvers<Response>();
    const pendingAccountRead = Promise.withResolvers<Response>();
    const pendingTokenPost = Promise.withResolvers<Response>();
    serve((route, init) => {
      if (route === 'GET /status') {
        if (holdNextStatus && !statusHeld) {
          statusHeld = true;
          return pendingStatus.promise;
        }
        return statusUnavailable ? unavailable() : Response.json(currentStatus);
      }
      if (route === 'GET /session') {
        if (holdNextSession && !sessionHeld) {
          sessionHeld = true;
          return pendingSession.promise;
        }
        if (switchSessionOnNextRead) {
          switchSessionOnNextRead = false;
          currentStatus = hubB;
          active = colleagueB;
          holdNextStatus = true;
          return snapshot(colleagueB);
        }
        if (restartOnNextSession) {
          restartOnNextSession = false;
          currentStatus = restartedStatus;
          active = null;
          return unverified();
        }
        if (revokeOnNextSession) {
          revokeOnNextSession = false;
          active = null;
          statusUnavailable = true;
          return unverified();
        }
        if (sessionUnavailable) {
          return unavailable();
        }
        return active ? snapshot(active) : unverified();
      }
      if (route === 'POST /me/tokens') {
        if (holdNextTokenPost && !tokenPostHeld) {
          tokenPostHeld = true;
          return pendingTokenPost.promise;
        }
        if (!issuedToken) {
          issuedToken = true;
          return issued({ ...token, token: secret });
        }
        issuedSecondToken = true;
        if (mode === 'issued-verify-401-restart') {
          restartOnNextSession = true;
        } else if (mode === 'issued-verify-401-revoke') {
          revokeOnNextSession = true;
        }
        return issued({ ...secondToken, token: 'z'.repeat(43) });
      }
      if (route === 'GET /me/tokens') {
        if (holdAccountRead && !accountReadHeld) {
          accountReadHeld = true;
          return pendingAccountRead.promise;
        }
        if (failAccountRead === 'unauthenticated') {
          return unverified();
        }
        if (
          failAccountRead === 'stale' &&
          active &&
          header(init, 'X-CSRF-Token') !== active.csrfToken
        ) {
          return Response.json({ error: 'stale_session' }, { status: 403 });
        }
        return Response.json({
          items: [...(issuedToken ? [token] : []), ...(issuedSecondToken ? [secondToken] : [])],
        });
      }
      if (route === 'GET /spaces') {
        if (holdNextSpaces && !spacesHeld) {
          spacesHeld = true;
          return pendingSpaces.promise;
        }
        if (failAccountRead === 'unauthenticated') {
          return unverified();
        }
        if (sessionUnavailable) {
          return unavailable();
        }
        return Response.json({ items: [personal, shared] });
      }
      if (route === 'DELETE /session') {
        deleteStarted = true;
        if (failDelete === 'unavailable') {
          return unavailable();
        }
        if (failDelete === 'forbidden') {
          return Response.json({ error: 'forbidden' }, { status: 403 });
        }
        if (failDelete === 'stale') {
          return Response.json({ error: 'stale_session' }, { status: 403 });
        }
        if (mode === 'logout-401-external-marker-swap') {
          return pendingDelete.promise;
        }
        if (mode === 'logout-403-then-401') {
          const sentCsrf = header(init, 'X-CSRF-Token');
          if (active && sentCsrf !== active.csrfToken) {
            active = null;
            return Response.json({ error: 'stale_session' }, { status: 403 });
          }
        }
        active = null;
        return ok();
      }
      if (route === 'PUT /me/password') {
        if (failPassword) {
          active = colleague;
          statusUnavailable = true;
          return Response.json({ error: 'stale_session' }, { status: 403 });
        }
        active = null;
        return ok();
      }
    });

    const openRevealedPair = async () => {
      const first = page();
      await screen.findByText(admin.actorId);
      input('Token name', token.name);
      click('Create token');
      await expectSecretVisible(secret);
      const revealed = first.snapshot();
      if (revealed.kind !== 'dashboard' || !revealed.secret) {
        throw new Error('Expected revealed secret');
      }
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      const markerBefore = localStorage.getItem(marker);
      expect(markerBefore).not.toBeNull();
      return { first, second, revealed: revealed.secret, markerBefore };
    };

    if (
      mode === 'refresh-restart' ||
      mode === 'refresh-remote-revoke' ||
      mode === 'refresh-200-session-swap' ||
      mode === 'navigate-401-restart' ||
      mode === 'navigate-401-status-503-retry' ||
      mode === 'navigate-403-session-swap' ||
      mode === 'password-preflight-401-restart' ||
      mode === 'password-preflight-401-revoke' ||
      mode === 'issued-verify-401-restart' ||
      mode === 'issued-verify-401-revoke' ||
      mode === 'readsession-store-switch'
    ) {
      const { first, second, revealed, markerBefore } = await openRevealedPair();
      if (mode === 'refresh-restart') {
        currentStatus = restartedStatus;
        active = null;
        holdNextSession = true;
        act(() => second.refresh());
        await vi.waitFor(() => expect(sessionHeld).toBe(true));
        // Prove checkStore() invalidates sibling windows before GET /session resolves.
        const markerDuringSession = localStorage.getItem(marker);
        expect(markerDuringSession).not.toBe(markerBefore);
        await expect(first.copy(revealed)).rejects.toThrow('Access changed');
        expect(copy.mock.calls.length).toBe(0);
        expectSecretHidden(secret);
        pendingSession.resolve(unverified());
        await vi.waitFor(() => expect(second.snapshot().kind).toBe('guest'));
        act(() => {
          window.dispatchEvent(new StorageEvent('storage', { key: marker }));
        });
        await vi.waitFor(() => expect(first.snapshot().kind).toBe('guest'));
        expect(localStorage.getItem(marker)).toBe(markerDuringSession);
        return;
      }

      if (mode === 'readsession-store-switch') {
        switchSessionOnNextRead = true;
        act(() => second.refresh());
        await vi.waitFor(() => expect(statusHeld).toBe(true));
        // Prove readSession() invalidates sibling windows before checkStore()'s GET /status resolves.
        const markerDuringStatus = localStorage.getItem(marker);
        expect(markerDuringStatus).not.toBe(markerBefore);
        await expect(first.copy(revealed)).rejects.toThrow('Access changed');
        expect(copy.mock.calls.length).toBe(0);
        expectSecretHidden(secret);
        pendingStatus.resolve(Response.json(hubB));
        await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
        act(() => {
          window.dispatchEvent(new StorageEvent('storage', { key: marker }));
        });
        await vi.waitFor(() => expect(first.snapshot().kind).toBe('dashboard'));
        expect(localStorage.getItem(marker)).toBe(markerDuringStatus);
        return;
      }

      if (mode === 'refresh-remote-revoke') {
        // Keep runId unchanged so only !read.session can rotate the marker.
        active = null;
        act(() => second.refresh());
      } else if (mode === 'refresh-200-session-swap') {
        // Keep storeId, runId, and marker unchanged while the cookie swaps to colleague.
        active = colleague;
        act(() => second.refresh());
      } else if (mode === 'navigate-401-restart') {
        currentStatus = restartedStatus;
        active = null;
        failAccountRead = 'unauthenticated';
        act(() => second.navigate({ kind: 'account' }));
      } else if (mode === 'navigate-403-session-swap') {
        // Keep storeId, runId, and marker unchanged while the cookie swaps to colleague and protected reads return 403 stale_session.
        active = colleague;
        failAccountRead = 'stale';
        act(() => second.navigate({ kind: 'account' }));
      } else if (mode === 'navigate-401-status-503-retry') {
        currentStatus = restartedStatus;
        active = null;
        failAccountRead = 'unauthenticated';
        statusUnavailable = true;
        act(() => second.navigate({ kind: 'account' }));
        await vi.waitFor(() =>
          expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', retry: true }),
        );
        // Confirmed 401 must invalidate the sibling marker immediately even when /status is 503.
        const markerDuring503 = localStorage.getItem(marker);
        expect(markerDuring503).not.toBe(markerBefore);
        await expect(first.copy(revealed)).rejects.toThrow('Access changed');
        expect(copy.mock.calls.length).toBe(0);
        expectSecretHidden(secret);
        statusUnavailable = false;
        act(() => second.refresh());
        await vi.waitFor(() => expect(second.snapshot().kind).toBe('guest'));
        // Retry must not double-rotate a marker that was already invalidated before /status failed.
        expect(localStorage.getItem(marker)).toBe(markerDuring503);
        act(() => first.refresh());
        await vi.waitFor(() => expect(first.snapshot().kind).toBe('guest'));
        expect(localStorage.getItem(marker)).toBe(markerDuring503);
        return;
      } else if (
        mode === 'password-preflight-401-restart' ||
        mode === 'password-preflight-401-revoke'
      ) {
        if (mode === 'password-preflight-401-restart') {
          currentStatus = restartedStatus;
        } else {
          // Keep runId unchanged and fail /status so invalidation must happen immediately on 401.
          statusUnavailable = true;
        }
        active = null;
        act(() =>
          second.changeCookie({
            kind: 'password',
            currentPassword: password,
            newPassword: password + '2',
          }),
        );
      } else if (mode === 'issued-verify-401-restart' || mode === 'issued-verify-401-revoke') {
        act(() => second.change({ kind: 'token', name: secondToken.name }));
      }

      const immediateProblem =
        mode === 'password-preflight-401-revoke' || mode === 'issued-verify-401-revoke';
      const switchedToColleague =
        mode === 'refresh-200-session-swap' || mode === 'navigate-403-session-swap';
      await vi.waitFor(() => {
        const view = second.snapshot();
        if (immediateProblem) {
          expect(view.kind).toBe('problem');
        } else if (switchedToColleague) {
          expect(view.kind).toBe('dashboard');
          if (view.kind === 'dashboard') {
            expect(view.session.actorId).toBe(colleague.actorId);
          }
        } else {
          expect(view.kind).toBe('guest');
        }
      });
      const markerAfter = localStorage.getItem(marker);
      expect(markerAfter).not.toBe(markerBefore);
      await expect(first.copy(revealed)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
      if (immediateProblem) {
        statusUnavailable = false;
        act(() => first.refresh());
      } else {
        act(() => {
          window.dispatchEvent(new StorageEvent('storage', { key: marker }));
        });
      }
      await vi.waitFor(() => {
        const view = first.snapshot();
        if (switchedToColleague) {
          expect(view.kind).toBe('dashboard');
          if (view.kind === 'dashboard') {
            expect(view.session.actorId).toBe(colleague.actorId);
          }
        } else {
          expect(view.kind).toBe('guest');
        }
      });
      expect(localStorage.getItem(marker)).toBe(markerAfter);
      return;
    }

    if (mode === 'stale-quota-remove-fallback') {
      const { first, second, revealed } = await openRevealedPair();
      failAccountRead = 'unauthenticated';
      active = null;
      vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
        throw new DOMException('Quota exceeded', 'QuotaExceededError');
      });
      act(() => second.navigate({ kind: 'account' }));
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toEqual({
          kind: 'problem',
          message: 'Allow site storage in your browser and reload this page.',
          retry: false,
          canSignOut: false,
        }),
      );
      expect(localStorage.getItem(marker)).toBeNull();
      await expect(first.copy(revealed)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
      vi.restoreAllMocks();
      return;
    }

    if (
      mode === 'restart-getItem-warn-others' ||
      mode === 'navigate-401-getItem-warn-others' ||
      mode === 'change-401-getItem-warn-others' ||
      mode === 'recheck-stale-getItem-warn-others' ||
      mode === 'readsession-switch-getItem-warn-others' ||
      mode === 'readsession-same-store-swap-getItem-warn-others'
    ) {
      const { second } = await openRevealedPair();
      if (mode === 'restart-getItem-warn-others') {
        currentStatus = restartedStatus;
        active = null;
        holdNextStatus = true;
        act(() => second.refresh());
        await vi.waitFor(() => expect(statusHeld).toBe(true));
        vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
          throw new DOMException('Denied', 'SecurityError');
        });
        pendingStatus.resolve(Response.json(restartedStatus));
      } else if (mode === 'navigate-401-getItem-warn-others') {
        holdAccountRead = true;
        act(() => second.navigate({ kind: 'account' }));
        await vi.waitFor(() => expect(accountReadHeld).toBe(true));
        vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
          throw new DOMException('Denied', 'SecurityError');
        });
        pendingAccountRead.resolve(unverified());
      } else if (mode === 'change-401-getItem-warn-others') {
        holdNextTokenPost = true;
        act(() => second.change({ kind: 'token', name: secondToken.name }));
        await vi.waitFor(() => expect(tokenPostHeld).toBe(true));
        vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
          throw new DOMException('Denied', 'SecurityError');
        });
        pendingTokenPost.resolve(unverified());
      } else if (mode === 'recheck-stale-getItem-warn-others') {
        // Succeed in failed()'s current() check, then fail getItem() inside recheck() so storageBlocked() must rely on staleSession && ownsMarker().
        const currentMarker = localStorage.getItem(marker);
        holdAccountRead = true;
        act(() => second.navigate({ kind: 'account' }));
        await vi.waitFor(() => expect(accountReadHeld).toBe(true));
        vi.spyOn(Storage.prototype, 'getItem')
          .mockImplementationOnce(() => currentMarker)
          .mockImplementation(() => {
            throw new DOMException('Denied', 'SecurityError');
          });
        pendingAccountRead.resolve(unverified());
      } else if (mode === 'readsession-switch-getItem-warn-others') {
        holdNextSession = true;
        act(() => second.refresh());
        await vi.waitFor(() => expect(sessionHeld).toBe(true));
        vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
          throw new DOMException('Denied', 'SecurityError');
        });
        pendingSession.resolve(snapshot(colleagueB));
      } else {
        holdNextSession = true;
        act(() => second.refresh());
        await vi.waitFor(() => expect(sessionHeld).toBe(true));
        vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
          throw new DOMException('Denied', 'SecurityError');
        });
        pendingSession.resolve(snapshot(colleague));
      }
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toEqual({
          kind: 'problem',
          message:
            'Close any other open windows for this address. Allow site storage in your browser and reload this page.',
          retry: false,
          canSignOut: false,
        }),
      );
      vi.restoreAllMocks();
      return;
    }

    if (mode === 'recheck-null-marker-503-retry') {
      page();
      await screen.findByText(admin.actorId);
      statusUnavailable = true;
      localStorage.removeItem(marker);
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await screen.findByRole('button', { name: 'Retry' });
      const adoptedMarker = localStorage.getItem(marker);
      expect(adoptedMarker).not.toBeNull();
      // Hub restarts and a fresh sibling adopts adoptedMarker under colleague; second's Retry must not overwrite it.
      statusUnavailable = false;
      currentStatus = restartedStatus;
      active = colleague;
      const first = open();
      await vi.waitFor(() => expect(first.snapshot().kind).toBe('dashboard'));
      expect(localStorage.getItem(marker)).toBe(adoptedMarker);
      click('Retry');
      await screen.findByText(colleague.actorId);
      expect(localStorage.getItem(marker)).toBe(adoptedMarker);
      return;
    }

    if (mode === 'logout-problem-503-retry-restart') {
      const first = page();
      await screen.findByText(admin.actorId);
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      sessionUnavailable = true;
      act(() => second.navigate({ kind: 'account' }));
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', canSignOut: true }),
      );
      const markerBefore = localStorage.getItem(marker);
      failDelete = 'unavailable';
      act(() => second.changeCookie({ kind: 'logout' }));
      await vi.waitFor(() => expect(localStorage.getItem(marker)).not.toBe(markerBefore));
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', retry: true }),
      );
      const markerAfter503 = localStorage.getItem(marker);
      // Hub recovers while admin is still active; first syncs to markerAfter503 and reveals a token.
      sessionUnavailable = false;
      failDelete = false;
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await screen.findByText(admin.actorId);
      input('Token name', token.name);
      click('Create token');
      await expectSecretVisible(secret);
      const revealed = first.snapshot();
      if (revealed.kind !== 'dashboard' || !revealed.secret) {
        throw new Error('Expected revealed secret');
      }
      // Hub restarts; second clicks Retry and must still own markerAfter503 to invalidate first.
      currentStatus = restartedStatus;
      active = null;
      act(() => second.refresh());
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('guest'));
      expect(localStorage.getItem(marker)).not.toBe(markerAfter503);
      await expect(first.copy(revealed.secret)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
      return;
    }

    if (mode === 'logout-stale-marker-503-retry-colleague') {
      // Unowned problem-view logout hitting 503 must rotate the marker without claiming ownership of the new marker.
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      active = colleague;
      const colleagueMarker = 'colleague-marker-before-503';
      localStorage.setItem(marker, colleagueMarker);
      const first = page();
      await screen.findByText(colleague.actorId);
      sessionUnavailable = true;
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', canSignOut: true }),
      );
      failDelete = 'unavailable';
      act(() => second.changeCookie({ kind: 'logout' }));
      await vi.waitFor(() => expect(localStorage.getItem(marker)).not.toBe(colleagueMarker));
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', retry: true }),
      );
      const markerAfter503 = localStorage.getItem(marker);
      // Hub recovers under colleague; first syncs to markerAfter503 and reveals a token.
      sessionUnavailable = false;
      failDelete = false;
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await screen.findByText(colleague.actorId);
      input('Token name', token.name);
      click('Create token');
      await expectSecretVisible(secret);
      const revealed = first.snapshot();
      if (revealed.kind !== 'dashboard' || !revealed.secret) {
        throw new Error('Expected revealed secret');
      }
      // second retries and joins colleague; it must NOT overwrite first's live markerAfter503.
      act(() => second.refresh());
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      expect(localStorage.getItem(marker)).toBe(markerAfter503);
      await expect(first.copy(revealed.secret)).resolves.toBeUndefined();
      expect(copy.mock.calls.length).toBe(1);
      return;
    }

    if (
      mode === 'dashboard-logout-403-503-retry-colleague' ||
      mode === 'password-403-503-retry-colleague'
    ) {
      // Pre-rotated dashboard logout / password change hitting 403 stale_session + /status 503 must drop ownership of the new marker before Retry.
      const first = page();
      await screen.findByText(admin.actorId);
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      const markerBefore = localStorage.getItem(marker);
      if (mode === 'dashboard-logout-403-503-retry-colleague') {
        active = colleague;
        failDelete = 'stale';
        statusUnavailable = true;
        act(() => second.changeCookie({ kind: 'logout' }));
      } else {
        failPassword = true;
        act(() =>
          second.changeCookie({
            kind: 'password',
            currentPassword: password,
            newPassword: password + '2',
          }),
        );
      }
      await vi.waitFor(() => expect(localStorage.getItem(marker)).not.toBe(markerBefore));
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', retry: true }),
      );
      const markerAfter403 = localStorage.getItem(marker);
      statusUnavailable = false;
      failDelete = false;
      failPassword = false;
      // Sibling first syncs to markerAfter403 under colleague and reveals a token.
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await screen.findByText(colleague.actorId);
      input('Token name', token.name);
      click('Create token');
      await expectSecretVisible(secret);
      const revealed = first.snapshot();
      if (revealed.kind !== 'dashboard' || !revealed.secret) {
        throw new Error('Expected revealed secret');
      }
      // second retries and joins colleague; it must NOT overwrite first's live markerAfter403.
      act(() => second.refresh());
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      expect(localStorage.getItem(marker)).toBe(markerAfter403);
      await expect(first.copy(revealed.secret)).resolves.toBeUndefined();
      expect(copy.mock.calls.length).toBe(1);
      return;
    }

    if (mode === 'logout-403-forbidden-401-status-503') {
      const { first, second, revealed, markerBefore } = await openRevealedPair();
      sessionUnavailable = true;
      act(() => second.navigate({ kind: 'account' }));
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', canSignOut: true }),
      );
      sessionUnavailable = false;
      failDelete = 'forbidden';
      active = null;
      statusUnavailable = true;
      act(() => second.changeCookie({ kind: 'logout' }));
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('problem'));
      expect(localStorage.getItem(marker)).not.toBe(markerBefore);
      await expect(first.copy(revealed)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
      return;
    }

    if (mode === 'logout-403-session-swap') {
      const { first, second, revealed, markerBefore } = await openRevealedPair();
      // Put second on problem view while still owning markerBefore; 403 stale_session must rotate immediately before GET /status resolves.
      sessionUnavailable = true;
      act(() => second.navigate({ kind: 'account' }));
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', canSignOut: true }),
      );
      sessionUnavailable = false;
      failDelete = 'stale';
      active = colleague;
      holdNextStatus = true;
      act(() => second.changeCookie({ kind: 'logout' }));
      await vi.waitFor(() => expect(statusHeld).toBe(true));
      const markerDuringStatus = localStorage.getItem(marker);
      expect(markerDuringStatus).not.toBe(markerBefore);
      await expect(first.copy(revealed)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
      pendingStatus.resolve(Response.json(currentStatus));
      await vi.waitFor(() => {
        const view = second.snapshot();
        expect(view.kind).toBe('dashboard');
        if (view.kind === 'dashboard') {
          expect(view.session.actorId).toBe(colleague.actorId);
        }
      });
      // Must not double-rotate after already rotating on 403 stale_session.
      expect(localStorage.getItem(marker)).toBe(markerDuringStatus);
      return;
    }

    if (mode === 'logout-403-null-marker-restores-marker') {
      const second = page();
      await screen.findByText(admin.actorId);
      localStorage.removeItem(marker);
      failDelete = 'forbidden';
      act(() => second.changeCookie({ kind: 'logout' }));
      await vi.waitFor(() => expect(localStorage.getItem(marker)).not.toBeNull());
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      const restoredMarker = localStorage.getItem(marker);
      const first = open();
      await vi.waitFor(() => expect(first.snapshot().kind).toBe('dashboard'));
      expect(localStorage.getItem(marker)).toBe(restoredMarker);
      return;
    }

    if (mode === 'logout-403-null-marker-hub-switch') {
      const second = page();
      await screen.findByText(admin.actorId);
      localStorage.removeItem(marker);
      currentStatus = hubB;
      active = colleagueB;
      failDelete = 'stale';
      act(() => second.changeCookie({ kind: 'logout' }));
      await vi.waitFor(() => {
        const view = second.snapshot();
        expect(view.kind).toBe('dashboard');
        if (view.kind === 'dashboard') {
          expect(view.session.actorId).toBe(colleagueB.actorId);
        }
      });
      const restoredMarker = localStorage.getItem(marker);
      expect(restoredMarker).not.toBeNull();
      const first = new Client(null);
      stop.push(first.connect(hubB, vi.fn(), sessionMarker()));
      await vi.waitFor(() => expect(first.snapshot().kind).toBe('dashboard'));
      expect(localStorage.getItem(marker)).toBe(restoredMarker);
      return;
    }

    if (mode === 'failed-recheck-false-hidden-under-lock') {
      const hidden = visibilityChange();
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      active = colleague;
      const colleagueMarker = 'colleague-hidden-lock-marker';
      localStorage.setItem(marker, colleagueMarker);
      holdNextSpaces = true;
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await vi.waitFor(() => expect(spacesHeld).toBe(true));
      const lockSpy = vi.spyOn(navigator.locks, 'request');
      const gate = Promise.withResolvers<void>();
      const heldLock = navigator.locks.request(marker, {}, () => gate.promise);
      const locksBefore = lockSpy.mock.calls.length;
      pendingSpaces.resolve(unverified());
      await vi.waitFor(() => expect(lockSpy.mock.calls.length).toBeGreaterThan(locksBefore));
      // Hiding second while waiting for the Web Lock must NOT cancel the required marker invalidation.
      hidden(true);
      gate.resolve();
      await heldLock;
      await navigator.locks.request(marker, {}, () => Promise.resolve());
      expect(localStorage.getItem(marker)).not.toBe(colleagueMarker);
      expect(second.snapshot().kind).toBe('waiting');
      hidden(false);
      return;
    }

    if (mode === 'navigate-401-hidden-under-lock') {
      const hidden = visibilityChange();
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      const markerBefore = localStorage.getItem(marker);
      const lockSpy = vi.spyOn(navigator.locks, 'request');
      const gate = Promise.withResolvers<void>();
      const heldLock = navigator.locks.request(marker, {}, () => gate.promise);
      const locksBefore = lockSpy.mock.calls.length;
      failAccountRead = 'unauthenticated';
      act(() => second.navigate({ kind: 'account' }));
      await vi.waitFor(() => expect(lockSpy.mock.calls.length).toBeGreaterThan(locksBefore));
      // Hiding second while waiting for the Web Lock on recheck=true must NOT cancel marker invalidation.
      hidden(true);
      gate.resolve();
      await heldLock;
      await navigator.locks.request(marker, {}, () => Promise.resolve());
      expect(localStorage.getItem(marker)).not.toBe(markerBefore);
      expect(second.snapshot().kind).toBe('waiting');
      return;
    }

    if (mode === 'navigate-403-hidden-under-lock-preserves-notice') {
      const hidden = visibilityChange();
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      const markerBefore = localStorage.getItem(marker);
      const lockSpy = vi.spyOn(navigator.locks, 'request');
      const gate = Promise.withResolvers<void>();
      const heldLock = navigator.locks.request(marker, {}, () => gate.promise);
      const locksBefore = lockSpy.mock.calls.length;
      active = colleague;
      failAccountRead = 'stale';
      act(() => second.navigate({ kind: 'account' }));
      await vi.waitFor(() => expect(lockSpy.mock.calls.length).toBeGreaterThan(locksBefore));
      hidden(true);
      gate.resolve();
      await heldLock;
      await navigator.locks.request(marker, {}, () => Promise.resolve());
      expect(localStorage.getItem(marker)).not.toBe(markerBefore);
      expect(second.snapshot().kind).toBe('waiting');
      // Returning to second must still warn that the session changed when colleague opens.
      failAccountRead = false;
      hidden(false);
      await vi.waitFor(() => {
        const view = second.snapshot();
        expect(view.kind).toBe('dashboard');
        if (view.kind === 'dashboard') {
          expect(view.session.actorId).toBe(colleague.actorId);
          expect(view.notice?.text).toBe(
            'Your session changed. Check the account before continuing.',
          );
        }
      });
      return;
    }

    if (mode === 'recheck-true-does-not-spend-sync-invalidated') {
      // Keep storeId and runId unchanged across two consecutive 403s so !recheck cannot be masked by changedHub resetting syncInvalidated.
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      const firstMarker = localStorage.getItem(marker);
      let spacesCalls = 0;
      let markerBeforeSecondFailure: string | null = null;
      serve((route) => {
        if (route === 'GET /status') {
          return Response.json(status);
        }
        if (route === 'GET /session') {
          return snapshot(admin);
        }
        if (route === 'GET /spaces') {
          spacesCalls += 1;
          if (spacesCalls === 2) {
            markerBeforeSecondFailure = localStorage.getItem(marker);
          }
          return Response.json({ error: 'stale_session' }, { status: 403 });
        }
      });
      act(() => second.navigate({ kind: 'space', id: personal.id }));
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', retry: true }),
      );
      expect(spacesCalls).toBe(2);
      expect(markerBeforeSecondFailure).not.toBeNull();
      expect(markerBeforeSecondFailure).not.toBe(firstMarker);
      expect(localStorage.getItem(marker)).not.toBe(markerBeforeSecondFailure);
      return;
    }

    if (mode === 'failed-recheck-false-hub-switch-via-storage') {
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      active = colleague;
      localStorage.setItem(marker, 'hub-a-marker-1');
      failAccountRead = 'unauthenticated';
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', retry: true }),
      );
      // Now Hub B replaces Hub A without hide()/unhide() or Retry; switching via storage must reset syncInvalidated.
      currentStatus = hubB;
      active = colleagueB;
      const hubBMarker = 'hub-b-marker-1';
      localStorage.setItem(marker, hubBMarker);
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', retry: true }),
      );
      expect(localStorage.getItem(marker)).not.toBe(hubBMarker);
      return;
    }

    if (mode === 'failed-recheck-false-unhide-under-lock') {
      const hidden = visibilityChange();
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      active = colleague;
      const firstMarker = 'colleague-unhide-lock-1';
      localStorage.setItem(marker, firstMarker);
      holdNextSpaces = true;
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await vi.waitFor(() => expect(spacesHeld).toBe(true));
      const lockSpy = vi.spyOn(navigator.locks, 'request');
      const gate = Promise.withResolvers<void>();
      const heldLock = navigator.locks.request(marker, {}, () => gate.promise);
      const locksBefore = lockSpy.mock.calls.length;
      pendingSpaces.resolve(unverified());
      await vi.waitFor(() => expect(lockSpy.mock.calls.length).toBeGreaterThan(locksBefore));
      // hide()+unhide() while Lock #1 waits resets syncInvalidated; Lock #1 must NOT clobber that reset.
      hidden(true);
      pendingSpaces = Promise.withResolvers<Response>();
      spacesHeld = false;
      currentStatus = hubB;
      active = colleagueB;
      hidden(false);
      gate.resolve();
      await heldLock;
      await vi.waitFor(() => expect(spacesHeld).toBe(true));
      const secondMarker = localStorage.getItem(marker);
      expect(secondMarker).not.toBe(firstMarker);
      // Sibling connects on secondMarker under hubB; next 401 (recheck=false) must still invalidate secondMarker.
      const first = new Client(null);
      stop.push(first.connect(hubB, vi.fn(), sessionMarker()));
      await vi.waitFor(() => expect(first.snapshot().kind).toBe('dashboard'));
      pendingSpaces.resolve(unverified());
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', retry: true }),
      );
      expect(localStorage.getItem(marker)).not.toBe(secondMarker);
      return;
    }

    if (mode === 'failed-recheck-false-locks-denied-warn-others') {
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      active = colleague;
      localStorage.setItem(marker, 'colleague-locks-denied');
      holdNextSpaces = true;
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await vi.waitFor(() => expect(spacesHeld).toBe(true));
      vi.spyOn(navigator.locks, 'request').mockRejectedValueOnce(
        new DOMException('Denied', 'SecurityError'),
      );
      pendingSpaces.resolve(unverified());
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toEqual({
          kind: 'problem',
          message:
            'Close any other open windows for this address. Use a browser with Web Locks on HTTPS or localhost.',
          retry: false,
          canSignOut: false,
        }),
      );
      return;
    }

    if (mode === 'failed-recheck-false-contended-sibling-swap') {
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      active = colleague;
      const firstMarker = 'colleague-contended-1';
      localStorage.setItem(marker, firstMarker);
      holdNextSpaces = true;
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await vi.waitFor(() => expect(spacesHeld).toBe(true));
      const lockSpy = vi.spyOn(navigator.locks, 'request');
      const gate = Promise.withResolvers<void>();
      const heldLock = navigator.locks.request(marker, {}, () => gate.promise);
      const locksBefore = lockSpy.mock.calls.length;
      pendingSpaces.resolve(unverified());
      await vi.waitFor(() => expect(lockSpy.mock.calls.length).toBeGreaterThan(locksBefore));
      // Sibling rotates the marker while second waits for the lock; second must NOT spend syncInvalidated.
      const secondMarker = 'colleague-contended-2';
      localStorage.setItem(marker, secondMarker);
      pendingSpaces = Promise.withResolvers<Response>();
      spacesHeld = false;
      gate.resolve();
      await heldLock;
      await vi.waitFor(() => expect(spacesHeld).toBe(true));
      // While second's GET /spaces on secondMarker is held, first opens on secondMarker and reveals a token.
      const first = page();
      await screen.findByText(colleague.actorId);
      input('Token name', token.name);
      click('Create token');
      await expectSecretVisible(secret);
      const revealed = first.snapshot();
      if (revealed.kind !== 'dashboard' || !revealed.secret) {
        throw new Error('Expected revealed secret');
      }
      pendingSpaces.resolve(unverified());
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', retry: true }),
      );
      expect(localStorage.getItem(marker)).not.toBe(secondMarker);
      await expect(first.copy(revealed.secret)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
      return;
    }

    if (mode === 'failed-recheck-false-invalidates-sibling') {
      // Part A: failed(..., recheck = false) on confirmed 401 must immediately invalidate first's revealed secret before any Retry.
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      active = colleague;
      const colleagueMarker = 'colleague-sync-marker';
      localStorage.setItem(marker, colleagueMarker);
      const first = page();
      await screen.findByText(colleague.actorId);
      input('Token name', token.name);
      click('Create token');
      await expectSecretVisible(secret);
      const revealed = first.snapshot();
      if (revealed.kind !== 'dashboard' || !revealed.secret) {
        throw new Error('Expected revealed secret');
      }
      failAccountRead = 'unauthenticated';
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', retry: true }),
      );
      const markerAfterSecond = localStorage.getItem(marker);
      expect(markerAfterSecond).not.toBe(colleagueMarker);
      await expect(first.copy(revealed.secret)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
      // Part B: first.copy() already triggered first's recheck under the flapping upstream (GET /session 200 + GET /spaces 401); two tabs must terminate finitely without ping-pong.
      await vi.waitFor(() =>
        expect(safeView(first.snapshot())).toMatchObject({ kind: 'problem', retry: true }),
      );
      const markerAfterFirst = localStorage.getItem(marker);
      expect(markerAfterFirst).not.toBe(markerAfterSecond);
      // Delivering first's rotation back to second must stop without rotating a second time.
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', retry: true }),
      );
      expect(localStorage.getItem(marker)).toBe(markerAfterFirst);
      return;
    }

    if (mode === 'sibling-relogin-503-retry') {
      const second = page();
      await screen.findByText(admin.actorId);
      currentStatus = restartedStatus;
      active = colleague;
      const siblingMarker = 'sibling-relogin-marker';
      statusUnavailable = true;
      localStorage.setItem(marker, siblingMarker);
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await screen.findByRole('button', { name: 'Retry' });
      statusUnavailable = false;
      click('Retry');
      await screen.findByText(colleague.actorId);
      expect(localStorage.getItem(marker)).toBe(siblingMarker);
      expect(second.snapshot().kind).toBe('dashboard');
      return;
    }

    if (mode === 'logout-403-then-401') {
      const second = open();
      await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
      // Switch active session to colleague on another window and reveal a token in first.
      active = colleague;
      const colleagueMarker = 'colleague-live-marker';
      localStorage.setItem(marker, colleagueMarker);
      const first = page();
      await screen.findByText(colleague.actorId);
      input('Token name', token.name);
      click('Create token');
      await expectSecretVisible(secret);
      const revealed = first.snapshot();
      if (revealed.kind !== 'dashboard' || !revealed.secret) {
        throw new Error('Expected revealed secret');
      }
      // Put second into problem view with stale admin session synced to colleagueMarker.
      sessionUnavailable = true;
      act(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({ kind: 'problem', canSignOut: true }),
      );
      sessionUnavailable = false;
      act(() => second.changeCookie({ kind: 'logout' }));
      await vi.waitFor(() =>
        expect(safeView(second.snapshot())).toMatchObject({
          kind: 'guest',
          notice: { text: 'There is no active session.' },
        }),
      );
      expect(localStorage.getItem(marker)).not.toBe(colleagueMarker);
      await expect(first.copy(revealed.secret)).rejects.toThrow('Access changed');
      expect(copy.mock.calls.length).toBe(0);
      expectSecretHidden(secret);
      return;
    }

    // logout-401-external-marker-swap: sibling rotates marker during in-flight DELETE 401 -> advanceLogout(generation, false) keeps sibling marker and triggers recheck into colleague.
    const second = page();
    await screen.findByText(admin.actorId);
    sessionUnavailable = true;
    act(() => second.navigate({ kind: 'account' }));
    await screen.findByRole('button', { name: 'Sign out' });
    sessionUnavailable = false;
    act(() => second.changeCookie({ kind: 'logout' }));
    await vi.waitFor(() => expect(deleteStarted).toBe(true));
    const externalMarker = 'sibling-signed-in-during-delete';
    active = colleague;
    localStorage.setItem(marker, externalMarker);
    pendingDelete.resolve(unverified());
    await screen.findByText(colleague.actorId);
    expect(localStorage.getItem(marker)).toBe(externalMarker);
    await screen.findAllByText(/Your session changed/);
  },
);

it.each([
  'password-503-hashchange-200-same',
  'password-503-hashchange-200-replaced',
  'password-403-503-hashchange-200',
  'inflight-password-403-hashchange',
  'login-401-503-hashchange-401',
  'login-429-503-hashchange-401',
  'inflight-login-429-hashchange',
  'inflight-login-503-hashchange',
] as const)(
  'handles invitation links cleanly across prior password and login outcomes (%s)',
  async (mode) => {
    localStorage.clear();
    const pendingSession = Promise.withResolvers<Response>();
    const pendingWrite = Promise.withResolvers<Response>();
    let submitted = false;
    let heldFirst = false;
    let sessionUnavailable = false;
    const guestStart =
      mode.startsWith('login-') ||
      mode === 'inflight-login-429-hashchange' ||
      mode === 'inflight-login-503-hashchange';
    serve((route) => {
      if (route === 'PUT /me/password') {
        submitted = true;
        if (mode === 'inflight-password-403-hashchange') {
          return pendingWrite.promise;
        }
        return mode === 'password-403-503-hashchange-200'
          ? Response.json({ error: 'invalid_password' }, { status: 403 })
          : unavailable();
      }
      if (route === 'POST /session') {
        submitted = true;
        if (mode === 'inflight-login-429-hashchange' || mode === 'inflight-login-503-hashchange') {
          return pendingWrite.promise;
        }
        return mode === 'login-429-503-hashchange-401'
          ? Response.json({ error: 'rate_limited' }, { status: 429 })
          : Response.json({ error: 'invalid_credentials' }, { status: 401 });
      }
      if (route === 'GET /session') {
        if (guestStart && !submitted) {
          return unverified();
        }
        if (submitted && sessionUnavailable) {
          return unavailable();
        }
        if (mode.startsWith('password-503-hashchange-200')) {
          if (submitted && !heldFirst) {
            heldFirst = true;
            return pendingSession.promise;
          }
          if (submitted) {
            return snapshot(mode === 'password-503-hashchange-200-replaced' ? colleague : admin);
          }
        }
        return guestStart ? unverified() : snapshot(admin);
      }
    });

    const client = page();
    if (mode === 'inflight-login-429-hashchange' || mode === 'inflight-login-503-hashchange') {
      await screen.findByLabelText('Login');
      input('Login', admin.login);
      input('Password', password);
      click('Sign in');
      await vi.waitFor(() => expect(submitted).toBe(true));
      const unwatch = watchInvitations(client);
      history.replaceState(null, '', '/#invite=' + secret);
      act(() => {
        window.dispatchEvent(new HashChangeEvent('hashchange'));
      });
      unwatch();
      pendingWrite.resolve(
        mode === 'inflight-login-503-hashchange'
          ? unavailable()
          : Response.json({ error: 'rate_limited' }, { status: 429 }),
      );
      await screen.findByRole('button', { name: 'Accept invitation' });
      expect(screen.queryByText(/Too many requests/)).toBeNull();
      expect(screen.queryByText(/Could not confirm sign-in/)).toBeNull();
      return;
    }

    if (guestStart) {
      await screen.findByLabelText('Login');
      sessionUnavailable = true;
      input('Login', admin.login);
      input('Password', password);
      click('Sign in');
      await screen.findByRole('button', { name: 'Retry' });
      sessionUnavailable = false;
      const unwatch = watchInvitations(client);
      history.replaceState(null, '', '/#invite=' + secret);
      act(() => {
        window.dispatchEvent(new HashChangeEvent('hashchange'));
      });
      unwatch();
      await screen.findByRole('button', { name: 'Accept invitation' });
      expect(screen.queryByText(/Check your login and password/)).toBeNull();
      expect(screen.queryByText(/Too many requests/)).toBeNull();
      return;
    }

    await screen.findByText(admin.actorId);
    if (mode === 'inflight-password-403-hashchange') {
      act(() =>
        client.changeCookie({
          kind: 'password',
          currentPassword: password,
          newPassword: password + '2',
        }),
      );
      await vi.waitFor(() => expect(submitted).toBe(true));
      const unwatch = watchInvitations(client);
      history.replaceState(null, '', '/#invite=' + secret);
      act(() => {
        window.dispatchEvent(new HashChangeEvent('hashchange'));
      });
      unwatch();
      pendingWrite.resolve(Response.json({ error: 'invalid_password' }, { status: 403 }));
      await screen.findByText(admin.actorId);
      await screen.findAllByText(
        /Sign out and open the invitation link again to create a different account\./,
      );
      expect(screen.queryByText(/The current password is incorrect\./)).toBeNull();
      return;
    }

    if (mode === 'password-403-503-hashchange-200') {
      sessionUnavailable = true;
      act(() =>
        client.changeCookie({
          kind: 'password',
          currentPassword: password,
          newPassword: password + '2',
        }),
      );
      await screen.findByRole('button', { name: 'Retry' });
      expect(screen.getByText(/The current password is incorrect\./)).toBeDefined();
      sessionUnavailable = false;
      const unwatch = watchInvitations(client);
      history.replaceState(null, '', '/#invite=' + secret);
      act(() => {
        window.dispatchEvent(new HashChangeEvent('hashchange'));
      });
      unwatch();
      await screen.findByText(admin.actorId);
      await screen.findAllByText(
        /Sign out and open the invitation link again to create a different account\./,
      );
      expect(screen.queryByText(/The current password is incorrect\./)).toBeNull();
      return;
    }

    act(() =>
      client.changeCookie({
        kind: 'password',
        currentPassword: password,
        newPassword: password + '2',
      }),
    );
    await vi.waitFor(() => expect(heldFirst).toBe(true));
    const unwatch = watchInvitations(client);
    history.replaceState(null, '', '/#invite=' + secret);
    act(() => {
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });
    unwatch();
    pendingSession.resolve(snapshot(admin));
    if (mode === 'password-503-hashchange-200-replaced') {
      await screen.findByText(colleague.actorId);
      await screen.findAllByText(
        /Sign out and open the invitation link again to create a different account\./,
      );
      expect(screen.queryByText(/The password change could not be confirmed/)).toBeNull();
    } else {
      await screen.findByText(admin.actorId);
      await screen.findAllByText(
        /The password change could not be confirmed\. Sign out if needed and try signing in with the new password\. If you cannot sign in, contact the local operator\. Sign out and open the invitation link again to create a different account\./,
      );
    }
  },
);

it.each([
  'accept-201-storage',
  'accept-429-storage',
  'accept-invalid-storage',
  'accept-503-storage',
  'issue-409-storage',
  'issue-201-locks',
  'delete-204-storage',
  'cancel-invitation-404-storage',
] as const)(
  'preserves confirmed 4xx and recovery guidance across late storage and Web Locks failures (%s)',
  async (mode) => {
    localStorage.clear();
    const pending = Promise.withResolvers<Response>();
    let started = false;
    let issuedToken = false;
    let cancelHit = false;
    const calls = serve((route) => {
      if (mode.startsWith('accept-')) {
        if (route === 'GET /session') {
          return unverified();
        }
        if (route === 'POST /invitations/accept') {
          started = true;
          return pending.promise;
        }
      }
      if (mode === 'issue-409-storage' && route === 'POST /me/tokens') {
        started = true;
        return pending.promise;
      }
      if (mode === 'issue-201-locks') {
        if (route === 'POST /me/tokens') {
          issuedToken = true;
          return issued({ ...token, token: secret });
        }
        if (route === 'GET /me/tokens') {
          return Response.json({ items: issuedToken ? [token] : [] });
        }
      }
      if (mode === 'delete-204-storage') {
        if (route === 'GET /me/tokens') {
          return Response.json({ items: [token] });
        }
        if (route === 'DELETE /me/tokens/' + token.id) {
          started = true;
          return pending.promise;
        }
      }
      if (mode === 'cancel-invitation-404-storage') {
        if (route === 'DELETE ' + managed + '/invitations/' + access.invitations[0]!.id) {
          cancelHit = true;
          return Response.json({ error: 'not_found' }, { status: 404 });
        }
        if (cancelHit && route === 'GET ' + managed + '/access') {
          started = true;
          return pending.promise;
        }
      }
    });

    if (mode.startsWith('accept-')) {
      history.replaceState(null, '', '/#invite=' + secret);
      page();
      await screen.findByLabelText('New password');
      input('New password', password);
      input('Confirm new password', password);
      click('Accept invitation');
      await vi.waitFor(() => expect(started).toBe(true));
      vi.spyOn(Storage.prototype, 'getItem').mockImplementationOnce(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
      pending.resolve(
        mode === 'accept-201-storage'
          ? issued({ actorId: colleague.actorId, login: colleague.login, spaceId: team.id })
          : mode === 'accept-429-storage'
            ? Response.json({ error: 'rate_limited' }, { status: 429 })
            : mode === 'accept-invalid-storage'
              ? Response.json({ error: 'invalid_invitation' }, { status: 400 })
              : unavailable(),
      );
      const expected =
        mode === 'accept-201-storage'
          ? 'Account created. Sign in to continue. Allow site storage in your browser and reload this page.'
          : mode === 'accept-429-storage'
            ? 'Too many requests. Try again later. Allow site storage in your browser, then open the invitation link again.'
            : mode === 'accept-invalid-storage'
              ? 'This invitation is no longer valid. Ask for a new link. Allow site storage in your browser and reload this page.'
              : 'Could not confirm your account. Try signing in with your agreed login or ask your administrator to check the member list. Allow site storage in your browser and reload this page.';
      await screen.findByText(expected);
      vi.restoreAllMocks();
      return;
    }

    page();
    await screen.findByText(admin.actorId);
    if (mode === 'issue-409-storage') {
      input('Token name', token.name);
      click('Create token');
      await vi.waitFor(() => expect(started).toBe(true));
      vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
      pending.resolve(Response.json({ error: 'conflict' }, { status: 409 }));
      await screen.findByText(
        'That name is already in use. Allow site storage in your browser and reload this page.',
      );
      expect(screen.queryByText(/revoke any unwanted access/)).toBeNull();
      vi.restoreAllMocks();
      return;
    }

    if (mode === 'issue-201-locks') {
      Object.defineProperty(navigator, 'locks', {
        configurable: true,
        value: {
          request() {
            return Promise.reject(new DOMException('Denied', 'SecurityError'));
          },
        },
      });
      input('Token name', token.name);
      click('Create token');
      await screen.findByText(
        'The result could not be verified. Check the list, revoke any unwanted access and create a replacement. Use a browser with Web Locks on HTTPS or localhost.',
      );
      expectSecretHidden(secret);
      expect(calls.filter(({ route }) => route === 'POST /me/tokens')).toHaveLength(1);
      return;
    }

    if (mode === 'delete-204-storage') {
      const revokeLabel = 'Revoke token ' + token.name + ' in Personal (private)';
      await screen.findByRole('button', { name: revokeLabel });
      click(revokeLabel);
      await vi.waitFor(() => expect(started).toBe(true));
      vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
        throw new DOMException('Denied', 'SecurityError');
      });
      pending.resolve(ok());
      await screen.findByText(
        'Access removed. Allow site storage in your browser and reload this page.',
      );
      expect(screen.queryByText(/could not be confirmed/)).toBeNull();
      vi.restoreAllMocks();
      return;
    }

    const [invitation] = access.invitations;
    if (!invitation) {
      throw new Error('Expected invitation fixture');
    }
    click('Manage spaces');
    await screen.findByRole('button', { name: 'Cancel invitation for ' + invitation.login });
    click('Cancel invitation for ' + invitation.login);
    await vi.waitFor(() => expect(started).toBe(true));
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new DOMException('Denied', 'SecurityError');
    });
    pending.resolve(Response.json({ ...access, invitations: [] }));
    await screen.findByText(
      'This invitation is no longer pending. Check Members to see if it was accepted. Allow site storage in your browser and reload this page.',
    );
    vi.restoreAllMocks();
  },
);

it('carries writeUncertain when switching shared spaces after a lost invitation reply', async () => {
  const other = { ...team, id: '9'.repeat(32), name: 'North' };
  const holdAccess = Promise.withResolvers<Response>();
  let invited = false;
  let reloadingAfter503 = false;
  serve((route) => {
    if (route === 'GET /admin/spaces') {
      return Response.json({ items: [team, other] });
    }
    if (route === 'GET /admin/spaces/' + team.id + '/access') {
      if (invited) {
        reloadingAfter503 = true;
        return holdAccess.promise;
      }
      return Response.json(access);
    }
    if (route === 'GET /admin/spaces/' + other.id + '/access') {
      return Response.json({ ...access, members: [], invitations: [], automations: [] });
    }
    if (route === 'POST /admin/spaces/' + team.id + '/invitations') {
      invited = true;
      return unavailable();
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Manage spaces');
  await screen.findByLabelText('Member login');
  input('Member login', 'west');
  click('Invite new');
  await vi.waitFor(() => expect(reloadingAfter503).toBe(true));
  click(other.name);
  await screen.findByText(
    'The change could not be confirmed. Check the original list before trying again.',
  );
  holdAccess.resolve(Response.json(access));
});

it('does not force focus onto an error alert when a mouse Revoke turns into a missing space', async () => {
  let revoked = false;
  const sharedToken = { ...token, spaceId: team.id };
  serve((route) => {
    if (route === 'GET /me/tokens') {
      return Response.json({ items: revoked ? [] : [sharedToken] });
    }
    if (route === 'DELETE /me/tokens/' + sharedToken.id) {
      revoked = true;
      return Response.json({ error: 'not_found' }, { status: 404 });
    }
    if (route === 'GET /spaces' && revoked) {
      return Response.json({ items: [personal] });
    }
    if (route === 'GET /spaces/' + team.id && revoked) {
      return Response.json({ error: 'not_found' }, { status: 404 });
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Research (shared)');
  const revoke = await screen.findByRole('button', {
    name: 'Revoke token ' + sharedToken.name + ' in Research (shared)',
  });
  fireEvent.click(revoke, { detail: 1 });
  await screen.findByText(/no longer have access to that space/, { selector: 'p' });
  expect(document.activeElement).toBe(document.body);
});

it.each([1, 0])(
  'focuses the error alert only on keyboard Create token when the space disappears, detail %s',
  async (detail) => {
    let denied = false;
    serve((route) => {
      if (route === 'POST /me/tokens') {
        denied = true;
        return Response.json({ error: 'not_found' }, { status: 404 });
      }
      if (route === 'GET /spaces' && denied) {
        return Response.json({ items: [personal] });
      }
      if (route === 'GET /spaces/' + team.id && denied) {
        return Response.json({ error: 'not_found' }, { status: 404 });
      }
    });
    page();
    await screen.findByText('Actor ID');
    click('Research (shared)');
    await screen.findByLabelText('Token name');
    input('Token name', 'Laptop');
    const create = button('Create token');
    create.focus();
    fireEvent.click(create, { detail });
    await screen.findByText(/no longer have access to that space/, { selector: 'p' });
    if (detail === 1) {
      expect(document.activeElement).toBe(document.body);
    } else {
      const container = screen.getByRole('alert').closest<HTMLElement>('div[tabindex="-1"]');
      expect(container).not.toBeNull();
      expect(document.activeElement).toBe(container);
    }
  },
);

it('does not pull focus onto an error alert on mouse Add key conflict', async () => {
  serve((route) => {
    if (route === 'POST /me/ssh-keys') {
      return Response.json({ error: 'key_unavailable' }, { status: 409 });
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Account');
  await screen.findByLabelText('SSH public key');
  input('SSH public key', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey');
  const addKey = button('Add key');
  addKey.focus();
  fireEvent.click(addKey, { detail: 1 });
  const notice = await screen.findByText('This SSH public key is already registered.');
  const container = notice.closest<HTMLElement>('div[tabindex="-1"]');
  expect(container).not.toBeNull();
  expect(document.activeElement).not.toBe(container);
});
