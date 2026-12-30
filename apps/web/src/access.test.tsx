import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import access from '../../../fixtures/access.json';
import status from '../../../fixtures/status.json';
import { check, type Session } from './api.js';
import { Client, takeInvitation } from './client.js';
import { ClientApp } from './ClientApp.js';

const marker = 'envalley-session';
const admin: Session = {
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
  const calls: { route: string; init: RequestInit; locked: boolean }[] = [];
  vi.stubGlobal('fetch', (url: string, init: RequestInit) => {
    const name = (init.method ?? 'GET') + ' ' + url.slice(4);
    calls.push({ route: name, init, locked: held });
    const result = route(name, init);
    if (result) {
      return Promise.resolve(result);
    }
    switch (name) {
      case 'GET /status':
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
  stop.push(client.connect());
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
  expect(calls.slice(1, 5).map((call) => [call.route, call.locked])).toEqual([
    ['GET /session', true],
    ['GET /session', true],
    ['POST /session', true],
    ['GET /session', true],
  ]);
  const login = calls.find((call) => call.route === 'POST /session')?.init;
  expect(login?.headers).toMatchObject({
    'X-Envalley-Request': '1',
    'Content-Type': 'application/json',
  });
  expect(login?.headers).not.toHaveProperty('X-CSRF-Token');
  const read = calls.find((call) => call.route === 'GET /spaces/' + personal.id)?.init;
  expect(read).toMatchObject({
    headers: { 'X-CSRF-Token': admin.csrfToken },
    cache: 'no-store',
    redirect: 'error',
  });
  expect(localStorage.length).toBe(1);
  expect(localStorage.getItem(marker)).toMatch(/^[a-f0-9-]{36}$/);
  expect(sessionStorage.length).toBe(0);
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
  expect(calls.slice(prior)).toMatchObject([
    {
      route: 'DELETE /session',
      locked: true,
      init: { headers: { 'X-CSRF-Token': admin.csrfToken, 'X-Envalley-Request': '1' } },
    },
  ]);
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
  expect(calls.slice(-3).map((item) => item.route)).toEqual([
    'GET /session',
    'PUT /me/password',
    'GET /session',
  ]);
});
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
  expect(second.snapshot()).toMatchObject({ session: { login: 'north' } });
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
    expect(client.snapshot()).toMatchObject({ kind: 'dashboard', notice: { tone: 'warning' } }),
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
  await screen.findByText(secret);
  const grant = calls.find(({ route }) => route === 'POST /me/tokens');
  expect(grant?.init.body).toBe(
    JSON.stringify({ name: token.name, spaceId: personal.id, membershipId: personal.membershipId }),
  );
  expect(grant?.locked).toBe(false);
  expect(calls.slice(-2).map(({ route, locked }) => [route, locked])).toEqual([
    ['GET /me/tokens', false],
    ['GET /session', true],
  ]);
  window.dispatchEvent(new StorageEvent('storage', { key: marker, newValue: 'stale' }));
  expect(screen.getByText(secret)).toBeDefined();
  localStorage.setItem(marker, 'other');
  click('Copy');
  await screen.findByText(colleague.actorId);
  expect(copy).not.toHaveBeenCalled();
  expect(screen.queryByText(secret)).toBeNull();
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
    expect(screen.queryByText(secret)).toBeNull();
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
    expect(screen.queryByText(secret)).toBeNull();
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
it('clears an invitation immediately and never applies a late acceptance to a replacement link', async () => {
  const pending = Promise.withResolvers<Response>();
  const calls = serve((name) => {
    if (name === 'GET /session') {
      return unverified();
    }
    if (name === 'POST /invitations/accept') {
      return pending.promise;
    }
  });
  history.replaceState(null, '', '/#invite=' + secret);
  const client = page();
  expect(location.hash).toBe('');
  await screen.findByLabelText('New password');
  input('New password', password);
  input('Confirm new password', password + 'x');
  click('Accept invitation');
  expect(screen.getAllByText('The passwords do not match.').length).toBeGreaterThan(0);
  expect(calls.some(({ route }) => route.startsWith('POST'))).toBe(false);
  input('Confirm new password', password);
  click('Accept invitation');
  expect(calls.at(-1)?.init.headers).toMatchObject({ 'X-Envalley-Request': '1' });
  history.replaceState(null, '', '/#invite=' + 'y'.repeat(43));
  act(() => client.openInvitation(takeInvitation()));
  expect(location.hash).toBe('');
  await screen.findByLabelText('New password');
  await act(async () => {
    pending.resolve(
      issued({ actorId: colleague.actorId, login: colleague.login, spaceId: team.id }),
    );
    await pending.promise;
  });
  expect(screen.getByLabelText<HTMLInputElement>('New password').value).toBe('');
  expect(screen.queryByText(/Account created/)).toBeNull();
  expect(calls.filter(({ route }) => route.startsWith('POST'))).toHaveLength(1);
});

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
  await screen.findByText(inviteUrl);
  const post = calls.find(({ route }) => route === 'POST ' + managed + '/invitations');
  expect(post?.init.body).toBe(JSON.stringify({ login: 'west', revision: 4 }));
  expect(button('Cancel invitation for west')).toBeDefined();
  fireEvent.click(
    within(screen.getByRole('navigation', { name: 'Your spaces' })).getByRole('button', {
      name: team.name + ' (shared)',
    }),
  );
  expect(screen.queryByText(inviteUrl)).toBeNull();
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
  expect(screen.queryByText(secret)).toBeNull();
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
it.each(['Web Locks', 'site storage'])('blocks access when %s is unavailable', async (feature) => {
  const calls = serve();
  if (feature === 'Web Locks') {
    Reflect.deleteProperty(navigator, 'locks');
  } else {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('Denied');
    });
  }
  page();
  await screen.findAllByText(new RegExp(feature));
  expect(calls.map(({ route }) => route)).toEqual(['GET /status']);
  expect(screen.queryByText(admin.actorId)).toBeNull();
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

it('refreshes available spaces when a direct read no longer succeeds', async () => {
  let removed = false;
  serve((name) => {
    if (name === 'GET /spaces/' + team.id) {
      removed = true;
      return Response.json({ error: 'not_found' }, { status: 404 });
    }
    if (name === 'GET /spaces' && removed) {
      return Response.json({ items: [personal] });
    }
  });
  page();
  await screen.findByText('Actor ID');
  click('Research (shared)');
  await screen.findByText(/no longer have access/);
  expect(screen.queryByRole('button', { name: team.name + ' (shared)' })).toBeNull();
  expect(screen.queryByLabelText('Token name')).toBeNull();
});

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
  expect(screen.getByLabelText<HTMLInputElement>('Password').value).toBe('');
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
  expect(calls.at(-1)?.route).toBe('POST /invitations/accept');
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
  expect((await screen.findByLabelText<HTMLInputElement>('New password')).value).toBe('');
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
  expect(screen.queryByText(secret)).toBeNull();
  retry = true;
  click('Retry');
  await screen.findByText(token.name);
  await screen.findAllByText(/revoke any unwanted access/);
  expect(screen.queryByText(secret)).toBeNull();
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
  const select = button(next.name);
  select.focus();
  await user.keyboard('{Enter}');
  expect(screen.getByText('Loading members…')).toBeDefined();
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
  const replacement = { ...status, storeId: '0'.repeat(32) };
  let replaced = false;
  let signedOut = false;
  let created = false;
  const calls = serve((name) => {
    if (name === 'GET /status' && replaced) {
      return Response.json(replacement);
    }
    if (name === 'GET /session' && replaced) {
      return signedOut ? unverified() : snapshot(colleague);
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
  input('Token name', token.name);
  click('Create token');
  await screen.findByText(secret);
  const oldMarker = localStorage.getItem(marker);
  const second = page();
  await screen.findByText(replacement.storeId);
  await screen.findAllByText('Actor ID');
  await vi.waitFor(() => expect(second.snapshot().kind).toBe('dashboard'));
  act(() => second.changeCookie({ kind: 'logout' }));
  await screen.findByLabelText('Login');
  expect(localStorage.length).toBe(1);
  expect(localStorage.getItem(marker)).not.toBe(oldMarker);
  act(() => {
    window.dispatchEvent(new StorageEvent('storage', { key: marker }));
    first.change({ kind: 'token', name: 'Stale action' });
  });
  expect(screen.queryByText(secret)).toBeNull();
  await vi.waitFor(() => expect(first.snapshot().kind).toBe('guest'));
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
    expect(client.snapshot()).toMatchObject({ kind: 'dashboard', secret: { value: secret } });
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
    expect(view.secret.value).toBe(inviteUrl);
    vi.setSystemTime(serverStart - 60_000 + 5000);
    await expect(client.copy(view.secret)).rejects.toThrow(/expired/);
    expect(copy).not.toHaveBeenCalled();
    expect(client.snapshot()).not.toMatchObject({ secret: { value: inviteUrl } });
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
  expect(client.snapshot()).toMatchObject({ kind: 'problem', retry: true });
  expect(calls.map(({ route }) => route)).toEqual(['GET /session', 'GET /session']);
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
  expect(client.snapshot()).toMatchObject({
    kind: 'dashboard',
    secret: null,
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
    expect(client.snapshot()).toMatchObject({
      kind: 'dashboard',
      session: { actorId: colleague.actorId },
      notice: { text: 'Your session changed. Check the account before continuing.' },
    }),
  );
  expect(calls.filter(({ route }) => route.startsWith('PUT'))).toHaveLength(1);
});
