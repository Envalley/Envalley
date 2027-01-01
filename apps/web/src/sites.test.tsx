import { StrictMode } from 'react';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { list, validation } from '../../../fixtures/site-selection.json';
import { Client } from './client.js';
import { ClientApp } from './ClientApp.js';
import { GpuReadings } from './Sites.js';

const marker = 'envalley-session';
const status = { storeId: '5'.repeat(32), runId: list.runId };
const first = list.items[0]!;
const second = { ...first, name: 'Runner', id: '6'.repeat(32) };
const personal = {
  id: list.spaceId,
  membershipId: list.membershipId,
  name: 'Personal',
  kind: 'personal',
};
const shared = { id: '7'.repeat(32), membershipId: '8'.repeat(32), name: 'Studio', kind: 'shared' };
const sites = '/api/spaces/' + personal.id + '/sites';
const validate = sites + '/' + first.id + '/validate';
const error = (code: number, reason: string) => Response.json({ error: reason }, { status: code });
const json = (value: unknown) => Response.json(value);
const defaults = { cpu: 1, memoryMiB: 1024 };
const valid = { ...validation, presetId: null, effective: defaults };

function attempt(sequence: number) {
  return { ...list, items: [{ ...first, sequence, snapshot: { ...first.snapshot, sequence } }] };
}

function held() {
  let finish: (reply: Response) => void = () => {
    throw new Error('No request');
  };
  const reply = new Promise<Response>((resolve) => {
    finish = resolve;
  });
  return { reply, finish };
}

beforeEach(() => {
  vi.useFakeTimers();
  let tail = Promise.resolve();
  Object.defineProperty(navigator, 'locks', {
    configurable: true,
    value: {
      request(name: string, { signal }: LockOptions, work: () => Promise<void>) {
        expect(name).toBe(marker);
        const next = tail.then(async () => {
          signal?.throwIfAborted();
          await work();
        });
        tail = next.catch(() => {});
        return next;
      },
    },
  });
});

afterEach(() => {
  cleanup();
  Reflect.deleteProperty(navigator, 'locks');
  Reflect.deleteProperty(document, 'hidden');
  localStorage.clear();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

type Route = (path: string, init: RequestInit) => Response | Promise<Response> | undefined;
function serve(route: Route = () => undefined) {
  const calls: { path: string; init: RequestInit }[] = [];
  vi.stubGlobal('fetch', async (path: string, init: RequestInit) => {
    calls.push({ path, init });
    const result = route(path, init);
    if (result) {
      return result;
    }
    switch (path) {
      case '/api/status':
        return json(status);
      case '/api/session':
        if (init.method === 'DELETE') {
          return new Response(null, { status: 204 });
        }
        return Response.json(
          {
            storeId: status.storeId,
            login: 'north',
            actorId: 'b'.repeat(32),
            isAdmin: false,
            csrfToken: 'c'.repeat(43),
            expiresAt: new Date(Date.now() + 3600_000).toISOString(),
          },
          { headers: { Date: new Date().toUTCString() } },
        );
      case '/api/spaces':
        return json({ items: [personal, shared] });
      case '/api/spaces/' + personal.id:
        return json(personal);
      case '/api/spaces/' + shared.id:
        return json(shared);
      case '/api/me/tokens':
        return json({ items: [] });
      case sites:
        return json(list);
      case validate:
        return json(valid);
      case '/api/spaces/' + shared.id + '/sites':
        return json({
          ...list,
          spaceId: shared.id,
          membershipId: shared.membershipId,
          items: [second],
        });
      default:
        throw new Error('Unexpected request');
    }
  });
  return {
    calls,
    reads: () => calls.filter(({ path }) => path === sites),
    posts: () => calls.filter(({ path }) => path.endsWith('/validate')),
  };
}

const interact = (action: () => void) => act(() => Promise.resolve(action()));

function payload(body: RequestInit['body']): unknown {
  if (typeof body !== 'string') {
    throw new Error('Expected JSON body');
  }
  return JSON.parse(body);
}

async function open() {
  const client = new Client(null);
  await interact(() => {
    render(<ClientApp client={client} />);
  });
  return client;
}

const button = (name: string) => screen.getByRole('button', { name });
const radio = (name: string) => screen.getByRole('radio', { name });
const click = (node: HTMLElement) =>
  interact(() => {
    fireEvent.click(node);
  });
const advance = (ms: number) =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
const check = () => click(button('Check selection'));
const choose = () => click(radio(first.name));
const has = (text: string) => document.body.textContent?.includes(text) ?? false;
const approved = () => has('No capacity is reserved.');
const failed = () => has('Could not verify access to sites.');

it('displays the shared snapshot, applies both preset fields and checks only the explicit target', async () => {
  const answers = [valid, { ...validation, effective: list.preset.values }, validation];
  const api = serve((path) => (path === validate ? json(answers.shift()) : undefined));
  await open();
  expect(api.reads()).toHaveLength(1);
  expect(has('50% over 15 s')).toBe(true);
  expect(has('Assignable GPUsUnknown')).toBe(true);
  expect(has(list.release.releaseId)).toBe(true);
  expect(has('Check selection')).toBe(false);
  await choose();
  await check();
  expect(approved()).toBe(true);
  await click(radio('Development'));
  expect(approved()).toBe(false);
  await check();
  expect(has('2 CPU · 2048 MiB')).toBe(true);
  await click(radio('1'));
  await check();
  expect(has('1 CPU · 2048 MiB')).toBe(true);
  await click(radio('Defaults'));
  expect(screen.getByRole('radio', { name: '1024', checked: true })).toBeTruthy();
  expect(
    api.posts().map(({ path, init }) => ({
      path,
      method: init.method,
      csrf: new Headers(init.headers).get('X-CSRF-Token') === 'c'.repeat(43),
      marker: new Headers(init.headers).get('X-Envalley-Request'),
      body: payload(init.body),
    })),
  ).toEqual(
    [valid, { ...validation, effective: list.preset.values }, validation].map((result) => ({
      path: validate,
      method: 'POST',
      csrf: true,
      marker: '1',
      body: {
        releaseId: list.release.releaseId,
        presetId: result.presetId,
        parameters: result.effective,
        membershipId: personal.membershipId,
      },
    })),
  );
  expect(localStorage.length).toBe(1);
  expect(sessionStorage.length).toBe(0);
  expect(location.hash).toBe('');
});

it.each([null, 0])('keeps a present GPU distinct from %s assignable devices', (assignable) => {
  render(
    <dl>
      <GpuReadings present={true} assignable={assignable} />
    </dl>,
  );
  expect(screen.getByText('Host GPU present').nextElementSibling?.textContent).toBe('Yes');
  expect(screen.getByText('Assignable GPUs').nextElementSibling?.textContent).toBe(
    assignable === null ? 'Unknown' : '0',
  );
});

it('distinguishes identical labels and actual zero from unavailable readings', async () => {
  const duplicate = { ...second, name: first.name };
  const { readings } = first.snapshot;
  const zero = {
    ...first,
    snapshot: {
      ...first.snapshot,
      readings: { ...readings, containerCpu: { ...readings.containerCpu, value: 0 } },
    },
  };
  serve((path) => (path === sites ? json({ ...list, items: [zero, duplicate] }) : undefined));
  await open();
  expect(has('0% over 15 s')).toBe(true);
  expect(has('Total memory · 2147483648 bytes')).toBe(true);
  await click(radio(first.name + ' · ' + duplicate.id));
  expect(
    screen.getByRole('radio', { name: first.name + ' · ' + duplicate.id, checked: true }),
  ).toBeTruthy();
  expect(
    screen.getByRole('radio', { name: first.name + ' · ' + first.id, checked: false }),
  ).toBeTruthy();
});

it('keeps an explicit offline selection and its limits, then leaves the alternate selected on recovery', async () => {
  const offline = { ...first, state: 'offline', sequence: 3, blockers: ['offline'] };
  let current: typeof offline = first;
  const api = serve((path) => {
    if (path === sites) {
      return json({ ...list, items: [current, second] });
    }
    if (path === validate) {
      return json({
        ...validation,
        effective: list.preset.values,
        sequence: current.sequence,
        compatible: current.state === 'online',
        blockers: current.blockers,
      });
    }
    if (path.endsWith(second.id + '/validate')) {
      return json({ ...validation, effective: list.preset.values, siteId: second.id });
    }
  });
  await open();
  await choose();
  await click(radio('Development'));
  await check();
  expect(approved()).toBe(true);
  current = offline;
  await advance(15_000);
  expect(approved()).toBe(false);
  expect(has('Last known · Docker info received 18 s ago')).toBe(true);
  expect(screen.getByRole('radio', { name: first.name, checked: true })).toBeTruthy();
  await check();
  expect(has('Incompatible · 2 CPU · 2048 MiB')).toBe(true);
  expect(has('Resources may still be running')).toBe(true);
  await click(radio(second.name));
  expect(has('Incompatible')).toBe(false);
  await check();
  expect(approved()).toBe(true);
  current = attempt(4).items[0]!;
  await advance(15_000);
  expect(screen.getByRole('radio', { name: second.name, checked: true })).toBeTruthy();
  expect(approved()).toBe(true);
  expect(api.posts().map(({ path }) => path)).toEqual([
    validate,
    validate,
    sites + '/' + second.id + '/validate',
  ]);
});

it('preserves focused input, suppresses overlapping reads and expires the check without a response', async () => {
  const slow = held();
  let reads = 0;
  const api = serve((path) => (path === sites && ++reads > 1 ? slow.reply : undefined));
  await open();
  await choose();
  await check();
  const control = radio('1');
  control.focus();
  await advance(41_999);
  expect(approved()).toBe(true);
  expect(api.reads()).toHaveLength(2);
  expect(document.activeElement).toBe(control);
  await advance(1);
  expect(has('Stale')).toBe(true);
  expect(approved()).toBe(false);
  await interact(() => slow.finish(json(list)));
  expect(has('Stale')).toBe(true);
  expect(approved()).toBe(false);
  expect(document.activeElement).toBe(control);
});

it('charges a delayed initial GET and rejects a check arriving at the expiry boundary', async () => {
  const initial = held();
  const slow = held();
  serve((path) => (path === sites ? initial.reply : path === validate ? slow.reply : undefined));
  await open();
  expect(has('Loading sites')).toBe(true);
  await advance(40_000);
  await interact(() => initial.finish(json(list)));
  await choose();
  await check();
  await advance(2_000);
  await interact(() => slow.finish(json(valid)));
  expect(approved()).toBe(false);
  expect(has('Stale')).toBe(true);
});

it.each([3, 4])('matches a newer POST to one fresh GET, sequence %i', async (sequence) => {
  const response = held();
  let reads = 0;
  const api = serve((path) => {
    if (path === sites && ++reads > 1) {
      return response.reply;
    }
    if (path === validate) {
      return json({ ...valid, sequence: 3 });
    }
  });
  await open();
  await choose();
  await check();
  expect(approved()).toBe(false);
  await interact(() => response.finish(json(attempt(sequence))));
  expect(approved()).toBe(sequence === 3);
  expect(has('Snapshot ' + sequence)).toBe(true);
  expect(has('Site information changed')).toBe(sequence !== 3);
  expect(api.reads()).toHaveLength(2);
  expect(api.posts()).toHaveLength(1);
});

it('rejects a late check when the background read has already advanced', async () => {
  const response = held();
  let reads = 0;
  const api = serve((path) => {
    if (path === sites && ++reads > 1) {
      return json(attempt(4));
    }
    if (path === validate) {
      return response.reply;
    }
  });
  await open();
  await choose();
  await check();
  await advance(15_000);
  await interact(() => response.finish(json({ ...valid, sequence: 3 })));
  expect(approved()).toBe(false);
  expect(has('Site information changed')).toBe(true);
  expect(has('Snapshot 4')).toBe(true);
  expect(api.reads()).toHaveLength(2);
});

it.each(['success', 'denial'])('ignores a late %s after the form changed', async (mode) => {
  const slow = held();
  const api = serve((path) => (path === validate ? slow.reply : undefined));
  await open();
  await choose();
  await check();
  await click(radio('Development'));
  expect(api.posts()[0]?.init.signal?.aborted).toBe(true);
  await interact(() => slow.finish(mode === 'success' ? json(valid) : error(404, 'not_found')));
  expect(approved()).toBe(false);
  expect(screen.getByRole('radio', { name: '2048', checked: true })).toBeTruthy();
  expect(has(first.name)).toBe(true);
});

it.each(['get', 'post', 'invalid', 'network', 'ambiguous'])(
  'clears only the panel after %s failure and waits for one explicit retry',
  async (mode) => {
    let reject = false;
    const retry = held();
    const api = serve((path) => {
      if (path === sites && reject) {
        if (mode === 'invalid') {
          return json({ ...list, profile: 'private' });
        }
        if (mode === 'network') {
          return Promise.reject(new Error('Connection interrupted'));
        }
        return error(503, 'unavailable');
      }
      if (path === validate && mode === 'ambiguous' && reject) {
        return error(400, 'ambiguous_credentials');
      }
      if (path === validate && mode === 'post' && reject) {
        return error(503, 'unavailable');
      }
      if (path === sites && retrying) {
        return retry.reply;
      }
    });
    let retrying = false;
    await open();
    await choose();
    await check();
    expect(approved()).toBe(true);
    reject = true;
    const inside = mode !== 'network';
    const control = inside ? radio('1') : button('Create token');
    control.focus();
    if (mode === 'post' || mode === 'ambiguous') {
      await check();
    } else {
      await advance(15_000);
    }
    expect(failed()).toBe(true);
    expect(has(first.name)).toBe(false);
    expect(has('Offline')).toBe(false);
    expect(approved()).toBe(false);
    expect(button('Create token')).toBeDefined();
    expect(button('Sign out')).toBeDefined();
    expect(document.activeElement === (inside ? button('Retry') : control)).toBe(true);
    const count = api.reads().length;
    await advance(60_000);
    expect(api.reads()).toHaveLength(count);
    reject = false;
    retrying = true;
    const retryButton = button('Retry');
    await click(retryButton);
    await click(retryButton);
    expect(has(first.name)).toBe(false);
    expect(api.reads()).toHaveLength(count + 1);
    await interact(() => retry.finish(json(list)));
    expect(has(first.name)).toBe(true);
    expect(approved()).toBe(false);
  },
);

it('cancels the outstanding check on a 503 and signs out without a preflight read', async () => {
  const pending = held();
  let reads = 0;
  const api = serve((path) => {
    if (path === sites && ++reads === 2) {
      return error(503, 'unavailable');
    }
    if (path === validate) {
      return pending.reply;
    }
  });
  await open();
  await choose();
  await check();
  await advance(15_000);
  expect(api.posts()[0]?.init.signal?.aborted).toBe(true);
  await interact(() => pending.finish(json(valid)));
  expect(failed()).toBe(true);
  const count = api.calls.length;
  await click(button('Sign out'));
  expect(api.calls.slice(count).map(({ path, init }) => [path, init.method])).toEqual([
    ['/api/session', 'DELETE'],
  ]);
  expect(has('Sign in')).toBe(true);
});

it.each([400, 409, 'digest'])('recovers from a form or release error (%s)', async (mode) => {
  let fail = false;
  const api = serve((path) => {
    if (path !== validate || !fail) {
      return;
    }
    if (typeof mode === 'string') {
      return json({ ...valid, releaseId: 'sha256:' + '5'.repeat(64) });
    }
    return error(mode, mode === 400 ? 'invalid_request' : 'release_changed');
  });
  await open();
  await choose();
  await check();
  expect(approved()).toBe(true);
  fail = true;
  await check();
  expect(approved()).toBe(false);
  if (mode === 400) {
    expect(has('Check the preset and limits')).toBe(true);
    expect(has('Check selection')).toBe(true);
    expect(api.reads()).toHaveLength(1);
  } else {
    expect(has('The release changed')).toBe(true);
    expect(has('Check selection')).toBe(false);
    expect(api.reads()).toHaveLength(2);
  }
});

it.each([403, 404, 'membership'])(
  'rereads spaces once and forgets the target on %s',
  async (mode) => {
    let deny = false;
    const api = serve((path) => {
      if (deny && path === '/api/spaces') {
        return json({ items: [{ ...personal, membershipId: '9'.repeat(32) }, shared] });
      }
      if (!deny || path !== sites) {
        return;
      }
      return typeof mode === 'string'
        ? json({ ...list, membershipId: '9'.repeat(32) })
        : error(mode, 'not_found');
    });
    await open();
    await choose();
    await check();
    deny = true;
    await advance(15_000);
    expect(has(first.name)).toBe(false);
    expect(approved()).toBe(false);
    expect(has('Select it again')).toBe(true);
    await advance(45_000);
    expect(api.reads()).toHaveLength(2);
    expect(api.calls.filter(({ path }) => path === '/api/spaces')).toHaveLength(2);
    deny = false;
    await click(button('Personal (private)'));
    expect(has(first.name)).toBe(true);
    expect(has('Check selection')).toBe(false);
  },
);

it.each(['refresh', 'visibility', 'pageshow'])(
  'restores only the draft after %s and destroys it on readmission',
  async (mode) => {
    let membershipId = personal.membershipId;
    serve((path) => {
      if (path === sites) {
        return json({ ...list, membershipId });
      }
      if (path === '/api/spaces/' + personal.id) {
        return json({ ...personal, membershipId });
      }
      if (path === validate) {
        return json(validation);
      }
    });
    await open();
    await choose();
    await click(radio('Development'));
    await click(radio('1'));
    await check();
    expect(approved()).toBe(true);
    async function reload() {
      if (mode === 'refresh') {
        return click(button('Refresh'));
      }
      const visibility = mode === 'visibility';
      function notify(hidden: boolean) {
        Object.defineProperty(document, 'hidden', { configurable: true, value: hidden });
        if (visibility) {
          document.dispatchEvent(new Event('visibilitychange'));
        } else {
          window.dispatchEvent(
            new PageTransitionEvent(hidden ? 'pagehide' : 'pageshow', { persisted: true }),
          );
        }
      }
      await interact(() => {
        notify(true);
      });
      expect(has(first.name)).toBe(false);
      expect(approved()).toBe(false);
      await interact(() => {
        notify(false);
      });
    }
    await reload();
    expect(approved()).toBe(false);
    for (const name of [first.name, 'Development', '1', '2048']) {
      expect(screen.getByRole('radio', { name, checked: true })).toBeTruthy();
    }
    membershipId = 'c'.repeat(32);
    await reload();
    expect(has(first.name)).toBe(true);
    expect(has('Check selection')).toBe(false);
  },
);

it('does not carry a delayed panel response across navigation or a session marker change', async () => {
  const delayed = held();
  let reads = 0;
  const api = serve((path) => {
    if (path === sites && ++reads === 2) {
      return delayed.reply;
    }
  });
  await open();
  await choose();
  await advance(15_000);
  await click(button('Studio (shared)'));
  expect(api.reads().at(-1)?.init.signal?.aborted).toBe(true);
  await interact(() => delayed.finish(json(list)));
  expect(has(first.name)).toBe(false);
  expect(has(second.name)).toBe(true);
  await click(button('Personal (private)'));
  expect(has('Check selection')).toBe(false);
  await choose();
  localStorage.setItem(marker, 'different');
  await check();
  expect(api.posts()).toHaveLength(0);
  expect(has('Check selection')).toBe(false);
});

it.each([401, 403])(
  'bounds persistent authentication failure %i across two visible tabs and storage delivery',
  async (code) => {
    let rejected = true;
    const api = serve((path) => {
      if (rejected && path === sites) {
        return error(code, code === 401 ? 'unauthenticated' : 'stale_session');
      }
    });
    await open();
    await open();
    const deliver = () =>
      interact(() => {
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
    await deliver();
    await deliver();
    const last = localStorage.getItem(marker);
    const count = api.calls.length;
    expect(api.reads()).toHaveLength(4);
    expect(has(first.name)).toBe(false);
    await deliver();
    await advance(90_000);
    expect(localStorage.getItem(marker)).toBe(last);
    expect(api.calls).toHaveLength(count);
    rejected = false;
    const retries = screen.getAllByRole('button', { name: 'Retry' });
    expect(retries).toHaveLength(2);
    await click(retries[0]!);
    expect(api.reads()).toHaveLength(5);
    expect(has(first.name)).toBe(true);
  },
);

it('expires the result and changes the badge from one reading of the clock', async () => {
  serve();
  await open();
  await choose();
  await check();
  const start = Date.now();
  let calls = 0;
  // Session expiry and the first age check see a fresh site. Further
  // clock reads within this same update would cross the threshold.
  const clock = vi
    .spyOn(Date, 'now')
    .mockImplementation(() => start + (++calls <= 2 ? 41_999 : 42_000));
  try {
    await advance(1000);
    expect(has('Stale') && approved()).toBe(false);
    await advance(1);
    expect(has('Stale')).toBe(true);
    expect(approved()).toBe(false);
  } finally {
    clock.mockRestore();
  }
});

it('does not tick when the only card has no age to show', async () => {
  const item = { ...first, state: 'unverified', blockers: ['unverified'], snapshot: null };
  const api = serve((path) => (path === sites ? json({ ...list, items: [item] }) : undefined));
  await open();
  expect(has('Unverified')).toBe(true);
  const timers = vi.spyOn(window, 'setTimeout');
  try {
    await advance(14999);
    expect(timers.mock.calls.some(([, ms]) => ms === 1000)).toBe(false);
    await advance(1);
    expect(api.reads()).toHaveLength(2);
  } finally {
    timers.mockRestore();
  }
});

it.each(['defaults', 'preset'])(
  'rejects a contradictory check on the same snapshot with %s',
  async (mode) => {
    const snapshot = {
      ...first.snapshot,
      capabilities: { ...first.snapshot.capabilities, guestRouteProvided: false },
    };
    const item = { ...first, snapshot, blockers: ['guestRouteMissing'] };
    serve((path) => {
      if (path === sites) {
        return json({ ...list, items: [item] });
      }
      if (path === validate && mode === 'preset') {
        return json({ ...validation, effective: list.preset.values });
      }
    });
    await open();
    await choose();
    expect(has('Default settings blocked')).toBe(true);
    if (mode === 'preset') {
      await click(radio('Development'));
    }
    await check();
    expect(approved()).toBe(false);
    expect(failed()).toBe(true);
  },
);

it('never rounds memory up to an unattainable limit', async () => {
  const { readings } = first.snapshot;
  const memoryTotal = { ...readings.memoryTotal, value: 1024 * 1048576 - 4096 };
  const snapshot = { ...first.snapshot, readings: { ...readings, memoryTotal } };
  const item = { ...first, snapshot, blockers: ['memoryExceedsTotal'] };
  serve((path) => (path === sites ? json({ ...list, items: [item] }) : undefined));
  await open();
  expect(has('<1024 MiB')).toBe(true);
  expect(has('The memory limit exceeds total capacity')).toBe(true);
});

it.each([403, 404])(
  'keeps token creation and its one-time disclosure usable during a persistent Sites %i',
  async (code) => {
    const token = {
      id: 'a'.repeat(32),
      name: 'Job',
      spaceId: personal.id,
      createdAt: validation.checkedAt,
    };
    let created = false;
    const api = serve((path, init) => {
      if (path === sites) {
        return error(code, code === 403 ? 'forbidden' : 'not_found');
      }
      if (path === '/api/me/tokens' && init.method === 'POST') {
        created = true;
        return Response.json({ ...token, token: 't'.repeat(43) }, { status: 201 });
      }
      if (path === '/api/me/tokens' && created) {
        return json({ items: [token] });
      }
    });
    await open();
    expect(failed()).toBe(true);
    expect(api.calls.filter(({ path }) => path === '/api/spaces')).toHaveLength(2);
    await interact(() => {
      fireEvent.change(screen.getByLabelText('Token name'), { target: { value: token.name } });
    });
    await click(button('Create token'));
    await advance(45000);
    expect(document.querySelector('code.secret')?.textContent === 't'.repeat(43)).toBe(true);
    expect(failed()).toBe(true);
    expect(api.reads()).toHaveLength(2);
  },
);

it.each(['same', 'other', 'without logout'])(
  'resumes Sites after a confirmed login in another tab (%s)',
  async (mode) => {
    let phase = 'failed';
    const api = serve((path) => {
      if (phase === 'failed' && path === sites) {
        return error(401, 'unauthenticated');
      }
      if (path === '/api/session') {
        if (phase === 'guest') {
          return error(401, 'unauthenticated');
        }
        if (phase === 'new') {
          return Response.json(
            {
              storeId: status.storeId,
              login: mode === 'other' ? 'south' : 'north',
              actorId: (mode === 'other' ? 'a' : 'b').repeat(32),
              isAdmin: false,
              csrfToken: 'd'.repeat(43),
              expiresAt: new Date(Date.now() + 3600_000).toISOString(),
            },
            { headers: { Date: new Date().toUTCString() } },
          );
        }
      }
    });
    const switchTab = (next: string) =>
      interact(() => {
        phase = next;
        localStorage.setItem(marker, next);
        window.dispatchEvent(new StorageEvent('storage', { key: marker }));
      });
    await open();
    expect(api.reads()).toHaveLength(2);
    await switchTab('same session');
    expect(api.reads()).toHaveLength(2);
    if (mode !== 'without logout') {
      await switchTab('guest');
      expect(has('Sign in')).toBe(true);
    }
    await switchTab('new');
    expect(api.reads()).toHaveLength(3);
    expect(has(first.name)).toBe(true);
  },
);

it('waits for the membership recheck and ignores its answer after navigation', async () => {
  const grant = held();
  let requests = 0;
  const api = serve((path) => {
    if (path === sites) {
      return error(404, 'not_found');
    }
    if (path === '/api/spaces' && ++requests === 2) {
      return grant.reply;
    }
  });
  await open();
  expect(has('Loading sites')).toBe(true);
  expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
  await click(button('Studio (shared)'));
  expect(has(second.name)).toBe(true);
  await interact(() => grant.finish(json({ items: [personal] })));
  expect(has(second.name)).toBe(true);
  expect(failed()).toBe(false);
  expect(api.reads()).toHaveLength(1);
});

it('allows a lower memory limit to clear a capacity blocker', async () => {
  const { readings } = first.snapshot;
  const memoryTotal = { ...readings.memoryTotal, value: 512 * 1048576 };
  const snapshot = { ...first.snapshot, readings: { ...readings, memoryTotal } };
  const item = { ...first, snapshot, blockers: ['memoryExceedsTotal'] };
  serve((path) => {
    if (path === sites) {
      return json({ ...list, items: [item] });
    }
    if (path === validate) {
      return json({ ...valid, effective: { ...defaults, memoryMiB: 512 } });
    }
  });
  await open();
  await choose();
  await click(radio('512'));
  await check();
  expect(approved()).toBe(true);
});

it('spends the single automatic retry even if another tab interrupts that request', async () => {
  const delayed = held();
  let attempts = 0;
  const api = serve((path) => {
    if (path === sites) {
      attempts += 1;
      if (attempts === 1) {
        return error(401, 'unauthenticated');
      }
      if (attempts === 2) {
        return delayed.reply;
      }
    }
  });
  await open();
  expect(api.reads()).toHaveLength(2);
  await interact(() => {
    localStorage.setItem(marker, 'interrupted');
    window.dispatchEvent(new StorageEvent('storage', { key: marker }));
  });
  expect(api.reads()[1]?.init.signal?.aborted).toBe(true);
  await interact(() => delayed.finish(json(list)));
  await advance(45_000);
  expect(api.reads()).toHaveLength(2);
  expect(has(first.name)).toBe(false);
  await click(button('Retry'));
  expect(api.reads()).toHaveLength(3);
  expect(has(first.name)).toBe(true);
});

it.each(['same', 'other'])(
  'resumes Sites after Sign out while hidden before 204 and a new login (%s)',
  async (mode) => {
    const logout = held();
    let phase: 'failed' | 'signed-out' | 'new' = 'failed';
    const api = serve((path, init) => {
      if (phase === 'failed' && path === sites) {
        return error(401, 'unauthenticated');
      }
      if (path === '/api/session' && init.method === 'DELETE') {
        return logout.reply;
      }
      if (path === '/api/session' && phase === 'new') {
        return Response.json(
          {
            storeId: status.storeId,
            login: mode === 'other' ? 'south' : 'north',
            actorId: (mode === 'other' ? 'a' : 'b').repeat(32),
            isAdmin: false,
            csrfToken: 'e'.repeat(43),
            expiresAt: new Date(Date.now() + 3600_000).toISOString(),
          },
          { headers: { Date: new Date().toUTCString() } },
        );
      }
    });
    await open();
    expect(api.reads()).toHaveLength(2);
    await click(button('Sign out'));
    await interact(() => {
      Object.defineProperty(document, 'hidden', { configurable: true, value: true });
      document.dispatchEvent(new Event('visibilitychange'));
    });
    phase = 'signed-out';
    await interact(() => logout.finish(new Response(null, { status: 204 })));
    phase = 'new';
    await interact(() => {
      localStorage.setItem(marker, 'other-tab-login');
      Object.defineProperty(document, 'hidden', { configurable: true, value: false });
      document.dispatchEvent(new Event('visibilitychange'));
    });
    expect(api.reads()).toHaveLength(3);
    expect(has(first.name)).toBe(true);
  },
);

it('resumes Sites after 403 stale_session swaps session on dashboard Refresh or Sign out', async () => {
  // Path 1: stopped on dashboard (after interrupted retry) + Refresh gets 403 stale_session.
  const delayed = held();
  let reads = 0;
  let tokensMode: 'ok' | 'same-403' | 'swap-403' = 'ok';
  let currentSession: 'old' | 'new' = 'old';
  const api = serve((path) => {
    if (path === sites && currentSession === 'old') {
      reads += 1;
      if (reads === 1) {
        return error(401, 'unauthenticated');
      }
      if (reads === 2) {
        return delayed.reply;
      }
    }
    if (path === '/api/me/tokens' && tokensMode !== 'ok') {
      if (tokensMode === 'swap-403') {
        currentSession = 'new';
      }
      tokensMode = 'ok';
      return error(403, 'stale_session');
    }
    if (path === '/api/session' && currentSession === 'new') {
      return Response.json(
        {
          storeId: status.storeId,
          login: 'south',
          actorId: 'a'.repeat(32),
          isAdmin: false,
          csrfToken: 'f'.repeat(43),
          expiresAt: new Date(Date.now() + 3600_000).toISOString(),
        },
        { headers: { Date: new Date().toUTCString() } },
      );
    }
  });
  await open();
  expect(api.reads()).toHaveLength(2);
  await interact(() => {
    localStorage.setItem(marker, 'interrupted');
    window.dispatchEvent(new StorageEvent('storage', { key: marker }));
  });
  await interact(() => delayed.finish(error(401, 'unauthenticated')));
  expect(failed()).toBe(true);
  // 403 stale_session returning the same session keeps Sites stopped.
  tokensMode = 'same-403';
  await click(button('Refresh'));
  expect(api.reads()).toHaveLength(2);
  expect(failed()).toBe(true);
  // 403 stale_session after another tab swapped to a new session resumes Sites.
  tokensMode = 'swap-403';
  await click(button('Refresh'));
  expect(api.reads()).toHaveLength(3);
  expect(has(first.name)).toBe(true);
});

it('resumes Sites when Sign out after two 401s hits 403 stale_session with a new session', async () => {
  let currentSession: 'old' | 'new' = 'old';
  const api = serve((path, init) => {
    if (path === sites && currentSession === 'old') {
      return error(401, 'unauthenticated');
    }
    if (path === '/api/session' && init.method === 'DELETE') {
      currentSession = 'new';
      return error(403, 'stale_session');
    }
    if (path === '/api/session' && currentSession === 'new') {
      return Response.json(
        {
          storeId: status.storeId,
          login: 'south',
          actorId: 'a'.repeat(32),
          isAdmin: false,
          csrfToken: 'g'.repeat(43),
          expiresAt: new Date(Date.now() + 3600_000).toISOString(),
        },
        { headers: { Date: new Date().toUTCString() } },
      );
    }
  });
  await open();
  expect(api.reads()).toHaveLength(2);
  await click(button('Sign out'));
  expect(api.reads()).toHaveLength(3);
  expect(has(first.name)).toBe(true);
});

it.each([
  {
    name: 'higher memory cannot clear a blocked default on 512 MiB',
    memoryBytes: 512 * 1048576,
    cpuTotal: 2,
    cardBlockers: ['memoryExceedsTotal'],
    pick: ['Development'],
    post: { ...validation, effective: { cpu: 2, memoryMiB: 2048 }, compatible: true, blockers: [] },
  },
  {
    name: 'lower memory cannot invent a blocker when default fits',
    memoryBytes: 1024 * 1048576,
    cpuTotal: 2,
    cardBlockers: [],
    pick: ['512'],
    post: {
      ...valid,
      effective: { cpu: 1, memoryMiB: 512 },
      compatible: false,
      blockers: ['memoryExceedsTotal'],
    },
  },
  {
    name: 'higher CPU cannot pass when total CPU is 1',
    memoryBytes: 2048 * 1048576,
    cpuTotal: 1,
    cardBlockers: [],
    pick: ['2'],
    post: { ...valid, effective: { cpu: 2, memoryMiB: 1024 }, compatible: true, blockers: [] },
  },
  {
    name: 'equal CPU cannot fail when total CPU is 2',
    memoryBytes: 2048 * 1048576,
    cpuTotal: 2,
    cardBlockers: [],
    pick: ['2'],
    post: {
      ...valid,
      effective: { cpu: 2, memoryMiB: 1024 },
      compatible: false,
      blockers: ['cpuExceedsTotal'],
    },
  },
])('rejects inconsistent limit verdicts on the same snapshot: $name', async (scenario) => {
  const { readings } = first.snapshot;
  const snapshot = {
    ...first.snapshot,
    readings: {
      ...readings,
      cpuTotal: { ...readings.cpuTotal, value: scenario.cpuTotal },
      memoryTotal: { ...readings.memoryTotal, value: scenario.memoryBytes },
    },
  };
  const item = { ...first, snapshot, blockers: scenario.cardBlockers };
  serve((path) => {
    if (path === sites) {
      return json({ ...list, items: [item] });
    }
    if (path === validate) {
      return json(scenario.post);
    }
  });
  await open();
  await choose();
  for (const choice of scenario.pick) {
    await click(radio(choice));
  }
  await check();
  expect(approved()).toBe(false);
  expect(failed()).toBe(true);
});

it.each(['release', 'removed', '409'])(
  'keeps keyboard focus inside Sites when focused controls unmount on %s',
  async (mode) => {
    let phase = 0;
    const altRelease = { ...list.release, releaseId: 'sha256:' + '9'.repeat(64) };
    serve((path) => {
      if (path === sites && phase > 0) {
        if (mode === 'release') {
          return json({ ...list, release: altRelease });
        }
        if (mode === 'removed') {
          return json({ ...list, items: [second] });
        }
      }
      if (path === validate && mode === '409') {
        return error(409, 'release_changed');
      }
    });
    await open();
    await choose();
    const control = mode === '409' ? button('Check selection') : radio('1');
    control.focus();
    expect(document.activeElement).toBe(control);
    phase = 1;
    if (mode === '409') {
      await check();
    } else {
      await advance(15_000);
    }
    const panelRoot = document.querySelector('.sites');
    expect(panelRoot).toBeTruthy();
    expect(document.activeElement).not.toBe(document.body);
    expect(panelRoot?.contains(document.activeElement)).toBe(true);
  },
);

it('does not steal external focus when controls unmount inside Sites', async () => {
  let removed = false;
  serve((path) => (path === sites && removed ? json({ ...list, items: [second] }) : undefined));
  await open();
  await choose();
  const external = button('Create token');
  external.focus();
  expect(document.activeElement).toBe(external);
  removed = true;
  await advance(15_000);
  expect(document.activeElement).toBe(external);
});

it('advances age monotonically after suspend and backwards UTC step without 1ms timer churn', async () => {
  let active = performance.now();
  let wall = Date.now();
  const perfSpy = vi.spyOn(performance, 'now').mockImplementation(() => active);
  const dateSpy = vi.spyOn(Date, 'now').mockImplementation(() => wall);
  const timers = vi.spyOn(window, 'setTimeout');
  try {
    serve();
    await open();
    await choose();
    await check();
    expect(approved()).toBe(true);
    // Sleep 38s, then 1s active (total age: 3s + 39s = 42s).
    active += 1_000;
    wall += 39_000;
    await advance(1_000);
    expect(has('Stale')).toBe(false);
    expect(approved()).toBe(true);
    // Wall clock steps back 7s while 2.999s active pass (total age: 42s + 2.999s = 44.999s).
    active += 2_999;
    wall -= 7_000;
    await advance(1_000);
    expect(has('Stale')).toBe(false);
    expect(approved()).toBe(true);
    // 1ms more active crosses 45.000s (stale) in a single tick without spinning 1ms timers.
    timers.mockClear();
    active += 1;
    await advance(1);
    expect(has('Stale')).toBe(true);
    expect(approved()).toBe(false);
    expect(timers.mock.calls.filter(([, ms]) => ms === 1)).toHaveLength(0);
  } finally {
    timers.mockRestore();
    dateSpy.mockRestore();
    perfSpy.mockRestore();
  }
});

it('does not trigger a catch-up GET when a late stale POST arrives after a newer online GET', async () => {
  const response = held();
  let reads = 0;
  const api = serve((path) => {
    if (path === sites && ++reads > 1) {
      return json(attempt(4));
    }
    if (path === validate) {
      return response.reply;
    }
  });
  await open();
  await choose();
  await check();
  await advance(15_000);
  await interact(() =>
    response.finish(json({ ...valid, sequence: 3, compatible: false, blockers: ['stale'] })),
  );
  expect(approved()).toBe(false);
  expect(has('Site information changed')).toBe(true);
  expect(has('Snapshot 4')).toBe(true);
  expect(api.reads()).toHaveLength(2);
});

it('fails closed on non-release_changed 409 from POST /validate without reloading as release change', async () => {
  const api = serve((path) => (path === validate ? error(409, 'conflict') : undefined));
  await open();
  await choose();
  await check();
  expect(failed()).toBe(true);
  expect(has('The release changed')).toBe(false);
  expect(api.reads()).toHaveLength(1);
});

it('rejects capacity blockers on unknown totals and contradictory GET cards', async () => {
  const { readings } = first.snapshot;
  const unknownCpu = {
    source: 'unavailable',
    scope: 'engine',
    unit: 'logicalCpu',
    value: null,
    measuredAt: null,
    receivedAt: null,
    ageMs: null,
    intervalMs: null,
  };
  serve((path) => {
    if (path === sites) {
      return json({
        ...list,
        items: [
          {
            ...first,
            blockers: ['requirementsUnknown'],
            snapshot: { ...first.snapshot, readings: { ...readings, cpuTotal: unknownCpu } },
          },
        ],
      });
    }
    if (path === validate) {
      return json({
        ...valid,
        effective: { cpu: 2, memoryMiB: 1024 },
        compatible: false,
        blockers: ['requirementsUnknown', 'cpuExceedsTotal'],
      });
    }
  });
  await open();
  await choose();
  await click(radio('2'));
  await check();
  expect(failed()).toBe(true);
});

it('rejects memoryExceedsTotal when requested memory equals memoryTotal', async () => {
  serve((path) => {
    if (path === validate) {
      return json({
        ...validation,
        effective: { cpu: 2, memoryMiB: 2048 },
        compatible: false,
        blockers: ['memoryExceedsTotal'],
      });
    }
  });
  await open();
  await choose();
  await click(radio('Development'));
  await check();
  expect(failed()).toBe(true);
});

it('keeps the single automatic retry working under React StrictMode and stops on persistent 401', async () => {
  let delivered = 0;
  let persist = false;
  const api = serve((path, init) => {
    if (path === sites) {
      return Promise.resolve().then(() => {
        if (init.signal?.aborted) {
          return json(list);
        }
        delivered += 1;
        if (persist || delivered === 1) {
          return error(401, 'unauthenticated');
        }
        return json(list);
      });
    }
  });
  const client = new Client(null);
  await interact(() => {
    render(
      <StrictMode>
        <ClientApp client={client} />
      </StrictMode>,
    );
  });
  expect(delivered).toBe(2);
  expect(has(first.name)).toBe(true);
  // Persistent 401 under StrictMode still stops after the single automatic retry.
  persist = true;
  await advance(15_000);
  const afterStop = delivered;
  const callsAfterStop = api.calls.length;
  expect(has(first.name)).toBe(false);
  expect(afterStop).toBe(4);
  await advance(60_000);
  expect(delivered).toBe(afterStop);
  expect(api.calls).toHaveLength(callsAfterStop);
});

it('avoids recomputing labels and formatting detail or result timestamps on 1s age ticks', async () => {
  serve();
  await open();
  await interact(() => {
    fireEvent.click(screen.getByRole('radio', { name: first.name }));
  });
  await interact(() => {
    fireEvent.click(screen.getByRole('button', { name: 'Check selection' }));
  });
  expect(has('Compatible · 1 CPU · 1024 MiB')).toBe(true);
  const localeSpy = vi.spyOn(Date.prototype, 'toLocaleString');
  const normSpy = vi.spyOn(String.prototype, 'normalize');
  try {
    await advance(1_000);
    await advance(1_000);
    await advance(1_000);
    expect(localeSpy).not.toHaveBeenCalled();
    expect(normSpy).not.toHaveBeenCalled();
    expect(has('6 s ago')).toBe(true);
  } finally {
    normSpy.mockRestore();
    localeSpy.mockRestore();
  }
});

it('updates memoized details on background refresh and preserves previous label on out-of-order GET', async () => {
  const initialAttemptAt = '2026-03-01T04:05:25Z';
  let reply: unknown = {
    ...list,
    items: [
      {
        ...first,
        name: 'Builder v2',
        sequence: 3,
        lastAttemptAt: initialAttemptAt,
        snapshot: { ...first.snapshot, sequence: 3 },
      },
    ],
  };
  serve((path) => (path === sites ? json(reply) : undefined));
  await open();
  await interact(() => {
    fireEvent.click(screen.getByRole('radio', { name: 'Builder v2' }));
  });
  expect(has('Selected site · Builder v2')).toBe(true);
  expect(screen.getByRole('button', { name: 'Copy site ID for Builder v2' })).toBeTruthy();

  const initialAttempt = new Date(initialAttemptAt).toLocaleString();
  expect(has(initialAttempt)).toBe(true);

  // An out-of-order GET (sequence 2 < 3) must keep previous's label and details.
  const olderAttemptAt = '2026-03-01T04:05:00Z';
  reply = {
    ...list,
    items: [
      {
        ...first,
        name: 'Builder v1',
        sequence: 2,
        lastAttemptAt: olderAttemptAt,
        snapshot: { ...first.snapshot, sequence: 2 },
      },
    ],
  };
  await advance(15_000);
  expect(screen.getByRole('radio', { name: 'Builder v2' })).toBeTruthy();
  expect(screen.queryByRole('radio', { name: 'Builder v1' })).toBeNull();
  expect(screen.getByRole('button', { name: 'Copy site ID for Builder v2' })).toBeTruthy();
  expect(has('Selected site · Builder v2')).toBe(true);
  expect(has(initialAttempt)).toBe(true);
  expect(has(new Date(olderAttemptAt).toLocaleString())).toBe(false);

  // A newer background GET transitioning online -> offline keeps the old snapshot
  // data while updating SiteDetails with the new lastAttemptAt.
  const attemptAt = '2026-03-01T04:06:30Z';
  reply = {
    ...list,
    items: [
      {
        ...first,
        name: 'Builder v2',
        state: 'offline',
        sequence: 4,
        lastAttemptAt: attemptAt,
        blockers: ['offline'],
        snapshot: { ...first.snapshot, sequence: 3 },
      },
    ],
  };
  await advance(15_000);
  expect(has(new Date(attemptAt).toLocaleString())).toBe(true);
  expect(has(initialAttempt)).toBe(false);
});
