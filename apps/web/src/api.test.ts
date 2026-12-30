import { afterEach, expect, it, vi } from 'vitest';
import example from '../../../fixtures/status.json';
import { check, getStatus, signIn } from './api.js';

afterEach(() => {
  vi.unstubAllGlobals();
});

it('requests the shared JSON contract from this origin without caching', async () => {
  const request = vi.fn<typeof fetch>().mockResolvedValue(Response.json(example));
  vi.stubGlobal('fetch', request);
  const { signal } = new AbortController();
  await expect(getStatus(signal)).resolves.toEqual(example);
  expect(request).toHaveBeenCalledExactlyOnceWith('/api/status', {
    signal,
    cache: 'no-store',
    headers: { Accept: 'application/json' },
  });
});

it.each([
  null,
  {},
  { storeId: example.storeId },
  { runId: example.runId },
  { ...example, storeId: 1 },
  { ...example, storeId: '0123' },
  { ...example, runId: 'g'.repeat(32) },
  { ...example, runId: example.runId.toUpperCase() },
  { ...example, runId: example.runId + '0' },
])('rejects invalid status %j', async (value) => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(value)));
  await expect(getStatus(new AbortController().signal)).rejects.toThrow();
});

it('rejects an empty SpaceList payload per OpenAPI minItems 1', () => {
  expect(check.spaces({ items: [] })).toBe(false);
});

it('rejects a signIn SessionSnapshot whose storeId does not match the expected store', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn().mockResolvedValue(
      Response.json({
        storeId: 'f'.repeat(32),
        actorId: '2'.repeat(32),
        login: 'north',
        isAdmin: true,
        csrfToken: 'a'.repeat(43),
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      }),
    ),
  );
  await expect(
    signIn('north', 'example password', example.storeId).then(() => undefined),
  ).rejects.toThrow('Unexpected Hub session');
});
