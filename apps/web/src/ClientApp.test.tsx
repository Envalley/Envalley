import { act, cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import example from '../../../fixtures/status.json';
import { ClientApp } from './ClientApp.js';
import { Client } from './client.js';
import type { HubStatus } from './api.js';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function expectError() {
  expect(screen.getByText('Could not load Hub status.')).toBeDefined();
  expect(screen.getByRole('alert')).toBeDefined();
  expect(screen.getByRole('button', { name: 'Retry' })).toBeDefined();
  expect(screen.queryByText('Connected')).toBeNull();
  expect(screen.queryByText('Store ID')).toBeNull();
  expect(screen.queryByText('Run ID')).toBeNull();
  const text = screen.getByRole('main').textContent;
  expect(text).not.toContain(example.storeId);
  expect(text).not.toContain(example.runId);
  expect(text).not.toContain('private detail');
}

function expectIds(pair: HubStatus) {
  const value = (label: string) =>
    screen.getByText(label).closest('dt')?.nextElementSibling?.textContent;
  expect(value('Store ID')).toBe(pair.storeId);
  expect(value('Run ID')).toBe(pair.runId);
}

it('announces loading and then both IDs from the response without polling', async () => {
  vi.useFakeTimers();
  const pending = Promise.withResolvers<Response>();
  const request = vi.fn<typeof fetch>().mockReturnValue(pending.promise);
  vi.stubGlobal('fetch', request);
  render(<ClientApp client={new Client(null)} />);
  const region = screen.getByRole('status');
  expect(region.textContent).toContain('Checking Hub…');
  expect(screen.queryByRole('button')).toBeNull();
  await act(async () => {
    pending.resolve(Response.json(example));
    await pending.promise;
  });
  expect(region.textContent).toContain('Connected');
  await act(() => vi.advanceTimersByTimeAsync(30_000));
  expect(screen.getByRole('status')).toBe(region);
  expect(region.textContent).toContain('Connected');
  expectIds(example);
  expect(request).toHaveBeenCalledTimes(1);
});

it.each([
  ['503 with valid status', Response.json(example, { status: 503 })],
  [
    'valid JSON with HTML content type',
    new Response(JSON.stringify(example), { headers: { 'Content-Type': 'text/html' } }),
  ],
  ['HTML', new Response('<p>private detail</p>', { headers: { 'Content-Type': 'text/html' } })],
  [
    'malformed JSON',
    new Response('private detail', { headers: { 'Content-Type': 'application/json' } }),
  ],
  ['invalid ID', Response.json({ ...example, runId: 'private detail' })],
] as const)('offers recovery for %s without showing data', async (_, response) => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response));
  render(<ClientApp client={new Client(null)} />);
  await screen.findByRole('button', { name: 'Retry' });
  expectError();
});

it('recovers from a network failure with one new request', async () => {
  const user = userEvent.setup();
  const request = vi
    .fn<typeof fetch>()
    .mockRejectedValueOnce(new Error('private detail'))
    .mockResolvedValueOnce(Response.json(example));
  vi.stubGlobal('fetch', request);
  render(<ClientApp client={new Client(null)} />);
  const retry = await screen.findByRole('button', { name: 'Retry' });
  expectError();
  await user.click(retry);
  await screen.findByText('Connected');
  expectIds(example);
  expect(request).toHaveBeenCalledTimes(2);
});

it('keeps a completed response when rendering crosses the deadline', async () => {
  vi.useFakeTimers();
  const response = Promise.withResolvers<Response>();
  vi.stubGlobal('fetch', vi.fn().mockReturnValue(response.promise));
  render(<ClientApp client={new Client(null)} />);
  await act(async () => {
    await vi.advanceTimersByTimeAsync(4999);
    response.resolve(Response.json(example));
    await vi.advanceTimersByTimeAsync(1);
  });
  expect(screen.getByRole('status').textContent).toContain('Connected');
  expectIds(example);
});

it('times out at five seconds, accepts keyboard retry and ignores a late answer', async () => {
  vi.useFakeTimers();
  const slow = Promise.withResolvers<Response>();
  const next = Promise.withResolvers<Response>();
  const request = vi
    .fn<typeof fetch>()
    .mockReturnValueOnce(slow.promise)
    .mockReturnValueOnce(next.promise);
  vi.stubGlobal('fetch', request);
  render(<ClientApp client={new Client(null)} />);
  const region = screen.getByRole('status');
  await act(() => vi.advanceTimersByTimeAsync(4999));
  expect(region.textContent).toContain('Checking Hub…');
  await act(() => vi.advanceTimersByTimeAsync(1));
  expectError();
  expect(request.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
  vi.useRealTimers();
  const user = userEvent.setup();
  await user.tab();
  expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Retry' }));
  await user.keyboard('{Enter}');
  expect(region.textContent).toContain('Checking Hub…');
  expect(screen.queryByRole('button')).toBeNull();
  expect(request).toHaveBeenCalledTimes(2);
  const fresh = { storeId: 'a'.repeat(32), runId: 'b'.repeat(32) };
  await act(async () => {
    next.resolve(Response.json(fresh));
    await next.promise;
  });
  await act(async () => {
    slow.resolve(Response.json(example));
    await slow.promise;
  });
  expect(screen.getByRole('status')).toBe(region);
  expect(region.textContent).toContain('Connected');
  expectIds(fresh);
  expect(screen.queryByText(example.runId)).toBeNull();
});

it('cancels the outstanding request when leaving', () => {
  const request = vi.fn<typeof fetch>().mockReturnValue(new Promise(() => {}));
  vi.stubGlobal('fetch', request);
  const view = render(<ClientApp client={new Client(null)} />);
  const signal = request.mock.calls[0]?.[1]?.signal;
  expect(signal?.aborted).toBe(false);
  view.unmount();
  expect(signal?.aborted).toBe(true);
});
