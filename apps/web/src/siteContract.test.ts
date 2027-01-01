import { expect, it } from 'vitest';
import { list, validation } from '../../../fixtures/site-selection.json';
import { selectionResult, siteList } from './siteContract.js';

const item = list.items[0]!;
const { snapshot } = item;
const { readings } = snapshot;
const { containerCpu } = readings;
const noCpu = {
  source: 'unavailable',
  scope: 'container',
  unit: 'percentOfOneCpu',
  value: null,
  measuredAt: null,
  receivedAt: null,
  ageMs: null,
  intervalMs: null,
};
const withSite = (fields: object) => ({ ...list, items: [{ ...item, ...fields }] });
const withSnapshot = (fields: object) => withSite({ snapshot: { ...snapshot, ...fields } });
const withReadings = (fields: object) => withSnapshot({ readings: { ...readings, ...fields } });

it('accepts both Hub responses, including an actual zero and absent measurements', () => {
  expect(siteList(list)).toBe(true);
  expect(selectionResult(validation)).toBe(true);
  expect(siteList(withReadings({ containerCpu: { ...containerCpu, value: 0 } }))).toBe(true);
  expect(
    siteList(
      withSite({
        blockers: ['platformUnsupported', 'cpuLimitUnsupported', 'guestRouteMissing'],
        snapshot: {
          ...snapshot,
          capabilities: {
            ...snapshot.capabilities,
            os: 'windows',
            cpuPeriod: false,
            guestRouteProvided: false,
          },
          readings: { ...readings, containerCpu: noCpu },
        },
      }),
    ),
  ).toBe(true);
  expect(siteList(withSite({ state: 'offline', sequence: 3, blockers: ['offline'] }))).toBe(true);
  expect(
    siteList(
      withSite({
        state: 'pending',
        lastAttemptAt: null,
        snapshot: null,
        sequence: 0,
        blockers: ['pending'],
      }),
    ),
  ).toBe(true);
  expect(
    selectionResult({
      ...validation,
      compatible: false,
      blockers: ['cpuExceedsTotal', 'guestRouteMissing'],
    }),
  ).toBe(true);
});

it.each([
  null,
  {},
  { ...list, profile: 'unknown' },
  { ...list, membershipId: undefined },
  { ...list, spaceId: '../' },
  { ...list, items: [item, item] },
  { ...list, release: { ...list.release, releaseId: 'sha256:abcd' } },
  { ...list, release: { ...list.release, image: 'docker.io/library/debian:latest' } },
  {
    ...list,
    release: { ...list.release, storage: { ...list.release.storage, secret: 'unknown' } },
  },
  { ...list, preset: { ...list.preset, values: { cpu: 2, memoryMiB: 4096 } } },
  withSite({ id: 'invalid' }),
  withSite({ name: '\0' }),
  withSite({ sequence: 2 ** 53 }),
  withSite({ sequence: 1 }),
  withSite({ state: 'pending', blockers: ['pending'] }),
  withSite({ state: 'offline', blockers: ['offline'] }),
  withSite({ blockers: ['offline'] }),
  withSite({ state: 'offline', sequence: 3, blockers: [] }),
  withSite({ state: 'unverified', sequence: 3, blockers: ['offline'] }),
  withSite({ state: 'stale', blockers: ['stale'] }),
  withSite({ snapshot: null }),
  withSite({ lastAttemptAt: null }),
  withSite({ lastAttemptAt: '2026-02-31T12:00:00Z' }),
  withSite({ sequence: 1, snapshot: { ...snapshot, sequence: 1 } }),
  withSite({
    blockers: ['platformUnsupported'],
    snapshot: { ...snapshot, capabilities: { ...snapshot.capabilities, os: 'windows' } },
  }),
  withSnapshot({ ageMs: -1 }),
  withSnapshot({ ageMs: 45000 }),
  withSnapshot({ capabilities: { ...snapshot.capabilities, cpuQuota: 1 } }),
  withSnapshot({ capabilities: { ...snapshot.capabilities, architecture: 'x86_64' } }),
  withReadings({ gpuPresent: { ...readings.gpuPresent, value: false } }),
  withReadings({ cpuAvailable: { ...readings.cpuAvailable, value: 0 } }),
  withReadings({ cpuTotal: { ...readings.cpuTotal, ageMs: 18000 } }),
  withReadings({ memoryTotal: { ...readings.memoryTotal, value: 2 ** 53 } }),
  withReadings({ memoryTotal: { ...readings.memoryTotal, unit: 'MiB' } }),
  withSite({ blockers: ['cpuExceedsTotal'] }),
  withSite({
    blockers: ['requirementsUnknown', 'cpuExceedsTotal'],
    snapshot: {
      ...snapshot,
      readings: {
        ...readings,
        cpuTotal: {
          source: 'unavailable',
          scope: 'engine',
          unit: 'logicalCpu',
          value: null,
          measuredAt: null,
          receivedAt: null,
          ageMs: null,
          intervalMs: null,
        },
      },
    },
  }),
  withReadings({ memoryTotal: { ...readings.memoryTotal, value: 512 * 1_048_576 } }),
  withSite({ blockers: ['memoryExceedsTotal'] }),
  // Missing or spurious capability/requirement blockers on online cards.
  withSnapshot({
    capabilities: { ...snapshot.capabilities, os: null },
    readings: { ...readings, containerCpu: noCpu },
  }),
  withSite({ blockers: ['requirementsUnknown'] }),
  withSnapshot({ capabilities: { ...snapshot.capabilities, architecture: 'arm64' } }),
  withSnapshot({
    capabilities: { ...snapshot.capabilities, os: 'windows' },
    readings: { ...readings, containerCpu: noCpu },
  }),
  withSite({ blockers: ['platformUnsupported'] }),
  withSnapshot({ capabilities: { ...snapshot.capabilities, cpuPeriod: false } }),
  withSnapshot({ capabilities: { ...snapshot.capabilities, cpuQuota: false } }),
  withSite({ blockers: ['cpuLimitUnsupported'] }),
  withSnapshot({ capabilities: { ...snapshot.capabilities, memoryLimit: false } }),
  withSite({ blockers: ['memoryLimitUnsupported'] }),
  withSnapshot({ capabilities: { ...snapshot.capabilities, guestRouteProvided: false } }),
  withSite({ blockers: ['guestRouteMissing'] }),
  ...[
    { source: 'dockerInfo' },
    { scope: 'host' },
    { unit: 'percent' },
    { value: null },
    { value: -1 },
    { value: NaN },
    { value: Infinity },
    { measuredAt: 'now' },
    { receivedAt: null },
    { ageMs: 0.1 },
    { ageMs: 3001 },
    { intervalMs: 0 },
    { intervalMs: 45000 },
  ].map((fields) => withReadings({ containerCpu: { ...containerCpu, ...fields } })),
])('rejects a malformed site response %#', (response) => {
  expect(siteList(response)).toBe(false);
});

it.each([
  { membershipId: null },
  { runId: '' },
  { siteId: ' site ' },
  { sequence: 0 },
  { sequence: NaN },
  { checkedAt: 'noon' },
  { presetId: 'production' },
  { effective: { cpu: 3, memoryMiB: 1024 } },
  { compatible: false },
  { blockers: ['offline'] },
  { compatible: false, blockers: ['invalid'] },
  { compatible: false, blockers: ['pending'] },
  { compatible: false, blockers: ['stale', 'guestRouteMissing'] },
  { compatible: false, blockers: ['guestRouteMissing', 'requirementsUnknown'] },
  { compatible: false, blockers: ['cpuExceedsTotal', 'cpuExceedsTotal'] },
  { reserved: true },
])('rejects a malformed check %#', (fields) => {
  expect(selectionResult({ ...validation, ...fields })).toBe(false);
});
