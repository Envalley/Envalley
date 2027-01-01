import { array, id, matches, name, object, timestamp, type Check, type Checked } from './wire.js';

export const freshMs = 45_000;
const defaultCpu = 1;
const defaultMemoryMiB = 1024;

function oneOf<const T extends string | number | boolean | null>(...allowed: T[]): Check<T> {
  return (value): value is T => allowed.some((choice) => value === choice);
}

function exactly<T extends string | number>(...items: T[]): Check<T[]> {
  return (value): value is T[] =>
    Array.isArray(value) &&
    value.length === items.length &&
    items.every((item, i) => item === value[i]);
}

function nullable<T>(check: Check<T>): Check<T | null> {
  return (value): value is T | null => value === null || check(value);
}

const flag = oneOf(true, false);
const none = oneOf(null);
const sequence = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const positive = (value: unknown): value is number => sequence(value) && value > 0;
const releaseId = matches(/^sha256:[a-f0-9]{64}$/);
const presetId = oneOf('development');
const limits = object({ cpu: oneOf(1, 2, 4), memoryMiB: oneOf(512, 1024, 2048, 4096) });
const unavailable = oneOf('notImplemented');
const guest = oneOf('requiresGuest');

const release = object({
  releaseId,
  name: oneOf('Linux workspace'),
  image: oneOf(
    'docker.io/library/debian@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b',
  ),
  recipe: oneOf('linux-workspace-1'),
  os: oneOf('linux'),
  architecture: oneOf('amd64'),
  parameters: object({
    cpu: object({
      allowed: exactly(1, 2, 4),
      default: oneOf(defaultCpu),
      unit: oneOf('logicalCpu'),
    }),
    memoryMiB: object({
      allowed: exactly(512, 1024, 2048, 4096),
      default: oneOf(defaultMemoryMiB),
      unit: oneOf('MiB'),
    }),
  }),
  requirements: object({
    cpuPeriod: oneOf(true),
    cpuQuota: oneOf(true),
    memoryLimit: oneOf(true),
    guestRouteProvided: oneOf(true),
    privileged: oneOf(false),
    gpu: oneOf(false),
  }),
  storage: object({
    type: oneOf('newNamedVolume'),
    mount: oneOf('/home/dev'),
    preservedOnRebuild: exactly(),
  }),
  network: oneOf('default'),
  access: object({
    user: oneOf('dev'),
    fileRoots: exactly('/home/dev'),
    requires: exactly(
      'guestRoute',
      'preparedGuest',
      'verifiedRun',
      'trustedHostKey',
      'readyService',
    ),
    sshRequires: exactly('memberKey'),
  }),
  lifecycle: object({
    available: exactly('validate'),
    unavailable: object({
      create: unavailable,
      start: unavailable,
      stop: unavailable,
      restart: unavailable,
      rebuild: unavailable,
      delete: unavailable,
      webTerminal: guest,
      ssh: guest,
      files: guest,
    }),
  }),
});
const preset = object({ id: presetId, values: object({ cpu: oneOf(2), memoryMiB: oneOf(2048) }) });

function unknownReading(scope: string, unit: string) {
  return object({
    source: oneOf('unavailable'),
    scope: oneOf(scope),
    unit: oneOf(unit),
    value: none,
    measuredAt: none,
    receivedAt: none,
    ageMs: none,
    intervalMs: none,
  });
}

function total(unit: string) {
  const unknown = unknownReading('engine', unit);
  const known = object({
    source: oneOf('dockerInfo'),
    scope: oneOf('engine'),
    unit: oneOf(unit),
    value: positive,
    measuredAt: none,
    receivedAt: timestamp,
    ageMs: sequence,
    intervalMs: none,
  });
  return (value: unknown) => unknown(value) || known(value);
}

const noStats = unknownReading('container', 'percentOfOneCpu');
const stats = object({
  source: oneOf('dockerStats'),
  scope: oneOf('container'),
  unit: oneOf('percentOfOneCpu'),
  value: (n): n is number => typeof n === 'number' && n >= 0 && n <= Number.MAX_SAFE_INTEGER,
  measuredAt: timestamp,
  receivedAt: timestamp,
  ageMs: sequence,
  intervalMs: (n): n is number => typeof n === 'number' && n >= 1 && n < freshMs,
});

const snapshot = object({
  sequence: positive,
  receivedAt: timestamp,
  ageMs: sequence,
  capabilities: object({
    os: nullable(oneOf('linux', 'windows', 'other')),
    architecture: nullable(oneOf('amd64', 'arm64', 'other')),
    cpuPeriod: nullable(flag),
    cpuQuota: nullable(flag),
    memoryLimit: nullable(flag),
    guestRouteProvided: flag,
  }),
  readings: object({
    cpuTotal: total('logicalCpu'),
    memoryTotal: total('byte'),
    cpuAvailable: unknownReading('host', 'logicalCpu'),
    memoryAvailable: unknownReading('host', 'byte'),
    cpuLoad: unknownReading('host', 'percent'),
    diskAvailable: unknownReading('storage', 'byte'),
    gpuPresent: unknownReading('host', 'boolean'),
    gpuAssignable: unknownReading('engine', 'device'),
    containerCpu: (value: unknown) => noStats(value) || stats(value),
  }),
});

const states = ['pending', 'offline', 'unverified', 'stale'] as const;
const order = [
  ...states,
  'requirementsUnknown',
  'platformUnsupported',
  'cpuLimitUnsupported',
  'memoryLimitUnsupported',
  'cpuExceedsTotal',
  'memoryExceedsTotal',
  'guestRouteMissing',
] as const;
export type Blocker = (typeof order)[number];
const connection = oneOf(...states);
const reasons = array(oneOf(...order));
function blockers(value: unknown): value is Blocker[] {
  return (
    reasons(value) &&
    value.every(
      (reason, i) =>
        (value.length === 1 || !connection(reason)) &&
        (i === 0 || order.indexOf(reason) > order.indexOf(value[i - 1]!)),
    )
  );
}

const card = object({
  id,
  name,
  sequence,
  state: oneOf(...states, 'online'),
  lastAttemptAt: nullable(timestamp),
  snapshot: nullable(snapshot),
  blockers,
});
export type Site = Checked<typeof card>;
export type Settings = Checked<typeof limits>;

function validCard(value: unknown): value is Site {
  if (!card(value)) {
    return false;
  }
  const { snapshot, sequence, state, lastAttemptAt, blockers } = value;
  if ((state === 'pending') !== (sequence === 0) || (lastAttemptAt === null) !== (sequence === 0)) {
    return false;
  }
  if (state === 'online' ? blockers.some(connection) : blockers[0] !== state) {
    return false;
  }
  if (snapshot) {
    const { cpuTotal, memoryTotal, containerCpu } = snapshot.readings;
    for (const total of [cpuTotal, memoryTotal]) {
      if (
        total.value !== null &&
        (total.receivedAt !== snapshot.receivedAt || total.ageMs !== snapshot.ageMs)
      ) {
        return false;
      }
    }
    if (
      containerCpu.ageMs !== null &&
      (containerCpu.ageMs > snapshot.ageMs ||
        snapshot.capabilities.os !== 'linux' ||
        snapshot.sequence < 2)
    ) {
      return false;
    }
  }
  if (state === 'online') {
    if (snapshot === null || snapshot.sequence !== sequence || snapshot.ageMs >= freshMs) {
      return false;
    }
    const { capabilities: c, readings } = snapshot;
    const cpuTotal = readings.cpuTotal.value;
    const memoryTotal = readings.memoryTotal.value;
    const expected: Blocker[] = [];
    if (
      c.os === null ||
      c.architecture === null ||
      c.cpuPeriod === null ||
      c.cpuQuota === null ||
      c.memoryLimit === null ||
      cpuTotal === null ||
      memoryTotal === null
    ) {
      expected.push('requirementsUnknown');
    }
    if (
      (c.os !== null && c.os !== 'linux') ||
      (c.architecture !== null && c.architecture !== 'amd64')
    ) {
      expected.push('platformUnsupported');
    }
    if (c.cpuPeriod === false || c.cpuQuota === false) {
      expected.push('cpuLimitUnsupported');
    }
    if (c.memoryLimit === false) {
      expected.push('memoryLimitUnsupported');
    }
    if (cpuTotal !== null && defaultCpu > cpuTotal) {
      expected.push('cpuExceedsTotal');
    }
    if (memoryTotal !== null && defaultMemoryMiB * 1_048_576 > memoryTotal) {
      expected.push('memoryExceedsTotal');
    }
    if (!c.guestRouteProvided) {
      expected.push('guestRouteMissing');
    }
    return (
      blockers.length === expected.length &&
      expected.every((reason, index) => blockers[index] === reason)
    );
  }
  if (state === 'stale') {
    return snapshot !== null && snapshot.sequence === sequence && snapshot.ageMs >= freshMs;
  }
  return !snapshot || snapshot.sequence < sequence;
}

const context = { spaceId: id, membershipId: id, runId: id };
const list = object({ ...context, release, preset, items: array(validCard) });
export type SiteList = Checked<typeof list>;
export function siteList(value: unknown): value is SiteList {
  return list(value) && new Set(value.items.map((item) => item.id)).size === value.items.length;
}

const validation = object({
  ...context,
  siteId: id,
  releaseId,
  presetId: nullable(presetId),
  effective: limits,
  sequence,
  checkedAt: timestamp,
  compatible: flag,
  blockers,
});
export type Validation = Checked<typeof validation>;
export function selectionResult(value: unknown): value is Validation {
  return (
    validation(value) &&
    (value.sequence === 0) === (value.blockers[0] === 'pending') &&
    value.compatible === (value.blockers.length === 0)
  );
}
