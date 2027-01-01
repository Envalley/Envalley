import { account, HubError, stale, type LiveSession } from './api.js';
import {
  freshMs,
  selectionResult,
  siteList,
  type Blocker,
  type Settings,
  type Site,
  type SiteList,
  type Validation,
} from './siteContract.js';

interface Scope {
  storeId: string;
  runId: string;
  generation: string;
  spaceId: string;
  membershipId: string;
}

interface Draft extends Scope {
  releaseId: string;
  siteId: string;
  presetId: Validation['presetId'];
  parameters: Settings;
}

// Owned by the window's Client. No readings, verdicts or credentials survive
// a page refresh, even in memory.
export interface SiteMemory {
  draft: Draft | null;
  recovery: 'ready' | 'retryPending' | 'stopped';
}

interface Binding {
  scope: Scope;
  session: LiveSession;
  signal: AbortSignal;
  current: (stale: boolean) => boolean;
  recovered: () => void;
  recheck: (error?: unknown) => void;
  denied: (offerRetry: () => void) => void;
}

export type TimedSite = Site & { elapsed: number; measure: (now: Instant) => number };
interface Ready {
  kind: 'ready';
  items: TimedSite[];
  release: SiteList['release'];
  preset: SiteList['preset'];
  draft: Draft | null;
  checking: boolean;
  result: Validation | null;
  message: string;
}
type View = { kind: 'loading' | 'failed' } | Ready;

const changed = 'Site information changed. Check your selection again.';
const newRelease = 'The release changed. Review the settings and choose a site again.';

function instant() {
  return { active: performance.now(), wall: Date.now() };
}
type Instant = ReturnType<typeof instant>;

function timed(item: Site, start: Instant, now: Instant, previous?: TimedSite): TimedSite {
  if (previous && item.sequence < previous.sequence) {
    return previous;
  }
  // Charge the entire request and advance incrementally from the previous clock
  // sample so suspend followed by a backwards UTC step still advances age.
  const initial = Math.max(0, now.active - start.active, now.wall - start.wall);
  const snapshot = item.snapshot;
  const prior = previous?.snapshot;
  const extra =
    snapshot && previous && prior && prior.sequence === snapshot.sequence
      ? Math.max(0, prior.ageMs + previous.measure(now) - snapshot.ageMs - initial)
      : 0;
  let elapsed = initial + extra;
  let last = now;
  const measure = (end: Instant) => {
    elapsed += Math.max(0, end.active - last.active, end.wall - last.wall);
    last = end;
    return elapsed;
  };
  return { ...item, elapsed, measure };
}

export function stateOf(site: TimedSite) {
  return site.state === 'online' && site.snapshot && site.snapshot.ageMs + site.elapsed >= freshMs
    ? 'stale'
    : site.state;
}

function matches(draft: Draft, scope: Scope, list: SiteList) {
  return (
    draft.generation === scope.generation &&
    draft.storeId === scope.storeId &&
    draft.runId === list.runId &&
    draft.spaceId === list.spaceId &&
    draft.membershipId === list.membershipId &&
    draft.releaseId === list.release.releaseId &&
    list.items.some((item) => item.id === draft.siteId)
  );
}

function selected(view: Ready) {
  return view.items.find((site) => site.id === view.draft?.siteId);
}

function stillApplies(result: Validation, site: TimedSite) {
  if (site.sequence !== result.sequence) {
    return false;
  }
  const state = stateOf(site);
  return state === 'online'
    ? !result.blockers.some((reason) =>
        ['pending', 'offline', 'stale', 'unverified'].includes(reason),
      )
    : result.blockers[0] === state;
}

// Capacity blockers must stay monotonic relative to the Hub's default verdict
// and agree with the displayed snapshot totals on this exact observation.
function consistent(result: Validation, site: Site, release: Ready['release']) {
  const { cpu, memoryMiB } = release.parameters;
  const checkLimit = (
    reason: 'cpuExceedsTotal' | 'memoryExceedsTotal',
    requested: number,
    baseline: number,
    total: number | null,
    scale: number,
  ) => {
    const inResult = result.blockers.includes(reason);
    const inDefaults = site.blockers.includes(reason);
    if (total === null) {
      return !inResult && !inDefaults;
    }
    if (inResult !== requested * scale > total) {
      return false;
    }
    if (requested === baseline) {
      return inResult === inDefaults;
    }
    return requested > baseline ? !inDefaults || inResult : inDefaults || !inResult;
  };
  if (
    !checkLimit(
      'cpuExceedsTotal',
      result.effective.cpu,
      cpu.default,
      site.snapshot?.readings.cpuTotal.value ?? null,
      1,
    ) ||
    !checkLimit(
      'memoryExceedsTotal',
      result.effective.memoryMiB,
      memoryMiB.default,
      site.snapshot?.readings.memoryTotal.value ?? null,
      1_048_576,
    )
  ) {
    return false;
  }
  const fixed = (reason: Blocker) =>
    reason !== 'cpuExceedsTotal' && reason !== 'memoryExceedsTotal';
  const actual = result.blockers.filter(fixed);
  const expected = site.blockers.filter(fixed);
  return actual.length === expected.length && actual.every((reason, i) => reason === expected[i]);
}

// One mounted space panel. Request identity fences even transports which
// complete after cancellation. GET and POST may race, two GETs may not.
export class SitePanel {
  private view: View = { kind: 'loading' };
  private notify = () => {};
  private reading: AbortController | null = null;
  private checking: AbortController | null = null;
  private poll?: number;
  private tick?: number;
  private readonly path: string;

  constructor(
    private binding: Binding,
    private memory: SiteMemory,
  ) {
    this.path = '/spaces/' + binding.scope.spaceId + '/sites';
  }

  snapshot = () => this.view;
  subscribe = (notify: () => void) => {
    this.notify = notify;
    return () => {
      this.notify = () => {};
    };
  };

  open = () => {
    const { signal } = this.binding;
    if (signal.aborted) {
      return;
    }
    signal.addEventListener('abort', this.stop, { once: true });
    if (this.memory.recovery === 'stopped') {
      this.show({ kind: 'failed' });
    } else {
      // A marker change can cancel this attempt before its response arrives.
      // Only a successful list read or an explicit retry can renew it here.
      if (this.memory.recovery === 'retryPending') {
        this.memory.recovery = 'stopped';
      }
      this.start();
    }
    return () => {
      signal.removeEventListener('abort', this.stop);
      this.stop();
    };
  };

  private stop = () => {
    window.clearInterval(this.poll);
    window.clearTimeout(this.tick);
    this.reading?.abort();
    this.checking?.abort();
    this.reading = this.checking = null;
  };

  private unexpected = () => {
    if (this.binding.current(false)) {
      this.failed();
    }
  };

  private start() {
    this.show({ kind: 'loading' });
    this.poll = window.setInterval(() => {
      if (!this.reading) {
        this.load().catch(this.unexpected);
      }
    }, 15_000);
    this.load().catch(this.unexpected);
  }

  retry() {
    if (this.view.kind !== 'failed' || !this.binding.current(false)) {
      return;
    }
    this.binding.recovered();
    this.start();
  }

  private show(view: View) {
    window.clearTimeout(this.tick);
    if (view.kind === 'ready') {
      // One clock sample for expiry, the badge and every displayed age.
      const now = instant();
      let next = Infinity;
      const items = view.items.map((site) => {
        if (!site.snapshot) {
          return site;
        }
        const elapsed = site.measure(now);
        const left = freshMs - site.snapshot.ageMs - elapsed;
        next = Math.min(next, 1000);
        if (site.state === 'online' && left > 0) {
          next = Math.min(next, Math.ceil(left));
        }
        return { ...site, elapsed };
      });
      view = { ...view, items };
      const current = selected(view);
      if (view.result && (!current || !stillApplies(view.result, current))) {
        view = { ...view, result: null, message: changed };
      } else if (
        view.result &&
        current &&
        stateOf(current) === 'online' &&
        !consistent(view.result, current, view.release)
      ) {
        this.failed();
        return;
      }
      if (Number.isFinite(next)) {
        this.tick = window.setTimeout(() => {
          if (this.binding.current(false)) {
            this.show({ ...this.view });
          }
        }, next);
      }
    }
    this.view = view;
    this.notify();
  }

  private failed(error?: unknown) {
    this.stop();
    if (stale(error)) {
      this.memory.draft = null;
      this.show({ kind: 'failed' });
      this.binding.recheck(error);
    } else if (error instanceof HubError && (error.status === 403 || error.status === 404)) {
      this.memory.draft = null;
      this.show({ kind: 'loading' });
      // Do not race a manual retry against the membership recheck.
      this.binding.denied(() => this.show({ kind: 'failed' }));
    } else {
      this.show({ kind: 'failed' });
    }
  }

  private inScope(reply: Pick<Scope, 'spaceId' | 'membershipId' | 'runId'>) {
    const scope = this.binding.scope;
    if (reply.runId !== scope.runId) {
      this.stop();
      this.memory.draft = null;
      this.binding.recheck();
      return false;
    }
    if (reply.spaceId !== scope.spaceId || reply.membershipId !== scope.membershipId) {
      this.failed(new HubError(404, 'not_found'));
      return false;
    }
    return true;
  }

  private async load(message = '') {
    this.reading?.abort();
    const request = new AbortController();
    this.reading = request;
    const start = instant();
    let list: SiteList;
    try {
      list = await account(this.binding.session, request.signal).read(this.path, siteList);
    } catch (error) {
      if (this.reading === request && this.binding.current(stale(error))) {
        this.failed(error);
      }
      return;
    }
    if (this.reading !== request || !this.binding.current(false) || !this.inScope(list)) {
      return;
    }
    this.reading = null;
    this.binding.recovered();
    const current = this.view.kind === 'ready' ? this.view : null;
    const previous = new Map(current?.items.map((site) => [site.id, site]));
    const now = instant();
    const items = list.items.map((site) => timed(site, start, now, previous.get(site.id)));
    const draft = this.memory.draft;
    const reset = draft !== null && !matches(draft, this.binding.scope, list);
    if (reset) {
      this.memory.draft = null;
      this.checking?.abort();
      this.checking = null;
      message = draft.releaseId !== list.release.releaseId ? newRelease : 'Choose a site again.';
    }
    this.show({
      kind: 'ready',
      items,
      release: list.release,
      preset: list.preset,
      draft: this.memory.draft,
      checking: !!this.checking,
      result: reset ? null : (current?.result ?? null),
      message: message || current?.message || '',
    });
  }

  private edit(draft: Draft) {
    if (this.view.kind !== 'ready' || !this.binding.current(false)) {
      return;
    }
    this.checking?.abort();
    this.checking = null;
    this.memory.draft = draft;
    this.show({ ...this.view, draft, checking: false, result: null, message: '' });
  }

  choose(siteId: string) {
    const view = this.view;
    if (view.kind !== 'ready' || !view.items.some((item) => item.id === siteId)) {
      return;
    }
    const { releaseId, parameters } = view.release;
    this.edit({
      ...this.binding.scope,
      siteId,
      releaseId,
      presetId: view.draft?.presetId ?? null,
      parameters: view.draft?.parameters ?? {
        cpu: parameters.cpu.default,
        memoryMiB: parameters.memoryMiB.default,
      },
    });
  }

  usePreset(enabled: boolean) {
    const view = this.view;
    if (view.kind !== 'ready' || !view.draft) {
      return;
    }
    const { parameters } = view.release;
    this.edit({
      ...view.draft,
      presetId: enabled ? view.preset.id : null,
      parameters: enabled
        ? view.preset.values
        : { cpu: parameters.cpu.default, memoryMiB: parameters.memoryMiB.default },
    });
  }

  setLimits(parameters: Settings) {
    if (this.view.kind === 'ready' && this.view.draft) {
      this.edit({ ...this.view.draft, parameters });
    }
  }

  private releaseChanged() {
    this.memory.draft = null;
    this.checking = null;
    this.show({ kind: 'loading' });
    this.load(newRelease).catch(this.unexpected);
  }

  check() {
    this.validate().catch(this.unexpected);
  }

  private async validate() {
    const view = this.view;
    if (view.kind !== 'ready' || !view.draft || this.checking || !this.binding.current(false)) {
      return;
    }
    const { siteId, releaseId, presetId, parameters, membershipId } = view.draft;
    const request = new AbortController();
    this.checking = request;
    this.show({ ...view, checking: true, result: null, message: '' });
    let result: Validation;
    try {
      result = await account(this.binding.session, request.signal).validate(
        this.path + '/' + siteId + '/validate',
        { releaseId, presetId, parameters, membershipId },
        selectionResult,
      );
    } catch (error) {
      if (this.checking !== request || !this.binding.current(stale(error))) {
        return;
      }
      this.checking = null;
      if (
        error instanceof HubError &&
        error.status === 400 &&
        error.code === 'invalid_request' &&
        this.view.kind === 'ready'
      ) {
        this.show({
          ...this.view,
          checking: false,
          message: 'Check the preset and limits, then try again.',
        });
      } else if (error instanceof HubError && error.status === 409) {
        this.releaseChanged();
      } else {
        this.failed(error);
      }
      return;
    }
    if (this.checking !== request || !this.binding.current(false) || !this.inScope(result)) {
      return;
    }
    if (result.releaseId !== releaseId) {
      this.releaseChanged();
      return;
    }
    if (
      result.siteId !== siteId ||
      result.presetId !== presetId ||
      result.effective.cpu !== parameters.cpu ||
      result.effective.memoryMiB !== parameters.memoryMiB
    ) {
      this.failed();
      return;
    }
    const current = this.view.kind === 'ready' && selected(this.view);
    // One catch-up read. Never project a newer decision onto an older card.
    if (
      current &&
      (result.sequence > current.sequence ||
        (result.blockers[0] === 'stale' && stateOf(current) === 'online'))
    ) {
      await this.load();
    }
    if (
      this.checking !== request ||
      this.view.kind !== 'ready' ||
      this.view.draft !== view.draft ||
      !this.binding.current(false)
    ) {
      return;
    }
    this.checking = null;
    this.show({ ...this.view, checking: false, result });
  }
}
