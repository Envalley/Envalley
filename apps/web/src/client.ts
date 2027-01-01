import * as hub from './api.js';
import { SitePanel, type SiteMemory } from './sitePanel.js';
import {
  IncompleteAccount,
  isActive,
  load,
  perform,
  type Action,
  type Disclosure,
  type Outcome,
  type Pane,
  type Removal,
  type Selection,
  type Workspace,
} from './access.js';

export interface Notice {
  tone: 'success' | 'warning' | 'danger';
  text: string;
}

export type Dashboard = Workspace & {
  kind: 'dashboard';
  session: hub.LiveSession;
  busy: boolean;
  notice: Notice | null;
  secret: Disclosure | null;
  sites: SitePanel | null;
};

type View =
  | { kind: 'waiting' }
  | { kind: 'problem'; message: string; retry: boolean; canSignOut: boolean }
  | { kind: 'guest'; invited: boolean; login: string; notice: Notice | null }
  | Dashboard;

type CookieChange =
  | { kind: 'login'; login: string; password: string }
  | { kind: 'password'; currentPassword: string; newPassword: string }
  | { kind: 'logout' };

const success = (text: string): Notice => ({ tone: 'success', text });
const warning = (text: string): Notice => ({ tone: 'warning', text });
const danger = (text: string): Notice => ({ tone: 'danger', text });
const changed = warning('Your session changed. Check the account before continuing.');
const switched = warning(
  'This address now serves a different Hub. Check the Store ID before continuing.',
);
const inviteSignedIn = warning(
  'Sign out and open the invitation link again to create a different account.',
);
const inviteSignedOut = warning('Open the invitation link again to create a different account.');
const passwordChanged = success('Password changed. Sign in again.');
const removalResult = (resource: Removal['resource'], active: boolean) =>
  active
    ? warning('That access is still active. Review it before trying again.')
    : resource === 'invitations'
      ? warning('That invitation is no longer pending. Check Members to see if it was accepted.')
      : success('That access is no longer active.');
const invitationGone = warning(
  'This invitation is no longer pending. Check Members to see if it was accepted.',
);
const invitationGoneMoved = warning(
  'This invitation is no longer pending. Check Members in the original space to see if it was accepted.',
);
const removalUncertain = warning('The removal could not be confirmed. Check the original list.');
const writeUncertain = warning(
  'The change could not be confirmed. Check the original list before trying again.',
);
const unavailable = 'Could not verify access. Check your connection and try again.';
const uncertain = 'The change could not be confirmed. Check the current list before trying again.';
const lostSecret =
  'The result could not be verified. Check the list, revoke any unwanted access and create a replacement.';
const lostPassword =
  'The password change could not be confirmed. Sign out if needed and try signing in with the new password. If you cannot sign in, contact the local operator.';
const lostPasswordInvite = warning(lostPassword + ' ' + inviteSignedIn.text);
const lostPasswordInviteOut = warning(lostPassword + ' ' + inviteSignedOut.text);
const lostInvitation =
  'Could not confirm your account. Try signing in with your agreed login or ask your administrator to check the member list.';
// Storage and locks are scoped to this origin, including its port. Windows
// must still coordinate if the operator starts a different store here.
const sessionKey = 'envalley-session';

export function sessionMarker() {
  try {
    return localStorage.getItem(sessionKey);
  } catch {
    return null;
  }
}

function sameSession(left: hub.Session | null, right: hub.Session | null) {
  return (
    left?.storeId === right?.storeId &&
    left?.actorId === right?.actorId &&
    left?.csrfToken === right?.csrfToken
  );
}

function sameSelection(current: Selection, next: Selection) {
  if (current.kind === 'account' || next.kind === 'account') {
    return current.kind === next.kind;
  }
  if (
    current.kind === 'space' &&
    next.kind === 'space' &&
    Boolean(current.missing) !== Boolean(next.missing)
  ) {
    return false;
  }
  return current.kind === next.kind && (!next.id || current.id === next.id);
}

function explain(error: unknown, fallback: string): Notice {
  if (error instanceof hub.HubError) {
    switch (error.code) {
      case 'invalid_credentials':
        return danger('Check your login and password.');
      case 'invalid_password':
        return danger('The current password is incorrect.');
      case 'invalid_invitation':
        return danger('This invitation is no longer valid. Ask for a new link.');
      case 'stale_access':
        return warning('Access changed. Review the current list and try again.');
      case 'account_exists':
        return danger('This login already has an account. Use Add existing.');
      case 'login_reserved':
        return danger('This login is reserved by an active invitation.');
      case 'already_member':
        return danger('That account already belongs to this space.');
      case 'key_unavailable':
        return danger('This SSH public key is already registered.');
      case 'conflict':
        return danger('That name is already in use.');
      case 'session_active':
        return changed;
      case 'forbidden':
        return danger('Access denied. Open the public address printed by your Hub.');
      case 'not_found':
        return danger('No matching account or access was found. Check the current list.');
      case 'invalid_request':
        return danger('Check the values and try again.');
    }
    if (error.status === 429) {
      return warning('Too many requests. Try again later.');
    }
    if (error.status === 413) {
      return danger('This entry is too long.');
    }
  }
  return warning(fallback);
}

export function takeInvitation() {
  const hash = window.location.hash;
  if (!hash.startsWith('#invite=')) {
    return null;
  }
  history.replaceState(null, '', location.pathname + location.search);
  return hash.slice('#invite='.length);
}

export function watchInvitations(client: Client) {
  const onHash = () => {
    const token = takeInvitation();
    if (token !== null) {
      client.openInvitation(token);
    }
  };
  window.addEventListener('hashchange', onHash);
  return () => window.removeEventListener('hashchange', onHash);
}

type Pending =
  | {
      kind: 'uncertain';
      what: 'password' | 'accept' | 'issue' | 'write' | 'removal' | 'logout' | 'login';
    }
  | {
      kind: 'removal';
      resource: Removal['resource'];
      id: string;
      spaceId?: string;
      observed?: Notice;
    }
  | { kind: 'settled'; notice: Notice; scope: 'session' | 'list' };

// One client per window. The signal identifies the current local selection.
// The storage marker invalidates that selection across windows, even before
// the storage event arrives. Only a fresh server snapshot establishes identity.
export class Client {
  private view: View = { kind: 'waiting' };
  private notify = () => {};
  private connection: { status: hub.HubStatus; publish: (status: hub.HubStatus) => void } | null =
    null;
  private generation: string | null = null;
  private sessionGeneration: string | null = null;
  private contextNotice: 'switched' | 'changed' | null = null;
  private active = new AbortController();
  // A login reply suffices to sign out. Only a verified GET may open a dashboard.
  private session: hub.LiveSession | hub.Session | null = null;
  private loginRunId: string | null = null;
  private staleSession = false;
  private syncInvalidated = false;
  private selection: Selection = { kind: 'space' };
  private readonly siteMemory: SiteMemory = { draft: null };
  private siteRecovery:
    | { kind: 'ready' }
    | {
        kind: 'retryPending' | 'stopped';
        session: { storeId: string; runId: string; actorId: string; csrfToken: string };
      } = { kind: 'ready' };
  // Only the evidence needed to reconcile a lost reply or carry a confirmed
  // result across a refresh. Never retain a form, secret or replay instruction.
  private pending: Pending | null = null;
  private expiry?: number;
  private checkingExpiry = false;
  private hideSecret?: number;
  private blockedBy: null | { kind: 'storage' | 'locks'; invited: boolean } = null;

  constructor(private invitation: string | null) {}

  snapshot = () => this.view;
  subscribe = (notify: () => void) => {
    this.notify = notify;
    return () => {
      this.notify = () => {};
    };
  };

  private show(view: View) {
    if (view.kind !== 'problem' || view.retry) {
      this.blockedBy = null;
    }
    this.view = view;
    this.notify();
  }

  private begin(view: View = { kind: 'waiting' }) {
    this.active.abort();
    this.active = new AbortController();
    window.clearTimeout(this.hideSecret);
    this.show(view);
    return this.active.signal;
  }

  private pendingRemoval() {
    return this.pending?.kind === 'removal' ? this.pending : null;
  }

  private clearObserved() {
    if (this.pending?.kind === 'removal') {
      const { resource, id, spaceId } = this.pending;
      this.pending =
        spaceId !== undefined
          ? { kind: 'removal', resource, id, spaceId }
          : { kind: 'removal', resource, id };
    }
  }

  private recoveryMessage() {
    const pending = this.pending;
    if (!pending) {
      return unavailable;
    }
    if (pending.kind === 'settled') {
      return pending.scope === 'list'
        ? pending.notice.text + ' Could not refresh the list. Retry to see current access.'
        : pending.notice.text + ' ' + unavailable;
    }
    if (pending.kind === 'removal') {
      return pending.observed
        ? pending.observed.text + ' Could not refresh the list. Retry to see current access.'
        : uncertain;
    }
    switch (pending.what) {
      case 'password':
        return lostPassword;
      case 'accept':
        return lostInvitation;
      case 'issue':
        return lostSecret;
      case 'write':
        return uncertain;
      case 'removal':
        return 'The removal could not be confirmed. Check the current list after signing in.';
      case 'logout':
        return 'Could not confirm sign-out. Check your session or sign out again.';
      case 'login':
        return 'Could not confirm sign-in. Check your session and try again.';
    }
  }

  private reconcile(notice: Notice | null, active?: boolean) {
    const pending = this.pending;
    if (!pending) {
      return notice;
    }
    const message = this.recoveryMessage();
    this.pending = null;
    if (pending.kind === 'settled') {
      return pending.notice;
    }
    if (pending.kind === 'removal' && active !== undefined) {
      return removalResult(pending.resource, active);
    }
    return warning(message);
  }

  private finishNotice(notice: Notice | null, active?: boolean) {
    const context = this.contextWarning();
    this.contextNotice = null;
    const reconciled = this.reconcile(notice ?? context, active);
    return context === switched ? switched : reconciled;
  }

  private noteContext(kind: 'switched' | 'changed') {
    if (kind === 'switched' || this.contextNotice === null) {
      this.contextNotice = kind;
    }
  }

  private contextWarning() {
    return this.contextNotice === 'switched'
      ? switched
      : this.contextNotice === 'changed'
        ? changed
        : null;
  }

  private sameRecoverySession(session: hub.Session) {
    if (this.siteRecovery.kind === 'ready' || this.connection === null) {
      return false;
    }
    const bound = this.siteRecovery.session;
    return (
      bound.storeId === session.storeId &&
      bound.runId === this.connection.status.runId &&
      bound.actorId === session.actorId &&
      bound.csrfToken === session.csrfToken
    );
  }

  private resetSiteRecovery() {
    this.siteRecovery = { kind: 'ready' };
  }

  private problem(message: string, retry = true) {
    window.clearTimeout(this.expiry);
    this.checkingExpiry = false;
    if (!retry) {
      this.resetContext();
      this.resetSiteRecovery();
      this.syncInvalidated = false;
      this.contextNotice = null;
    } else if (this.pending) {
      message = this.recoveryMessage();
    } else {
      const warningNotice = this.contextWarning();
      if (warningNotice) {
        message = warningNotice.text + ' ' + unavailable;
      }
    }
    this.begin({
      kind: 'problem',
      message,
      retry,
      canSignOut: !!this.session && !this.staleSession,
    });
  }

  private blockedPrefix() {
    if (this.contextNotice === 'switched') {
      return switched.text + ' ';
    }
    if (
      this.pending?.kind === 'settled' &&
      this.pending.notice !== inviteSignedIn &&
      this.pending.notice !== inviteSignedOut
    ) {
      return this.pending.notice.text + ' ';
    }
    if (this.pending?.kind === 'removal') {
      return (this.pending.observed ?? removalUncertain).text + ' ';
    }
    if (this.pending?.kind === 'uncertain') {
      return this.recoveryMessage() + ' ';
    }
    if (this.loginRunId !== null) {
      return 'Could not confirm sign-in. Check your session and try again. ';
    }
    return '';
  }

  private storageBlocked(invited = this.invitation !== null, warnOthers = false) {
    const prefix = this.blockedPrefix();
    const closeOthers =
      warnOthers || (this.staleSession && this.ownsMarker())
        ? 'Close any other open windows for this address. '
        : '';
    this.blockedBy = { kind: 'storage', invited };
    this.problem(
      prefix +
        closeOthers +
        (invited
          ? 'Allow site storage in your browser, then open the invitation link again.'
          : 'Allow site storage in your browser and reload this page.'),
      false,
    );
  }

  private locksBlocked(invited = this.invitation !== null) {
    const prefix = this.blockedPrefix();
    const closeOthers =
      this.staleSession && this.ownsMarker()
        ? 'Close any other open windows for this address. '
        : '';
    this.blockedBy = { kind: 'locks', invited };
    this.problem(
      prefix +
        closeOthers +
        (invited
          ? 'Use a browser with Web Locks on HTTPS or localhost, then open the invitation link again.'
          : 'Use a browser with Web Locks on HTTPS or localhost.'),
      false,
    );
  }

  private ownsMarker() {
    return this.generation !== null && this.sessionGeneration === this.generation;
  }

  private current(signal: AbortSignal, warnOthers = false) {
    if (signal.aborted || !this.connection) {
      return false;
    }
    try {
      if (this.generation === localStorage.getItem(sessionKey)) {
        return true;
      }
    } catch {
      this.storageBlocked(undefined, warnOthers);
      return false;
    }
    this.recheck({ notice: this.generation === null ? null : changed });
    return false;
  }

  connect(
    status: hub.HubStatus,
    publish: (status: hub.HubStatus) => void,
    initialMarker: string | null,
  ) {
    this.connection = { status, publish };
    const blocked = () => this.view.kind === 'problem' && !this.view.retry;
    const onStorage = (event: StorageEvent) => {
      if (!blocked() && (event.key === sessionKey || event.key === null)) {
        this.current(this.active.signal);
      }
    };
    const hide = () => {
      if (!blocked()) {
        this.begin();
      }
    };
    const visibility = () => {
      if (document.hidden) {
        hide();
      } else if (!blocked()) {
        this.refresh();
      }
    };
    const restore = (event: PageTransitionEvent) => {
      if (event.persisted && !blocked()) {
        this.refresh();
      }
    };
    window.addEventListener('storage', onStorage);
    window.addEventListener('pagehide', hide);
    window.addEventListener('pageshow', restore);
    document.addEventListener('visibilitychange', visibility);
    this.recheck({ initial: initialMarker === sessionMarker() });
    return () => {
      window.removeEventListener('storage', onStorage);
      window.removeEventListener('pagehide', hide);
      window.removeEventListener('pageshow', restore);
      document.removeEventListener('visibilitychange', visibility);
      window.clearTimeout(this.hideSecret);
      this.active.abort();
      this.resetContext();
      this.resetSiteRecovery();
      this.syncInvalidated = false;
      this.contextNotice = null;
      this.blockedBy = null;
      this.connection = null;
      this.view = { kind: 'waiting' };
    };
  }

  openInvitation(token: string | null) {
    this.syncInvalidated = false;
    if (
      this.pending?.kind === 'settled' &&
      (this.pending.notice === lostPasswordInvite || this.pending.notice === lostPasswordInviteOut)
    ) {
      this.pending = { kind: 'uncertain', what: 'password' };
    } else if (!(
      (this.pending?.kind === 'uncertain' && this.pending.what === 'password') ||
      (this.pending?.kind === 'settled' && this.pending.notice === passwordChanged)
    )) {
      this.pending = null;
    }
    this.loginRunId = null;
    if (this.connection) {
      this.recheck({ invitation: token });
    } else {
      this.invitation = token;
    }
  }

  private async locked(signal: AbortSignal, work: () => Promise<void>) {
    let entered = false;
    try {
      await navigator.locks.request(sessionKey, { signal }, async () => {
        entered = true;
        if (this.current(signal)) {
          await work();
        }
      });
    } catch (error) {
      if (!entered && error instanceof DOMException && error.name === 'SecurityError') {
        if (!signal.aborted && this.connection) {
          this.locksBlocked();
        }
        return;
      }
      throw error;
    }
  }

  // Verify the identity shown to the user before sending guest credentials.
  // The receiving Hub also checks the Store ID on the write itself.
  private async checkStore(signal: AbortSignal) {
    const status = await hub.getStatus(AbortSignal.any([signal, AbortSignal.timeout(5000)]));
    if (signal.aborted || !this.connection) {
      return false;
    }
    const previous = this.connection.status;
    const hadSession = this.session !== null;
    const owns = this.ownsMarker();
    const changedHub = previous.storeId !== status.storeId;
    const restarted = !changedHub && previous.runId !== status.runId;
    if (changedHub || restarted) {
      this.resetSiteRecovery();
      this.connection.status = status;
      this.connection.publish(status);
    }
    if (changedHub) {
      this.resetContext();
      this.syncInvalidated = false;
      this.noteContext('switched');
    } else if (restarted && hadSession) {
      this.staleSession = true;
    }
    if (!this.current(signal, owns && (changedHub || restarted))) {
      return false;
    }
    if (owns && (changedHub || restarted) && !this.invalidateMarker()) {
      return false;
    }
    if (!changedHub) {
      return true;
    }
    const read = await this.readSession(signal, false);
    if (read.ok && this.current(signal)) {
      if (this.generation === null && !this.rotate()) {
        return false;
      }
      this.install(read.session, switched);
    }
    return false;
  }

  private async readSession(
    signal: AbortSignal,
    allowSwitch = true,
  ): Promise<{ ok: true; session: hub.LiveSession | null } | { ok: false }> {
    const session = await hub.getSession(signal);
    if (signal.aborted || !this.connection) {
      return { ok: false };
    }
    const switchedStore = session !== null && session.storeId !== this.connection.status.storeId;
    if (
      !this.current(
        signal,
        (!session || switchedStore || !sameSession(session, this.session)) && this.ownsMarker(),
      )
    ) {
      return { ok: false };
    }
    if (switchedStore) {
      if (!this.clearStaleSession(session)) {
        return { ok: false };
      }
      if (this.view.kind !== 'waiting') {
        this.show({ kind: 'waiting' });
      }
      if (allowSwitch && !(await this.checkStore(signal))) {
        return { ok: false };
      }
      if (this.current(signal)) {
        this.problem(unavailable);
      }
      return { ok: false };
    }
    return { ok: true, session };
  }

  private resetContext(keepOwner = false) {
    this.siteMemory.draft = null;
    window.clearTimeout(this.expiry);
    this.checkingExpiry = false;
    this.session = null;
    if (!keepOwner) {
      this.sessionGeneration = null;
    }
    this.loginRunId = null;
    this.staleSession = false;
    this.invitation = null;
    this.pending = null;
    this.selection = { kind: 'space' };
  }

  retry() {
    this.resetSiteRecovery();
    this.refresh();
  }

  refresh() {
    this.syncInvalidated = false;
    this.recheck();
  }

  private recheck({
    notice = null,
    invitation,
    initial = false,
  }: {
    notice?: Notice | null;
    invitation?: string | null;
    initial?: boolean;
  } = {}) {
    if (!this.connection) {
      return;
    }
    const signal = this.begin();
    this.clearObserved();
    const invited = (invitation !== undefined ? invitation : this.invitation) !== null;
    try {
      if (!navigator.locks || !crypto.randomUUID) {
        this.locksBlocked(invited);
        return;
      }
      const marker = localStorage.getItem(sessionKey);
      if (this.generation !== null && this.generation !== marker) {
        const prior = this.staleSession ? null : this.session;
        this.resetContext();
        this.session = prior;
        this.generation = marker;
        this.noteContext('changed');
        notice = changed;
      } else if (notice === changed) {
        this.noteContext('changed');
      }
      if (invitation !== undefined) {
        this.invitation = invitation;
      }
      if (document.hidden) {
        return;
      }
      this.generation = marker;
    } catch {
      this.storageBlocked(invited);
      return;
    }
    this.locked(signal, async () => {
      if (this.generation === null) {
        if (!this.rotate()) {
          return;
        }
      } else if (this.staleSession && this.ownsMarker()) {
        if (!this.invalidateMarker()) {
          return;
        }
      } else {
        try {
          localStorage.setItem(sessionKey, this.generation);
        } catch {
          this.storageBlocked();
          return;
        }
      }
      if (!initial && (!(await this.checkStore(signal)) || !this.current(signal))) {
        return;
      }
      const read = await this.readSession(signal);
      if (read.ok && this.current(signal)) {
        if (
          (!read.session || !sameSession(read.session, this.session)) &&
          this.ownsMarker() &&
          !this.invalidateMarker()
        ) {
          return;
        }
        this.install(read.session, notice);
      }
    }).catch((error: unknown) => {
      if (this.current(signal)) {
        this.problem(explain(error, unavailable).text);
      }
    });
  }

  private install(session: hub.LiveSession | null, notice: Notice | null, login = '') {
    window.clearTimeout(this.expiry);
    const loginRunId = this.loginRunId;
    this.loginRunId = null;
    if (!notice && !session && loginRunId !== null) {
      notice =
        this.connection?.status.runId !== loginRunId
          ? warning('The Hub restarted. Sign in again.')
          : danger(
              'This browser did not keep the secure session cookie. Enable cookies and use HTTPS.',
            );
    }
    const replaced = !sameSession(session, this.session);
    // A confirmed sign-out or a confirmed different session ends the Sites
    // retry budget even if this.session was cleared earlier. The same session
    // after an unconfirmed invalidation keeps its budget intact.
    if (!session || !this.sameRecoverySession(session)) {
      this.resetSiteRecovery();
    }
    if (replaced) {
      this.checkingExpiry = false;
      if (session) {
        if (this.session !== null) {
          this.noteContext('changed');
        }
        this.pending = null;
      } else if (this.pendingRemoval()) {
        this.pending = { kind: 'uncertain', what: 'removal' };
      }
    }
    if (!session || replaced) {
      this.siteMemory.draft = null;
      this.selection = { kind: 'space' };
    }
    this.session = session;
    this.sessionGeneration = session ? this.generation : null;
    this.staleSession = false;
    if (!session) {
      this.syncInvalidated = false;
      if (this.pending?.kind === 'uncertain' && this.pending.what === 'logout') {
        this.pending = null;
        notice ??= success('There is no active session.');
      } else if (this.pending?.kind === 'settled' && this.pending.notice === inviteSignedIn) {
        this.pending = { kind: 'settled', notice: inviteSignedOut, scope: 'session' };
      } else if (this.pending?.kind === 'settled' && this.pending.notice === lostPasswordInvite) {
        this.pending = { kind: 'settled', notice: lostPasswordInviteOut, scope: 'session' };
      }
      this.show({
        kind: 'guest',
        invited: this.invitation !== null,
        login,
        notice: this.finishNotice(notice),
      });
      return;
    }
    if (this.pending?.kind === 'settled' && this.pending.notice === inviteSignedOut) {
      this.pending = { kind: 'settled', notice: inviteSignedIn, scope: 'session' };
    } else if (this.pending?.kind === 'settled' && this.pending.notice === lostPasswordInviteOut) {
      this.pending = { kind: 'settled', notice: lostPasswordInvite, scope: 'session' };
    }
    if (notice === changed) {
      this.noteContext('changed');
    }
    if (this.invitation !== null) {
      this.invitation = null;
      if (this.pending?.kind === 'uncertain' && this.pending.what === 'password') {
        this.pending = { kind: 'settled', notice: lostPasswordInvite, scope: 'session' };
        notice = lostPasswordInvite;
      } else if (!this.pending) {
        this.pending = { kind: 'settled', notice: inviteSignedIn, scope: 'session' };
        notice = inviteSignedIn;
      }
    }
    if (this.monitor(session)) {
      this.readPage(session, notice);
    }
  }

  private monitor(session: hub.LiveSession) {
    window.clearTimeout(this.expiry);
    const remaining = session.remaining();
    if (remaining < 1) {
      // The conservative timer can fire in the last partial second.
      // Hide the view and allow only one more automatic session check.
      if (this.checkingExpiry) {
        this.problem(unavailable);
        return false;
      }
      this.checkingExpiry = true;
      this.begin();
      this.expiry = window.setTimeout(() => this.refresh(), 1000);
      return false;
    }
    this.checkingExpiry = false;
    this.expiry = window.setTimeout(() => this.refresh(), remaining);
    return true;
  }

  private rotate() {
    const owns = this.ownsMarker();
    try {
      const marker = crypto.randomUUID();
      localStorage.setItem(sessionKey, marker);
      this.generation = marker;
      if (owns) {
        this.sessionGeneration = marker;
      }
      return true;
    } catch {
      this.storageBlocked();
      return false;
    }
  }

  private invalidateMarker() {
    this.sessionGeneration = null;
    try {
      const next = crypto.randomUUID();
      localStorage.setItem(sessionKey, next);
      this.generation = next;
      return true;
    } catch {
      let removed = false;
      if (this.generation !== null) {
        try {
          localStorage.removeItem(sessionKey);
          this.generation = null;
          removed = true;
        } catch {
          // Other windows could not be notified; warn in the terminal message.
        }
      }
      this.storageBlocked(undefined, !removed);
      return false;
    }
  }

  private clearStaleSession(next: hub.LiveSession | null, invalidate = true) {
    const owns = this.ownsMarker();
    if (next) {
      this.resetContext();
    } else {
      this.session = null;
      if (!invalidate) {
        this.sessionGeneration = null;
      } else {
        this.staleSession = true;
      }
    }
    return !invalidate || !owns || this.invalidateMarker();
  }

  changeCookie(action: CookieChange) {
    const connection = this.connection;
    if (!connection || (action.kind !== 'logout' && !this.current(this.active.signal))) {
      return;
    }
    const expected = this.session;
    if (action.kind === 'logout' && !expected) {
      return;
    }
    this.siteMemory.draft = null;
    const beforeStore = connection.status.storeId;
    const beforeGeneration = this.generation;
    const verifiedSession = this.view.kind === 'dashboard';
    const signal = this.begin();
    this.syncInvalidated = false;
    this.invitation = null;
    this.pending = null;
    this.contextNotice = null;
    this.loginRunId = null;
    let fallback = unavailable;
    const run = async () => {
      // Sign-out must work even when protected reads cannot be audited, and
      // hiding the tab while waiting for the lock must not silently cancel it.
      if (action.kind === 'logout') {
        if (this.connection !== connection || connection.status.storeId !== beforeStore) {
          return;
        }
        if (this.session === null) {
          this.session = expected;
        }
      } else {
        if (
          action.kind === 'login' &&
          (!(await this.checkStore(signal)) || !this.current(signal))
        ) {
          return;
        }
        const read = await this.readSession(signal);
        if (!read.ok || !this.current(signal)) {
          return;
        }
        const before = read.session;
        const replaced = !sameSession(before, expected);
        if (replaced) {
          if (!this.clearStaleSession(before)) {
            return;
          }
          this.noteContext('changed');
        }
        if (
          action.kind !== 'login' &&
          replaced &&
          (!(await this.checkStore(signal)) || !this.current(signal))
        ) {
          return;
        }
        if (replaced) {
          this.install(before, changed);
          return;
        }
      }
      let rotated = false;
      let invalidated = false;
      let storageFailed = false;
      const advanceLogout = (
        expectedMarker: string | null,
        syncOnMismatch: boolean,
        keepOwner = false,
      ) => {
        try {
          const marker = localStorage.getItem(sessionKey);
          if (marker !== expectedMarker) {
            if (syncOnMismatch) {
              this.generation = marker;
            }
            return false;
          }
          try {
            const owns = this.ownsMarker();
            const next = crypto.randomUUID();
            localStorage.setItem(sessionKey, next);
            this.generation = next;
            this.sessionGeneration = keepOwner && owns && this.session !== null ? next : null;
            rotated = true;
            invalidated = true;
            return true;
          } catch {
            storageFailed = true;
            if (marker !== null) {
              try {
                localStorage.removeItem(sessionKey);
                this.generation = null;
                this.sessionGeneration = null;
                invalidated = true;
              } catch {
                // Other windows could not be notified; warn in the terminal message.
              }
            }
            return false;
          }
        } catch {
          storageFailed = true;
          return false;
        }
      };
      if (action.kind === 'logout') {
        if (verifiedSession) {
          advanceLogout(beforeGeneration, true, true);
        } else {
          try {
            this.generation = localStorage.getItem(sessionKey);
          } catch {
            storageFailed = true;
          }
        }
      } else if (!this.rotate()) {
        return;
      } else {
        rotated = true;
        invalidated = true;
      }
      // Never pass the view's cancellation signal to a cookie writer. The
      // lock outlives the component and covers delivery of Set-Cookie.
      let generation = this.generation;
      const { storeId, runId } = connection.status;
      let issued: hub.Session | null = null;
      let notice: Notice | null = null;
      let storeChecked = false;
      const rotateLogout = (keepOwner = false) => {
        if (
          storageFailed ||
          rotated ||
          this.connection !== connection ||
          connection.status.storeId !== storeId ||
          this.generation !== generation
        ) {
          return;
        }
        if (advanceLogout(generation, false, keepOwner)) {
          generation = this.generation;
        }
      };
      const contextState = (): 'same' | 'other' | 'storage' => {
        if (
          this.connection !== connection ||
          connection.status.storeId !== storeId ||
          this.generation !== generation
        ) {
          return 'other';
        }
        if (this.blockedBy?.kind === 'storage') {
          return 'storage';
        }
        try {
          return localStorage.getItem(sessionKey) === generation ? 'same' : 'other';
        } catch {
          return 'storage';
        }
      };
      const storageOutcome = (prefix: string, allowReplaced = false) => {
        if (
          this.connection === connection &&
          (allowReplaced || connection.status.storeId === storeId)
        ) {
          const invited = this.invitation !== null || Boolean(this.blockedBy?.invited);
          const closeOthers =
            action.kind === 'logout' && !invalidated
              ? ' Close any other open windows for this address.'
              : '';
          const reload = invited
            ? ' Allow site storage in your browser, then open the invitation link again.'
            : ' Allow site storage in your browser and reload this page.';
          this.blockedBy = { kind: 'storage', invited };
          this.problem(prefix + closeOthers + reload, false);
        }
      };
      try {
        if (action.kind === 'login') {
          fallback = 'Could not confirm sign-in. Check your session and try again.';
          issued = await hub.signIn(action.login, action.password, storeId);
          // Hiding the view cannot cancel Set-Cookie. Preserve sign-out
          // under this lock, even if a new view is waiting to verify it.
          const state = contextState();
          if (state === 'storage') {
            storageOutcome(fallback);
            return;
          }
          if (state === 'same') {
            this.resetSiteRecovery();
            this.session = issued;
            this.sessionGeneration = this.generation;
            this.loginRunId = runId;
            this.staleSession = false;
          }
        } else if (expected) {
          if (action.kind === 'logout') {
            fallback = 'Could not confirm sign-out. Check your session or sign out again.';
            await hub.signOut(expected);
            rotateLogout();
            notice = success('Signed out.');
          } else {
            fallback = lostPassword;
            this.pending = { kind: 'uncertain', what: 'password' };
            await hub.changePassword(expected, action.currentPassword, action.newPassword);
            notice = passwordChanged;
          }
          if (this.sameRecoverySession(expected)) {
            this.resetSiteRecovery();
          }
          const state = storageFailed ? 'storage' : contextState();
          if (state === 'storage') {
            storageOutcome(notice.text);
            return;
          }
          if (state === 'same') {
            this.session = null;
            this.sessionGeneration = null;
            this.pending = { kind: 'settled', notice, scope: 'session' };
            if (!signal.aborted && this.connection) {
              this.pending = null;
              this.install(null, notice);
            }
          } else if (this.current(signal)) {
            this.pending = null;
            this.install(null, notice);
          }
          return;
        }
      } catch (error) {
        if (error instanceof hub.HubError && error.status < 500) {
          const sessionStale = hub.stale(error) && action.kind !== 'login';
          if (
            action.kind === 'logout' &&
            ((error.status === 401 && error.code === 'unauthenticated') ||
              (sessionStale && this.ownsMarker()))
          ) {
            rotateLogout();
          }
          const explained = sessionStale ? changed : explain(error, fallback);
          const state = storageFailed ? 'storage' : contextState();
          if (state === 'storage') {
            if (action.kind === 'logout' && sessionStale) {
              try {
                const next = await hub.getStatus(AbortSignal.timeout(5000));
                if (this.connection !== connection || connection.status.storeId !== storeId) {
                  return;
                }
                if (
                  next.runId !== connection.status.runId ||
                  next.storeId !== connection.status.storeId
                ) {
                  connection.status = next;
                  connection.publish(next);
                }
                if (next.storeId !== storeId) {
                  storageOutcome(switched.text, true);
                  return;
                }
                storageOutcome(
                  error.status === 401 && error.code === 'unauthenticated'
                    ? 'There is no active session.'
                    : explained.text,
                );
              } catch {
                storageOutcome(fallback);
              }
              return;
            }
            storageOutcome(explained.text);
            return;
          }
          if (state === 'same') {
            if (sessionStale) {
              this.staleSession = true;
              if (rotated) {
                this.sessionGeneration = null;
              }
            }
            if (
              action.kind !== 'login' &&
              error.status === 401 &&
              error.code === 'unauthenticated'
            ) {
              this.session = null;
              this.sessionGeneration = null;
              if (expected && this.sameRecoverySession(expected)) {
                this.resetSiteRecovery();
              }
            }
            if (
              error.code === 'session_active' ||
              error.code === 'stale_session' ||
              (sessionStale && action.kind !== 'logout')
            ) {
              this.noteContext('changed');
            }
            if (action.kind === 'password') {
              this.pending =
                sessionStale || this.invitation !== null
                  ? null
                  : { kind: 'settled', notice: explained, scope: 'session' };
            } else if (action.kind === 'login' && error.code !== 'session_active') {
              this.pending =
                this.invitation !== null
                  ? null
                  : { kind: 'settled', notice: explained, scope: 'session' };
            }
          }
          if (!this.current(signal)) {
            return;
          }
          notice = explained;
          fallback = notice.text + ' ' + unavailable;
          if (action.kind === 'login' && error.code === 'forbidden') {
            this.pending = null;
            this.recheck({ notice });
            return;
          }
          if (sessionStale) {
            if (!(await this.checkStore(signal)) || !this.current(signal)) {
              return;
            }
            storeChecked = true;
          }
        } else {
          if (action.kind === 'logout') {
            rotateLogout(true);
          }
          const state = storageFailed ? 'storage' : contextState();
          if (state === 'storage') {
            storageOutcome(fallback);
            return;
          }
          if (state === 'same') {
            this.pending =
              action.kind === 'login' && this.invitation !== null
                ? null
                : { kind: 'uncertain', what: action.kind };
          }
          if (!this.current(signal)) {
            return;
          }
          notice = explain(error, fallback);
        }
      }
      if (!this.current(signal)) {
        return;
      }
      const read = await this.readSession(signal);
      if (!read.ok || !this.current(signal)) {
        return;
      }
      const after = read.session;
      const expectedAfter = issued ?? expected;
      const switchedSession = !sameSession(after, expectedAfter);
      if (!after || switchedSession) {
        if (!this.clearStaleSession(after, !rotated)) {
          return;
        }
      }
      if (after && switchedSession) {
        this.noteContext('changed');
        notice = changed;
      }
      if (!storeChecked && switchedSession) {
        if (!(await this.checkStore(signal)) || !this.current(signal)) {
          return;
        }
      }
      if (action.kind === 'logout' && !after) {
        rotateLogout();
        if (storageFailed) {
          storageOutcome('There is no active session.');
          return;
        }
        this.pending = null;
        notice = success('There is no active session.');
      }
      if (this.generation === null && !this.rotate()) {
        return;
      }
      this.install(after, notice, action.kind === 'login' ? action.login : '');
    };
    let entered = false;
    const pending =
      action.kind === 'logout'
        ? navigator.locks.request(sessionKey, {}, async () => {
            entered = true;
            await run();
          })
        : this.locked(signal, run);
    pending.catch((error: unknown) => {
      if (
        action.kind === 'logout' &&
        !entered &&
        error instanceof DOMException &&
        error.name === 'SecurityError'
      ) {
        if (this.connection === connection && connection.status.storeId === beforeStore) {
          this.locksBlocked();
        }
        return;
      }
      if (this.current(signal)) {
        this.problem(explain(error, fallback).text);
      }
    });
  }

  accept(password: string) {
    if (this.invitation === null || this.session || !this.current(this.active.signal)) {
      return;
    }
    const token = this.invitation;
    const signal = this.begin();
    this.locked(signal, async () => {
      if ((await this.checkStore(signal)) && this.current(signal) && this.connection) {
        this.submitInvitation(token, password, this.connection.status.storeId, signal);
      }
    }).catch((error: unknown) => {
      if (this.current(signal)) {
        this.problem(explain(error, unavailable).text);
      }
    });
  }

  private submitInvitation(token: string, password: string, storeId: string, signal: AbortSignal) {
    this.invitation = null;
    this.pending = { kind: 'uncertain', what: 'accept' };
    hub
      .accept(token, password, storeId, signal)
      .then(({ login }) => {
        if (signal.aborted || !this.connection) {
          return;
        }
        this.pending = {
          kind: 'settled',
          notice: success('Account created. Sign in to continue.'),
          scope: 'session',
        };
        if (!this.current(signal)) {
          return;
        }
        this.pending = null;
        this.install(
          null,
          success('Account created for ' + login + '. Sign in to continue.'),
          login,
        );
      })
      .catch((error: unknown) => {
        if (signal.aborted || !this.connection) {
          return;
        }
        const confirmed = error instanceof hub.HubError && error.status < 500;
        const rejected = confirmed
          ? error.code === 'invalid_request'
            ? danger(
                'Choose a different password. Avoid your agreed login and repeated copies of one character.',
              )
            : explain(error, unavailable)
          : null;
        if (confirmed && rejected) {
          if (error.code !== 'invalid_invitation' && error.code !== 'session_active') {
            this.invitation = token;
          }
          this.pending = { kind: 'settled', notice: rejected, scope: 'session' };
        }
        if (!this.current(signal)) {
          return;
        }
        if (confirmed && rejected) {
          this.pending = null;
          if (error.code === 'session_active') {
            this.noteContext('changed');
            this.recheck({ notice: changed });
            return;
          }
          if (error.code === 'forbidden') {
            this.recheck({ notice: rejected });
            return;
          }
          this.install(null, rejected);
          return;
        }
        this.install(null, explain(error, lostInvitation));
      });
  }

  navigate(selection: Selection) {
    const view = this.view;
    if (view.kind !== 'dashboard' || !this.current(this.active.signal)) {
      return;
    }
    if (view.busy && sameSelection(this.selection, selection)) {
      return;
    }
    const keepRemoval =
      this.pending?.kind === 'removal' &&
      this.pending.resource === 'tokens' &&
      (selection.kind === 'account' ||
        (selection.kind === 'space' &&
          selection.id !== undefined &&
          selection.id === this.pending.spaceId));
    const carry = keepRemoval
      ? null
      : this.pending?.kind === 'settled' &&
          (this.pending.notice === invitationGone ||
            this.pending.notice === invitationGoneMoved ||
            this.pending.notice === removalUncertain ||
            this.pending.notice === writeUncertain)
        ? this.pending.notice === invitationGone
          ? invitationGoneMoved
          : this.pending.notice
        : this.pending?.kind === 'removal'
          ? (this.pending.observed ?? removalUncertain)
          : this.pending?.kind === 'uncertain' &&
              (this.pending.what === 'write' ||
                (this.pending.what === 'issue' &&
                  view.pane.kind === 'manage' &&
                  selection.kind === 'manage'))
            ? writeUncertain
            : null;
    if (!sameSelection(this.selection, selection)) {
      this.siteMemory.draft = null;
    }
    this.selection = selection;
    if (!keepRemoval) {
      this.pending = carry ? { kind: 'settled', notice: carry, scope: 'list' } : null;
    }
    this.readPage(view.session, carry);
  }

  private readPage(session: hub.LiveSession, notice: Notice | null) {
    this.clearObserved();
    const selection = this.selection;
    const view = this.view;
    // Keep the focused team button mounted, without exposing the previous
    // team's controls while the selected team's access is being loaded.
    const pane: Pane =
      selection.kind === 'manage' && view.kind === 'dashboard' && view.pane.kind === 'manage'
        ? { kind: 'manage', teams: view.pane.teams, selected: null }
        : { kind: 'loading' };
    const signal = this.begin(
      view.kind === 'dashboard' && sameSession(view.session, session)
        ? { ...view, pane, busy: true, notice: null, secret: null, sites: null }
        : { kind: 'waiting' },
    );
    load(hub.account(session, signal), selection)
      .then((page) => this.display(signal, session, page, notice, null))
      .catch((error: unknown) =>
        this.failed(signal, error, unavailable, notice !== changed && notice !== switched),
      );
  }

  private failed(signal: AbortSignal, error: unknown, fallback: string, recheck = true) {
    const cause = error instanceof IncompleteAccount ? error.cause : error;
    if (!this.current(signal, hub.stale(cause) && this.ownsMarker())) {
      return;
    }
    if (error instanceof IncompleteAccount) {
      const removal = this.pendingRemoval();
      if (removal?.resource === error.resource) {
        // A later Retry clears this snapshot before rechecking current access.
        const observed = removalResult(
          removal.resource,
          error.items.some((item) => item.id === removal.id),
        );
        this.pending = { ...removal, observed };
      }
      error = error.cause;
    }
    if (hub.stale(error)) {
      // Recheck before delivering recovery advice to this same session or a
      // signed-out view. Never carry a resource ID across an auth failure.
      const owns = this.ownsMarker();
      if (
        error instanceof hub.HubError &&
        error.status === 401 &&
        error.code === 'unauthenticated' &&
        this.pending?.kind === 'settled'
      ) {
        if (this.pending.notice === inviteSignedIn) {
          this.pending = { kind: 'settled', notice: inviteSignedOut, scope: 'session' };
        } else if (this.pending.notice === lostPasswordInvite) {
          this.pending = { kind: 'settled', notice: lostPasswordInviteOut, scope: 'session' };
        }
      }
      if (this.pendingRemoval()) {
        this.pending = { kind: 'uncertain', what: 'removal' };
      } else if (!this.pending) {
        this.resetContext(owns);
      }
      this.staleSession = true;
      if (recheck) {
        this.noteContext('changed');
      }
      if (owns && (recheck || !this.syncInvalidated)) {
        const connection = this.connection;
        const marker = this.generation;
        const lockSignal = this.begin();
        navigator.locks
          .request(sessionKey, {}, () => {
            if (this.connection !== connection || this.generation !== marker) {
              return;
            }
            if (this.staleSession && this.ownsMarker()) {
              try {
                if (localStorage.getItem(sessionKey) !== marker) {
                  if (!lockSignal.aborted) {
                    this.recheck({ notice: changed });
                  }
                  return;
                }
              } catch {
                if (this.connection === connection) {
                  this.storageBlocked();
                }
                return;
              }
              if (!recheck && !lockSignal.aborted) {
                this.syncInvalidated = true;
              }
              if (!this.invalidateMarker()) {
                return;
              }
            }
            if (this.current(lockSignal)) {
              if (recheck) {
                this.recheck({ notice: changed });
              } else {
                this.problem(unavailable);
              }
            }
          })
          .catch((lockError: unknown) => {
            if (
              lockError instanceof DOMException &&
              lockError.name === 'SecurityError' &&
              this.connection === connection
            ) {
              this.locksBlocked();
              return;
            }
            if (this.current(lockSignal)) {
              this.problem(explain(lockError, unavailable).text);
            }
          });
      } else if (recheck) {
        this.recheck({ notice: changed });
      } else {
        this.problem(unavailable);
      }
    } else {
      this.problem(explain(error, fallback).text);
    }
  }

  private sitePanel(signal: AbortSignal, session: hub.LiveSession, pane: Pane) {
    if (pane.kind !== 'space' || !this.connection || !this.generation) {
      this.siteMemory.draft = null;
      return null;
    }
    const { id: spaceId, membershipId } = pane.space;
    const scope = { ...this.connection.status, generation: this.generation, spaceId, membershipId };
    let startFailed = false;
    if (this.siteRecovery.kind === 'stopped') {
      startFailed = true;
    } else if (this.siteRecovery.kind === 'retryPending') {
      // Spend the single automatic retry once when constructing the panel so
      // SitePanel.open() stays idempotent across React StrictMode/effect replays.
      this.siteRecovery = { kind: 'stopped', session: this.siteRecovery.session };
    }
    return new SitePanel(
      {
        scope,
        session,
        signal,
        startFailed,
        current: (stale) => {
          if (!this.current(signal, stale && this.ownsMarker()) || document.hidden) {
            return false;
          }
          if (session.remaining() <= 0) {
            this.refresh();
            return false;
          }
          return true;
        },
        recovered: () => {
          this.resetSiteRecovery();
        },
        recheck: (error) => {
          // This budget belongs to the window and confirmed session. Session,
          // token and space reads can succeed even when Sites always returns 401.
          if (this.siteRecovery.kind !== 'ready') {
            this.siteRecovery = { kind: 'stopped', session: this.siteRecovery.session };
            this.problem(unavailable);
            return;
          }
          this.siteRecovery = {
            kind: 'retryPending',
            session: {
              storeId: scope.storeId,
              runId: scope.runId,
              actorId: session.actorId,
              csrfToken: session.csrfToken,
            },
          };
          if (error) {
            this.failed(signal, error, unavailable);
          } else {
            this.refresh();
          }
        },
        denied: (offerRetry) => {
          hub
            .account(session, signal)
            .read('/spaces', hub.check.spaces)
            .then(({ items }) => {
              if (!this.current(signal) || this.view.kind !== 'dashboard') {
                return;
              }
              const current = items.find((item) => item.id === spaceId);
              if (current?.membershipId === membershipId) {
                this.show({ ...this.view, spaces: items });
                offerRetry();
                return;
              }
              return this.display(
                signal,
                session,
                {
                  spaces: items,
                  pane: { kind: 'missing', available: !!current },
                },
                null,
                null,
              );
            })
            .catch((error: unknown) => this.failed(signal, error, unavailable));
        },
      },
      this.siteMemory,
    );
  }

  private async display(
    signal: AbortSignal,
    session: hub.LiveSession,
    page: Workspace,
    notice: Notice | null,
    secret: Disclosure | null,
  ) {
    let active: boolean | undefined;
    const removal = this.pendingRemoval();
    if (removal) {
      if (!this.current(signal)) {
        return;
      }
      active = await isActive(hub.account(session, signal), page.pane, removal);
    }
    if (!this.current(signal) || !this.monitor(session)) {
      return;
    }
    this.session = session;
    this.sessionGeneration = this.generation;
    this.staleSession = false;
    this.syncInvalidated = false;
    if (secret) {
      this.pending = null;
    }
    const { pane } = page;
    if (pane.kind === 'space') {
      this.selection = { kind: 'space', id: pane.space.id };
    } else if (pane.kind === 'manage' && pane.selected) {
      this.selection = { kind: 'manage', id: pane.selected.team.id };
    } else if (pane.kind === 'missing') {
      this.selection =
        this.selection.kind === 'space' && this.selection.id !== undefined
          ? { kind: 'space', id: this.selection.id, missing: true }
          : { kind: 'space', missing: true };
    }
    if (secret?.expiresAt) {
      const remaining = session.remaining(secret.expiresAt);
      if (remaining <= 0) {
        secret = null;
        notice = warning('This invitation has expired.');
      } else {
        this.hideSecret = window.setTimeout(() => this.dismiss(), remaining);
      }
    }
    this.show({
      kind: 'dashboard',
      ...page,
      sites: this.sitePanel(signal, session, pane),
      session,
      notice: this.finishNotice(notice, active),
      secret,
      busy: false,
    });
  }

  change(action: Action) {
    const view = this.view;
    if (view.kind !== 'dashboard' || view.busy || !this.current(this.active.signal)) {
      return;
    }
    const signal = this.begin({ ...view, busy: true, notice: null, secret: null, sites: null });
    const tokenSpaceId =
      action.kind === 'remove' && action.resource === 'tokens'
        ? view.pane.kind === 'space'
          ? view.pane.space.id
          : view.pane.kind === 'account'
            ? view.pane.tokens.find((item) => item.id === action.id)?.spaceId
            : undefined
        : undefined;
    this.pending =
      action.kind === 'remove'
        ? tokenSpaceId !== undefined
          ? { kind: 'removal', resource: action.resource, id: action.id, spaceId: tokenSpaceId }
          : { kind: 'removal', resource: action.resource, id: action.id }
        : ['invitation', 'automation', 'token'].includes(action.kind)
          ? { kind: 'uncertain', what: 'issue' }
          : { kind: 'uncertain', what: 'write' };
    this.update(signal, view.session, view.pane, action).catch((error: unknown) =>
      this.failed(signal, error, uncertain),
    );
  }

  private async update(signal: AbortSignal, session: hub.LiveSession, pane: Pane, action: Action) {
    const api = hub.account(session, signal);
    let result: Outcome | undefined;
    let notice: Notice | null = null;
    try {
      result = await perform(api, pane, action);
    } catch (error) {
      if (signal.aborted || !this.connection) {
        return;
      }
      if (hub.stale(error)) {
        this.pending = null;
        throw error;
      }
      if (error instanceof hub.HubError && error.status < 500) {
        const rejected =
          action.kind === 'remove' &&
          action.resource === 'invitations' &&
          error.code === 'not_found'
            ? invitationGone
            : explain(error, unavailable);
        this.pending = { kind: 'settled', notice: rejected, scope: 'list' };
      }
    }
    if (signal.aborted || !this.connection) {
      return;
    }
    if (result?.kind === 'done') {
      this.pending = { kind: 'settled', notice: success(result.message), scope: 'list' };
      if (result.teamId) {
        this.selection = { kind: 'manage', id: result.teamId };
      }
    }
    if (!this.current(signal)) {
      return;
    }
    const page = await load(api, this.selection);
    if (!this.current(signal)) {
      return;
    }
    if (result?.kind === 'issued') {
      const secret = result.reveal(page.pane);
      if (secret) {
        await this.locked(signal, async () => {
          const read = await this.readSession(signal);
          if (!read.ok || !this.current(signal)) {
            return;
          }
          const user = read.session;
          if (!user || !sameSession(user, session)) {
            if (!this.clearStaleSession(user)) {
              return;
            }
            this.noteContext('changed');
            this.show({ kind: 'waiting' });
            if (!(await this.checkStore(signal)) || !this.current(signal)) {
              return;
            }
            this.install(user, changed);
            return;
          }
          await this.display(signal, user, page, null, secret);
        });
        return;
      }
      this.pending = null;
      notice = warning('This access is no longer active. No secret was shown.');
    }
    await this.display(signal, session, page, notice, null);
  }

  dismiss() {
    if (this.view.kind === 'dashboard' && this.current(this.active.signal)) {
      this.show({ ...this.view, secret: null });
    }
  }

  async copy(secret: Disclosure) {
    if (
      this.view.kind !== 'dashboard' ||
      this.view.secret !== secret ||
      !this.current(this.active.signal)
    ) {
      throw new Error('Access changed');
    }
    const { session } = this.view;
    if (session.remaining() <= 0) {
      this.refresh();
      throw new Error('Session expired');
    }
    if (secret.expiresAt && session.remaining(secret.expiresAt) <= 0) {
      this.dismiss();
      throw new Error('Invitation expired');
    }
    await navigator.clipboard.writeText(secret.value);
  }
}
