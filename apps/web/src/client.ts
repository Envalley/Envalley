import * as hub from './api.js';
import {
  isActive,
  load,
  perform,
  type Action,
  type Disclosure,
  type Outcome,
  type Pane,
  type Selection,
  type Workspace,
} from './access.js';

export interface Notice {
  tone: 'success' | 'warning' | 'danger';
  text: string;
}

export type Dashboard = Workspace & {
  kind: 'dashboard';
  session: hub.Session;
  busy: boolean;
  notice: Notice | null;
  secret: Disclosure | null;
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
const unavailable = 'Could not verify access. Check your connection and try again.';
const uncertain = 'The change could not be confirmed. Check the current list before trying again.';
const lostSecret =
  'The result could not be verified. Check the list, revoke any unwanted access and create a replacement.';
const lostPassword =
  'The password change could not be confirmed. Sign out if needed and try signing in with the new password. If you cannot sign in, contact the local operator.';

function stale(error: unknown) {
  return error instanceof hub.HubError && (error.status === 401 || error.code === 'stale_session');
}

function sameSession(left: hub.Session | null, right: hub.Session | null) {
  return left?.actorId === right?.actorId && left?.csrfToken === right?.csrfToken;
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
      case 'forbidden':
        return danger('Access denied. Open the public address printed by your Hub.');
      case 'not_found':
        return danger('No matching account or access was found. Check the current list.');
      case 'invalid_request':
        return danger('Check the values and try again.');
    }
    if (error.status === 429) {
      return warning('Too many requests. Wait a minute before trying again.');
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

// One client per window. The signal identifies the current local selection.
// The storage marker invalidates that selection across windows, even before
// the storage event arrives. Only a fresh server snapshot establishes identity.
export class Client {
  private view: View = { kind: 'waiting' };
  private notify = () => {};
  private key = '';
  private generation: string | null = null;
  private active = new AbortController();
  private session: hub.Session | null = null;
  private selection: Selection = { kind: 'space' };
  private expiry?: number;
  private hideSecret?: number;

  constructor(private invitation: string | null) {}

  snapshot = () => this.view;
  subscribe = (notify: () => void) => {
    this.notify = notify;
    return () => {
      this.notify = () => {};
    };
  };

  private show(view: View) {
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

  private problem(message: string, retry = true) {
    window.clearTimeout(this.expiry);
    if (!retry) {
      this.session = null;
      this.invitation = null;
    }
    this.begin({ kind: 'problem', message, retry, canSignOut: !!this.session });
  }

  private storageBlocked() {
    this.problem('Allow site storage in your browser and reload this page.', false);
  }

  private current(signal: AbortSignal) {
    if (signal.aborted) {
      return false;
    }
    try {
      if (this.generation === localStorage.getItem(this.key)) {
        return true;
      }
    } catch {
      this.storageBlocked();
      return false;
    }
    this.refresh(changed);
    return false;
  }

  connect(storeId: string) {
    this.key = 'envalley-session-' + storeId;
    const onStorage = (event: StorageEvent) => {
      if (event.key === this.key || event.key === null) {
        this.current(this.active.signal);
      }
    };
    const hide = () => {
      this.begin();
    };
    const visibility = () => {
      if (document.hidden) {
        hide();
      } else {
        this.refresh();
      }
    };
    const restore = (event: PageTransitionEvent) => {
      if (event.persisted) {
        this.refresh();
      }
    };
    window.addEventListener('storage', onStorage);
    window.addEventListener('pagehide', hide);
    window.addEventListener('pageshow', restore);
    document.addEventListener('visibilitychange', visibility);
    this.refresh();
    return () => {
      window.removeEventListener('storage', onStorage);
      window.removeEventListener('pagehide', hide);
      window.removeEventListener('pageshow', restore);
      document.removeEventListener('visibilitychange', visibility);
      window.clearTimeout(this.expiry);
      window.clearTimeout(this.hideSecret);
      this.active.abort();
      this.session = null;
      this.key = '';
      this.view = { kind: 'waiting' };
    };
  }

  openInvitation(token: string | null) {
    this.invitation = token;
    if (this.key) {
      this.refresh();
    }
  }

  private async locked(signal: AbortSignal, work: () => Promise<void>) {
    await navigator.locks.request(this.key, { signal }, async () => {
      if (this.current(signal)) {
        await work();
      }
    });
  }

  refresh(notice: Notice | null = null) {
    const signal = this.begin();
    try {
      if (!navigator.locks || !crypto.randomUUID) {
        this.problem('Use a browser with Web Locks on HTTPS or localhost.', false);
        return;
      }
      const marker = localStorage.getItem(this.key);
      if (this.generation !== marker) {
        this.session = null;
      }
      this.generation = marker;
    } catch {
      this.storageBlocked();
      return;
    }
    if (document.hidden) {
      return;
    }
    this.locked(signal, async () => {
      if (this.generation === null && !this.rotate()) {
        return;
      }
      const session = await hub.getSession(signal);
      if (this.current(signal)) {
        this.install(session, notice);
      }
    }).catch((error: unknown) => {
      if (this.current(signal)) {
        this.problem(explain(error, unavailable).text);
      }
    });
  }

  private install(session: hub.Session | null, notice: Notice | null, login = '') {
    window.clearTimeout(this.expiry);
    if (!session || !sameSession(session, this.session)) {
      this.selection = { kind: 'space' };
    }
    this.session = session;
    if (!session) {
      this.show({ kind: 'guest', invited: this.invitation !== null, login, notice });
      return;
    }
    if (this.invitation !== null) {
      this.invitation = null;
      notice = warning(
        'Sign out and open the invitation link again to create a different account.',
      );
    }
    const remaining = Date.parse(session.expiresAt) - Date.now();
    if (remaining > 0) {
      this.expiry = window.setTimeout(
        () => this.refresh(),
        Math.min(remaining, 12 * 60 * 60 * 1000),
      );
    }
    this.navigate(this.selection, notice);
  }

  private rotate() {
    try {
      const marker = crypto.randomUUID();
      localStorage.setItem(this.key, marker);
      this.generation = marker;
      return true;
    } catch {
      this.storageBlocked();
      return false;
    }
  }

  changeCookie(action: CookieChange) {
    if (!this.current(this.active.signal)) {
      return;
    }
    const expected = this.session;
    const signal = this.begin();
    this.invitation = null;
    let fallback = unavailable;
    this.locked(signal, async () => {
      // Sign-out must work even when protected reads cannot be audited.
      if (action.kind !== 'logout') {
        const before = await hub.getSession(signal);
        if (!this.current(signal)) {
          return;
        }
        if (!sameSession(before, expected)) {
          this.install(before, changed);
          return;
        }
      }
      if (!this.rotate()) {
        return;
      }
      // Never pass the view's cancellation signal to a cookie writer. The
      // lock outlives the component and covers delivery of Set-Cookie.
      let issued: hub.Session | null = null;
      let notice: Notice | null = null;
      try {
        if (action.kind === 'login') {
          fallback = 'Could not confirm sign-in. Check your session and try again.';
          issued = await hub.signIn(action.login, action.password);
        } else if (expected) {
          if (action.kind === 'logout') {
            fallback = 'Could not confirm sign-out. Check your session or sign out again.';
            await hub.signOut(expected);
            notice = success('Signed out.');
          } else {
            fallback = lostPassword;
            await hub.changePassword(expected, action.currentPassword, action.newPassword);
            notice = success('Password changed. Sign in again.');
          }
          if (this.current(signal)) {
            this.install(null, notice);
          }
          return;
        }
      } catch (error) {
        notice = stale(error) && action.kind !== 'login' ? changed : explain(error, fallback);
      }
      if (!this.current(signal)) {
        return;
      }
      const after = await hub.getSession(signal);
      if (!this.current(signal)) {
        return;
      }
      if (issued && !sameSession(after, issued)) {
        notice = after
          ? changed
          : danger(
              'This browser did not keep the secure session cookie. Enable cookies and use HTTPS.',
            );
      }
      if (action.kind === 'logout' && !after) {
        notice = success('There is no active session.');
      }
      this.install(after, notice, action.kind === 'login' ? action.login : '');
    }).catch((error: unknown) => {
      if (this.current(signal)) {
        this.problem(explain(error, fallback).text);
      }
    });
  }

  accept(password: string) {
    if (this.invitation === null || this.session || !this.current(this.active.signal)) {
      return;
    }
    const signal = this.begin();
    hub
      .accept(this.invitation, password, signal)
      .then(({ login }) => {
        if (!this.current(signal)) {
          return;
        }
        this.invitation = null;
        this.install(
          null,
          success('Account created for ' + login + '. Sign in to continue.'),
          login,
        );
      })
      .catch((error: unknown) => {
        if (!this.current(signal)) {
          return;
        }
        if (error instanceof hub.HubError && error.status === 409) {
          this.refresh(changed);
          return;
        }
        if (
          !(error instanceof hub.HubError) ||
          error.status >= 500 ||
          error.code === 'invalid_invitation'
        ) {
          this.invitation = null;
        }
        this.install(
          null,
          explain(
            error,
            'Could not confirm your account. Try signing in with your agreed login or ask your administrator to check the member list.',
          ),
        );
      });
  }

  navigate(selection: Selection, notice: Notice | null = null) {
    const session = this.session;
    if (!session || !this.current(this.active.signal)) {
      return;
    }
    this.selection = selection;
    const signal = this.begin(
      this.view.kind === 'dashboard' && sameSession(this.view.session, session)
        ? { ...this.view, pane: { kind: 'loading' }, busy: true, notice: null, secret: null }
        : { kind: 'waiting' },
    );
    load(hub.account(session, signal), selection)
      .then((page) => {
        if (this.current(signal)) {
          this.display(session, page, notice, null);
        }
      })
      .catch((error: unknown) => this.failed(signal, error, unavailable, notice !== changed));
  }

  private failed(signal: AbortSignal, error: unknown, fallback: string, recheck = true) {
    if (!this.current(signal)) {
      return;
    }
    if (stale(error)) {
      this.session = null;
      if (recheck) {
        this.refresh(changed);
      } else {
        this.problem(unavailable);
      }
    } else {
      this.problem(explain(error, fallback).text);
    }
  }

  private display(
    session: hub.Session,
    page: Workspace,
    notice: Notice | null,
    secret: Disclosure | null,
  ) {
    const { pane } = page;
    if (pane.kind === 'space') {
      this.selection = { kind: 'space', id: pane.space.id };
    } else if (pane.kind === 'manage' && pane.selected) {
      this.selection = { kind: 'manage', id: pane.selected.team.id };
    }
    if (secret?.expiresAt) {
      const remaining = Date.parse(secret.expiresAt) - Date.now();
      if (remaining <= 0) {
        secret = null;
        notice = warning('This invitation has expired.');
      } else {
        this.hideSecret = window.setTimeout(() => this.dismiss(), remaining);
      }
    }
    this.show({ kind: 'dashboard', ...page, session, notice, secret, busy: false });
  }

  change(action: Action) {
    const view = this.view;
    if (view.kind !== 'dashboard' || view.busy || !this.current(this.active.signal)) {
      return;
    }
    const signal = this.begin({ ...view, busy: true, notice: null, secret: null });
    this.update(signal, view.session, view.pane, action).catch((error: unknown) =>
      this.failed(signal, error, uncertain),
    );
  }

  private async update(signal: AbortSignal, session: hub.Session, pane: Pane, action: Action) {
    const api = hub.account(session, signal);
    let result: Outcome | undefined;
    let notice: Notice | null = null;
    try {
      result = await perform(api, pane, action);
    } catch (error) {
      if (stale(error)) {
        throw error;
      }
      const oneTime = ['invitation', 'automation', 'token'].includes(action.kind);
      notice = explain(error, oneTime ? lostSecret : uncertain);
    }
    if (!this.current(signal)) {
      return;
    }
    const selection =
      result?.kind === 'select' ? { kind: 'manage' as const, id: result.id } : this.selection;
    const page = await load(api, selection);
    if (!this.current(signal)) {
      return;
    }
    if (action.kind === 'remove' && !result && page.pane.kind !== 'missing') {
      notice = isActive(page.pane, action)
        ? warning('That access is still active. Review it before trying again.')
        : success('That access is no longer active.');
    }
    if (result?.kind === 'issued') {
      const secret = result.reveal(page.pane);
      if (secret) {
        await this.locked(signal, async () => {
          const user = await hub.getSession(signal);
          if (!this.current(signal)) {
            return;
          }
          if (!user || !sameSession(user, session)) {
            this.install(user, changed);
            return;
          }
          this.display(user, page, null, secret);
        });
        return;
      }
      notice = warning('This access is no longer active. No secret was shown.');
    }
    this.display(session, page, notice, null);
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
      !this.current(this.active.signal) ||
      (secret.expiresAt && Date.parse(secret.expiresAt) <= Date.now())
    ) {
      throw new Error('Access changed');
    }
    await navigator.clipboard.writeText(secret.value);
  }
}
