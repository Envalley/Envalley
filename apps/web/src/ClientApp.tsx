import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useReducer,
  useRef,
  useState,
  useSyncExternalStore,
  type FormEvent,
  type MouseEvent,
} from 'react';
import {
  Alert,
  AlertActions,
  AlertTitle,
  Badge,
  Button,
  Spinner,
  Text,
  UnicaProvider,
  getUnicaRootProps,
  type ThemeConfig,
} from '@docouno/unica';
import { getStatus, type HubStatus } from './api.js';
import { sessionMarker, type Client } from './client.js';
import { SignIn } from './SignIn.js';
import { Workspace } from './Workspace.js';

const theme = { preset: 'frost-light' } satisfies ThemeConfig;

function Wordmark() {
  return (
    <div className="wordmark">
      <svg aria-hidden="true" width="32" height="28" viewBox="0 0 32 28">
        <path fill="currentColor" d="M0 3h7l9 15 9-15h7L18 26h-4z" />
        <path fill="currentColor" d="M11 3h10l-5 8z" />
      </svg>
      <Text as="span" size="body-l" weight="bold">
        Envalley
      </Text>
    </div>
  );
}

function Access({
  client,
  initial,
  initialMarker,
  publish,
  restoreInitialFocus,
}: {
  client: Client;
  initial: HubStatus;
  initialMarker: string | null;
  publish: (status: HubStatus) => void;
  restoreInitialFocus: boolean;
}) {
  const view = useSyncExternalStore(client.subscribe, client.snapshot);
  const boot = useRef({ initial, initialMarker });
  useEffect(() => {
    boot.current = { initial, initialMarker };
  }, [initial, initialMarker]);
  useEffect(
    () => client.connect(boot.current.initial, publish, boot.current.initialMarker),
    [client, publish],
  );
  const restoreFocus = useRef<'none' | 'control' | 'form'>(
    restoreInitialFocus ? 'control' : 'none',
  );
  const pointerSubmit = useRef(false);
  const feedback = useRef<HTMLDivElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => {
    const missing = view.kind === 'dashboard' && view.pane.kind === 'missing' && !view.notice;
    if (
      (restoreFocus.current === 'none' && !missing) ||
      view.kind === 'waiting' ||
      (view.kind === 'dashboard' && view.busy)
    ) {
      return;
    }
    const mode = restoreFocus.current;
    restoreFocus.current = 'none';
    const active = document.activeElement;
    // Disabling or removing a focused control can leave focus on the body
    // (or inside the disabled fieldset after a form submit). Respect any
    // new focus chosen outside the fieldset while the request was in flight.
    if (
      active === document.body ||
      (mode === 'form' && active instanceof Element && active.closest('fieldset') !== null)
    ) {
      if (mode !== 'form' || view.kind !== 'dashboard' || !view.secret) {
        (feedback.current ?? heading.current)?.focus();
      }
    }
  }, [view]);
  const onClickCapture = (event: MouseEvent) => {
    const target = event.target instanceof Element ? event.target : null;
    pointerSubmit.current =
      event.detail !== 0 &&
      Boolean(target?.closest('button[type="submit"], button:not([type]), input[type="submit"]'));
    restoreFocus.current =
      Boolean(target?.closest('button[data-dismiss]')) ||
      (event.detail === 0 &&
        target?.closest(
          'button[data-remove], nav button, button[data-refresh], button[data-signout], button[data-retry], button[data-back]',
        ) === document.activeElement)
        ? 'control'
        : 'none';
  };
  const onKeyDownCapture = () => {
    pointerSubmit.current = false;
  };
  const onSubmitCapture = (event: FormEvent) => {
    const fromPointer = pointerSubmit.current;
    pointerSubmit.current = false;
    restoreFocus.current =
      !fromPointer && event.target instanceof HTMLFormElement ? 'form' : 'none';
  };
  const signOut = (
    <Button
      variant="secondary"
      size="s"
      data-signout=""
      onClick={() => client.changeCookie({ kind: 'logout' })}
    >
      Sign out
    </Button>
  );
  if (view.kind === 'dashboard') {
    return (
      <div
        className="signed-in"
        onKeyDownCapture={onKeyDownCapture}
        onClickCapture={onClickCapture}
        onSubmitCapture={onSubmitCapture}
      >
        <header className="heading">
          <Wordmark />
          <div className="actions">
            <bdi>{view.session.login}</bdi>
            {view.session.isAdmin && <Badge>Administrator</Badge>}
            {signOut}
          </div>
        </header>
        <Workspace client={client} view={view} feedback={feedback} heading={heading} />
      </div>
    );
  }
  return (
    <div
      className="entry-area"
      onKeyDownCapture={onKeyDownCapture}
      onClickCapture={onClickCapture}
      onSubmitCapture={onSubmitCapture}
    >
      <Wordmark />
      {view.kind === 'waiting' && <Spinner size="s" tone="accent" aria-label="Checking access" />}
      {view.kind === 'problem' && (
        <div ref={feedback} tabIndex={-1}>
          <Alert status="danger" role="alert">
            <AlertTitle>{view.message}</AlertTitle>
            {view.retry && (
              <AlertActions>
                <Button size="s" data-retry="" onClick={() => client.refresh()}>
                  Retry
                </Button>
                {view.canSignOut && signOut}
              </AlertActions>
            )}
          </Alert>
        </div>
      )}
      {view.kind === 'guest' && (
        <SignIn
          client={client}
          login={view.login}
          invited={view.invited}
          notice={view.notice}
          heading={heading}
        />
      )}
    </div>
  );
}

export function ClientApp({ client }: { client: Client }) {
  const [loaded, setLoaded] = useState<
    { status: HubStatus; marker: string | null } | 'loading' | 'error'
  >('loading');
  const [attempt, retry] = useReducer((current: number) => current + 1, 0);
  const [restoreInitialFocus, setRestoreInitialFocus] = useState(false);
  const retryButton = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    if (loaded === 'error' && restoreInitialFocus && document.activeElement === document.body) {
      retryButton.current?.focus();
    }
  }, [loaded, restoreInitialFocus]);
  const publish = useCallback(
    (next: HubStatus) =>
      setLoaded((current) =>
        typeof current === 'object' ? { ...current, status: next } : current,
      ),
    [],
  );

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    const marker = sessionMarker();
    const timeout = setTimeout(() => {
      controller.abort();
      setLoaded('error');
    }, 5000);

    function finish(result: { status: HubStatus; marker: string | null } | 'error') {
      clearTimeout(timeout);
      if (!signal.aborted) {
        setLoaded(result);
      }
    }

    getStatus(signal).then(
      (status) => finish({ status, marker }),
      () => finish('error'),
    );
    return () => {
      clearTimeout(timeout);
      controller.abort();
    };
  }, [attempt]);

  const status = typeof loaded === 'object' ? loaded.status : loaded;

  return (
    <UnicaProvider theme={theme}>
      <main {...getUnicaRootProps({ theme })}>
        {typeof loaded === 'object' ? (
          <Access
            key={attempt}
            client={client}
            initial={loaded.status}
            initialMarker={loaded.marker}
            publish={publish}
            restoreInitialFocus={restoreInitialFocus}
          />
        ) : (
          <div className="entry-area">
            <Wordmark />
            {status === 'error' && (
              <Alert status="danger">
                <AlertTitle>Could not load Hub status.</AlertTitle>
                <AlertActions>
                  <Button
                    ref={retryButton}
                    size="s"
                    onClick={(event) => {
                      setRestoreInitialFocus(event.detail === 0);
                      setLoaded('loading');
                      retry();
                    }}
                  >
                    Retry
                  </Button>
                </AlertActions>
              </Alert>
            )}
          </div>
        )}
        <footer>
          <div className="connection" role="status">
            <Text as="span" weight="medium" size="body-s">
              Hub status
            </Text>
            {status === 'loading' && (
              <>
                <Spinner size="s" tone="accent" />
                <Text as="span" size="body-s" color="secondary">
                  Checking Hub…
                </Text>
              </>
            )}
            {typeof status === 'object' && (
              <Badge status="success" dot>
                Connected
              </Badge>
            )}
          </div>
          {typeof status === 'object' && (
            <dl className="facts">
              <div>
                <dt>Store ID</dt>
                <dd>{status.storeId}</dd>
              </div>
              <div>
                <dt>Run ID</dt>
                <dd>{status.runId}</dd>
              </div>
            </dl>
          )}
        </footer>
      </main>
    </UnicaProvider>
  );
}
