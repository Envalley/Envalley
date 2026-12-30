import { useEffect, useState, useSyncExternalStore } from 'react';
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
import type { Client } from './client.js';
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

function Access({ client, storeId }: { client: Client; storeId: string }) {
  const view = useSyncExternalStore(client.subscribe, client.snapshot);
  useEffect(() => client.connect(storeId), [client, storeId]);
  const signOut = (
    <Button variant="secondary" size="s" onClick={() => client.changeCookie({ kind: 'logout' })}>
      Sign out
    </Button>
  );
  if (view.kind === 'dashboard') {
    return (
      <div className="signed-in">
        <header className="heading">
          <Wordmark />
          <div className="actions">
            <bdi>{view.session.login}</bdi>
            {view.session.isAdmin && <Badge>Administrator</Badge>}
            {signOut}
          </div>
        </header>
        <Workspace client={client} view={view} />
      </div>
    );
  }
  return (
    <div className="entry-area">
      <Wordmark />
      {view.kind === 'waiting' && <Spinner size="s" tone="accent" aria-label="Checking access" />}
      {view.kind === 'problem' && (
        <Alert status="danger" role="alert">
          <AlertTitle>{view.message}</AlertTitle>
          {view.retry && (
            <AlertActions>
              <Button size="s" onClick={() => client.refresh()}>
                Retry
              </Button>
              {view.canSignOut && signOut}
            </AlertActions>
          )}
        </Alert>
      )}
      {view.kind === 'guest' && (
        <SignIn client={client} login={view.login} invited={view.invited} notice={view.notice} />
      )}
    </div>
  );
}

export function ClientApp({ client }: { client: Client }) {
  const [status, setStatus] = useState<HubStatus | 'loading' | 'error'>('loading');

  useEffect(() => {
    if (status !== 'loading') {
      return;
    }
    const controller = new AbortController();
    const { signal } = controller;
    const timeout = setTimeout(() => {
      controller.abort();
      setStatus('error');
    }, 5000);

    function finish(result: HubStatus | 'error') {
      clearTimeout(timeout);
      if (!signal.aborted) {
        setStatus(result);
      }
    }

    getStatus(signal).then(finish, () => finish('error'));
    return () => {
      clearTimeout(timeout);
      controller.abort();
    };
  }, [status]);

  return (
    <UnicaProvider theme={theme}>
      <main {...getUnicaRootProps({ theme })}>
        {typeof status === 'object' ? (
          <Access client={client} storeId={status.storeId} />
        ) : (
          <div className="entry-area">
            <Wordmark />
            {status === 'error' && (
              <Alert status="danger">
                <AlertTitle>Could not load Hub status.</AlertTitle>
                <AlertActions>
                  <Button size="s" onClick={() => setStatus('loading')}>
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
