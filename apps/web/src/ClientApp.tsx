import { useEffect, useState } from 'react';
import {
  Alert,
  AlertActions,
  AlertTitle,
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  Divider,
  Spinner,
  Text,
  UnicaProvider,
  getUnicaRootProps,
  type ThemeConfig,
} from '@docouno/unica';
import { getStatus, type HubStatus } from './api.js';

const theme = { preset: 'frost-light' } satisfies ThemeConfig;

export function ClientApp() {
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

    getStatus(signal).then(
      (data) => {
        if (!signal.aborted) {
          setStatus(data);
        }
      },
      () => {
        if (!signal.aborted) {
          setStatus('error');
        }
      },
    );
    return () => {
      clearTimeout(timeout);
      controller.abort();
    };
  }, [status]);

  return (
    <UnicaProvider theme={theme}>
      <main {...getUnicaRootProps({ theme })}>
        <div className="panel">
          <div className="wordmark">
            <svg aria-hidden="true" width="32" height="28" viewBox="0 0 32 28">
              <path fill="currentColor" d="M0 3h7l9 15 9-15h7L18 26h-4z" />
              <path fill="currentColor" d="M11 3h10l-5 8z" />
            </svg>
            <Text as="span" size="body-l" weight="bold">
              Envalley
            </Text>
          </div>
          <Card size="l">
            <CardHeader>
              <div className="heading">
                <CardTitle as="h1" size="heading-l">
                  Hub status
                </CardTitle>
                <div role="status" className="connection">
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
              </div>
            </CardHeader>
            {typeof status === 'object' && (
              <CardBody>
                <Divider />
                <dl>
                  <div>
                    <dt>
                      <Text as="span" size="body-s" color="secondary" weight="medium">
                        Store ID
                      </Text>
                    </dt>
                    <dd>{status.storeId}</dd>
                  </div>
                  <div>
                    <dt>
                      <Text as="span" size="body-s" color="secondary" weight="medium">
                        Run ID
                      </Text>
                    </dt>
                    <dd>{status.runId}</dd>
                  </div>
                </dl>
              </CardBody>
            )}
            {status === 'error' && (
              <CardBody>
                <Alert status="danger">
                  <AlertTitle>Could not load Hub status.</AlertTitle>
                  <AlertActions>
                    <Button size="s" onClick={() => setStatus('loading')}>
                      Retry
                    </Button>
                  </AlertActions>
                </Alert>
              </CardBody>
            )}
          </Card>
        </div>
      </main>
    </UnicaProvider>
  );
}
