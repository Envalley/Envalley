import { field } from './fields.js';
import { distinctLabels, stripBidi, visibleName } from './labels.js';
import { useLayoutEffect, useRef, useState, type Ref } from 'react';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  CopyButton,
  FormField,
  Text,
  Textarea,
  Title,
} from '@docouno/unica';
import type { Space, SshKey, Token } from './api.js';
import type { Client, Dashboard } from './client.js';
import { Create, Item, Section, When } from './Controls.js';
import { Manage } from './Manage.js';
import { Sites } from './Sites.js';
import { Message, PasswordForm } from './SignIn.js';
import type { Disclosure, Pane } from './access.js';

function Reveal({ client, secret }: { client: Client; secret: Disclosure }) {
  const title = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => {
    const active = document.activeElement;
    if (active === document.body || (active instanceof Element && active.closest('fieldset'))) {
      title.current?.focus();
    }
  }, []);
  return (
    <Card status="warning">
      <CardHeader>
        <CardTitle ref={title} tabIndex={-1} as="h2">
          {secret.title}
        </CardTitle>
        <Text size="body-s">
          {secret.expiresAt ? (
            <>
              Share this link privately. Anyone with it can create this account before{' '}
              <When at={secret.expiresAt} />.
              {location.protocol !== 'https:' &&
                ' A localhost link works only on this machine. Use a reachable HTTPS address for another device.'}
            </>
          ) : (
            'Save this token now. You will not be able to see it again.'
          )}
        </Text>
      </CardHeader>
      <CardBody>
        <code className="secret">{secret.value}</code>
        <div className="actions">
          <CopyButton text={secret.value} label="Copy" writeText={() => client.copy(secret)} />
          <Button variant="ghost" data-dismiss="" onClick={() => client.dismiss()}>
            Dismiss
          </Button>
        </div>
      </CardBody>
    </Card>
  );
}

function spaceLabel(space: Space) {
  return space.name + (space.kind === 'personal' ? ' (private)' : ' (shared)');
}

function Tokens({
  client,
  names,
  tokens,
}: {
  client: Client;
  names: ReadonlyMap<string, string>;
  tokens: Token[];
}) {
  if (!tokens.length) {
    return (
      <Text color="muted" size="body-s">
        No active API tokens.
      </Text>
    );
  }
  const rows = distinctLabels(
    tokens,
    ({ name, spaceId }) => 'Revoke token ' + name + ' in ' + (names.get(spaceId) ?? spaceId),
    (item) => item.id,
    (item) => item.name,
  );
  return (
    <ul className="entries">
      {rows.map(({ item: { id, spaceId, name, createdAt }, label }) => {
        const space = names.get(spaceId) ?? spaceId;
        return (
          <Item
            key={id}
            action="Revoke"
            label={label}
            onClick={() => client.change({ kind: 'remove', resource: 'tokens', id })}
          >
            <bdi>{stripBidi(name)}</bdi>
            <Text size="body-s" color="muted">
              <bdi>{space}</bdi> · Created <When at={createdAt} />
            </Text>
            <code>{id}</code>
          </Item>
        );
      })}
    </ul>
  );
}

function Keys({ client, keys, login }: { client: Client; keys: SshKey[]; login: string }) {
  const [error, setError] = useState<string | null>(null);
  const keyInput = useRef<HTMLTextAreaElement>(null);
  return (
    <Section
      title="SSH keys"
      detail="Keys belong to your account across all your spaces. Paste one OpenSSH Ed25519 public key. Keep your private key on your device."
    >
      <form
        className="stack"
        method="post"
        onSubmit={(event) => {
          event.preventDefault();
          const value = field(new FormData(event.currentTarget), 'key').trim();
          if (/[\r\n\0]/.test(value) || !/^ssh-ed25519[ \t]+\S/.test(value)) {
            setError(
              'Paste one single-line ssh-ed25519 public key. Keep your private key on your device.',
            );
            keyInput.current?.focus();
            return;
          }
          setError(null);
          client.change({ kind: 'key', publicKey: value });
          event.currentTarget.reset();
        }}
      >
        <FormField
          label="SSH public key"
          status={error ? 'danger' : undefined}
          message={error ?? undefined}
        >
          <Textarea
            ref={keyInput}
            required
            name="key"
            rows={2}
            placeholder="ssh-ed25519 …"
            spellCheck={false}
            autoComplete="off"
            onChange={() => setError(null)}
          />
        </FormField>
        {error && (
          <span className="unica-visually-hidden" role="alert">
            {error}
          </span>
        )}
        <Button type="submit">Add key</Button>
      </form>
      <ul className="entries">
        {keys.map(({ id, fingerprint, createdAt }) => (
          <Item
            key={id}
            action="Remove"
            label={'Remove key ' + fingerprint + ' from account ' + login}
            onClick={() => client.change({ kind: 'remove', resource: 'ssh-keys', id })}
          >
            <code>{fingerprint}</code>
            <code>{id}</code>
            <Text size="body-s" color="muted">
              Added <When at={createdAt} />
            </Text>
          </Item>
        ))}
      </ul>
    </Section>
  );
}

function paneTitle(pane: Pane) {
  switch (pane.kind) {
    case 'space':
      return visibleName(pane.space.name, pane.space.id);
    case 'manage':
      return 'Manage spaces';
    case 'account':
      return 'Account';
    case 'loading':
      return 'Loading…';
    case 'missing':
      return 'Choose a space';
  }
}

export function Workspace({
  client,
  view,
  feedback,
  heading,
}: {
  client: Client;
  view: Dashboard;
  feedback: Ref<HTMLDivElement>;
  heading: Ref<HTMLHeadingElement>;
}) {
  const { session, spaces, pane, secret, busy } = view;
  const choices = distinctLabels(
    spaces,
    spaceLabel,
    (space) => space.id,
    (space) => space.name,
  );
  const names = new Map(choices.map(({ item, label }) => [item.id, label]));
  return (
    <div className="workspace">
      <aside>
        <nav className="space-list" aria-label="Your spaces">
          <Text weight="medium" color="muted" size="body-s">
            Your spaces
          </Text>
          {choices.map(({ item: space, label }) => (
            <Button
              key={space.id}
              data-space=""
              tone="neutral"
              variant="ghost"
              aria-current={pane.kind === 'space' && pane.space.id === space.id}
              onClick={() => client.navigate({ kind: 'space', id: space.id })}
            >
              <span className={'space-icon ' + space.kind} aria-hidden="true" />
              <bdi>{label}</bdi>
            </Button>
          ))}
        </nav>
        <nav className="space-list" aria-label="Settings">
          <Button
            tone="neutral"
            variant="ghost"
            aria-current={pane.kind === 'account'}
            onClick={() => client.navigate({ kind: 'account' })}
          >
            Account
          </Button>
          {session.isAdmin && (
            <Button
              tone="neutral"
              variant="ghost"
              aria-current={pane.kind === 'manage'}
              onClick={() => client.navigate({ kind: 'manage' })}
            >
              Manage spaces
            </Button>
          )}
        </nav>
      </aside>
      <div className="stack content">
        <div className="heading">
          <div className="actions">
            <Title ref={heading} tabIndex={-1} as="h1" size="heading-l">
              <bdi>{paneTitle(pane)}</bdi>
            </Title>
            {pane.kind === 'space' && (
              <Badge>{pane.space.kind === 'personal' ? 'Private' : 'Shared'}</Badge>
            )}
          </div>
          <Button
            variant="secondary"
            size="s"
            data-refresh=""
            disabled={busy}
            onClick={() => client.refresh()}
          >
            Refresh
          </Button>
        </div>
        {view.notice && (
          <div ref={feedback} tabIndex={-1}>
            <Message notice={view.notice} />
          </div>
        )}
        <span className="unica-visually-hidden" role="status">
          {secret?.title ??
            (pane.kind === 'missing'
              ? pane.available
                ? 'Your access to that space changed. Select it again or choose another space.'
                : 'You no longer have access to that space. Select another one.'
              : pane.kind === 'manage' && !pane.selected && busy
                ? 'Loading members…'
                : '')}
        </span>
        {secret && <Reveal client={client} secret={secret} />}
        {pane.kind === 'manage' ? (
          <Manage client={client} pane={pane} busy={busy} />
        ) : (
          <fieldset className="stack" disabled={busy} aria-busy={busy}>
            {pane.kind === 'missing' && (
              <div ref={view.notice ? undefined : feedback} tabIndex={-1}>
                <Text>
                  {pane.available
                    ? 'Your access to that space changed. Select it again or choose another space.'
                    : 'You no longer have access to that space. Select another one.'}
                </Text>
              </div>
            )}
            {pane.kind === 'space' && (
              <>
                <dl className="facts">
                  <div>
                    <dt>Space ID</dt>
                    <dd>{pane.space.id}</dd>
                  </div>
                  <div>
                    <dt>Actor ID</dt>
                    <dd>{session.actorId}</dd>
                  </div>
                </dl>
                {view.sites && <Sites panel={view.sites} />}
                <Section
                  title="Personal API tokens"
                  detail={
                    <>
                      Use the API as <bdi>{session.login}</bdi> in{' '}
                      <bdi>{names.get(pane.space.id) ?? spaceLabel(pane.space)}</bdi> only.
                    </>
                  }
                >
                  <Create client={client} kind="token" label="Token" />
                  <Tokens client={client} names={names} tokens={pane.tokens} />
                </Section>
              </>
            )}
            {pane.kind === 'account' && (
              <>
                <Section
                  title="Personal API tokens"
                  detail="Choose a space to create a token for it."
                >
                  <Tokens client={client} names={names} tokens={pane.tokens} />
                </Section>
                <Keys client={client} keys={pane.keys} login={session.login} />
                <Section
                  title="Password"
                  detail="Changing your password signs you out on all devices."
                >
                  <PasswordForm client={client} login={session.login} />
                </Section>
              </>
            )}
          </fieldset>
        )}
      </div>
    </div>
  );
}
