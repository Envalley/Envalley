import { field } from './fields.js';
import { distinctLabels, stripBidi } from './labels.js';
import { Button, Text } from '@docouno/unica';
import type { Access } from './api.js';
import type { Client } from './client.js';
import { Create, Item, Section, When } from './Controls.js';
import { LoginField } from './SignIn.js';
import type { Pane } from './access.js';

function TeamAccess({
  client,
  teamLabel,
  access,
}: {
  client: Client;
  teamLabel: string;
  access: Access;
}) {
  return (
    <>
      <Section
        title="Members"
        detail={
          <>
            Everyone in <bdi>{teamLabel}</bdi> can use its shared resources. Removing someone also
            revokes their tokens for this space.
          </>
        }
      >
        <form
          className="inline-form"
          method="post"
          onSubmit={(event) => {
            event.preventDefault();
            const login = field(new FormData(event.currentTarget), 'login');
            const button = event.nativeEvent.submitter;
            client.change({
              kind:
                button instanceof HTMLButtonElement && button.name === 'invite'
                  ? 'invitation'
                  : 'member',
              login,
            });
            event.currentTarget.reset();
          }}
        >
          <LoginField member />
          <div className="actions">
            <Button type="submit">Add existing</Button>
            <Button type="submit" variant="secondary" name="invite">
              Invite new
            </Button>
          </div>
        </form>
        {access.members.length === 0 && (
          <Text color="muted" size="body-s">
            This space has no members.
          </Text>
        )}
        <ul className="entries">
          {access.members.map(({ membershipId, login }) => (
            <Item
              key={membershipId}
              action="Remove"
              label={'Remove ' + login + ' from ' + teamLabel}
              onClick={() =>
                client.change({ kind: 'remove', resource: 'members', id: membershipId })
              }
            >
              <bdi>{login}</bdi>
              <code>{membershipId}</code>
            </Item>
          ))}
        </ul>
      </Section>
      {access.invitations.length > 0 && (
        <Section
          title="Pending invitations"
          detail="Each link works once for 24 hours. Cancel a lost link before inviting that person again."
        >
          <ul className="entries">
            {access.invitations.map(({ id, login, expiresAt }) => (
              <Item
                key={id}
                action="Cancel"
                label={'Cancel invitation for ' + login}
                onClick={() => client.change({ kind: 'remove', resource: 'invitations', id })}
              >
                <bdi>{login}</bdi>
                <code>{id}</code>
                <Text color="muted" size="body-s">
                  Expires <When at={expiresAt} />
                </Text>
              </Item>
            ))}
          </ul>
        </Section>
      )}
      <Section
        title="Automation"
        detail={
          <>
            Give a service its own API identity in <bdi>{teamLabel}</bdi>. Its access continues if
            you leave.
          </>
        }
      >
        <Create client={client} kind="automation" label="Automation" />
        <ul className="entries">
          {distinctLabels(
            access.automations,
            ({ name }) => 'Revoke automation ' + name + ' in ' + teamLabel,
            ({ actorId }) => actorId,
            ({ name }) => name,
          ).map(({ item: { actorId, name, createdAt }, label }) => (
            <Item
              key={actorId}
              action="Revoke"
              label={label}
              onClick={() =>
                client.change({ kind: 'remove', resource: 'automations', id: actorId })
              }
            >
              <bdi>{stripBidi(name)}</bdi>
              <Text color="muted" size="body-s">
                Created <When at={createdAt} />
              </Text>
              <code>{actorId}</code>
            </Item>
          ))}
        </ul>
      </Section>
    </>
  );
}

export function Manage({
  client,
  pane,
  busy,
}: {
  client: Client;
  pane: Extract<Pane, { kind: 'manage' }>;
  busy: boolean;
}) {
  const choices = distinctLabels(pane.teams, (team) => team.name);
  const selected = choices.find(({ item }) => item.id === pane.selected?.team.id);
  return (
    <>
      <Section title="Shared spaces" detail="You can manage these spaces even without membership.">
        <fieldset className="stack" disabled={busy}>
          <Create client={client} kind="team" label="Space" />
        </fieldset>
        {pane.teams.length > 0 && (
          <nav aria-label="Shared spaces" className="actions">
            {choices.map(({ item: { id }, label }) => (
              <Button
                key={id}
                variant="secondary"
                size="s"
                aria-current={id === pane.selected?.team.id}
                onClick={() => client.navigate({ kind: 'manage', id })}
              >
                <bdi>{label}</bdi>
              </Button>
            ))}
          </nav>
        )}
      </Section>
      {pane.selected ? (
        <fieldset className="stack" disabled={busy} aria-busy={busy}>
          <TeamAccess
            key={pane.selected.team.id}
            client={client}
            teamLabel={selected?.label ?? stripBidi(pane.selected.team.name)}
            access={pane.selected.access}
          />
        </fieldset>
      ) : (
        busy && <Text role="status">Loading members…</Text>
      )}
    </>
  );
}
