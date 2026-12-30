import { revealName } from './labels.js';
import {
  check,
  HubError,
  stale,
  type Account,
  type Access,
  type Space,
  type SshKey,
  type Team,
  type Token,
} from './api.js';

export type Selection =
  | { kind: 'space'; id?: string; missing?: boolean }
  | { kind: 'account' }
  | { kind: 'manage'; id?: string };

export type Pane =
  | { kind: 'space'; space: Space; tokens: Token[] }
  | { kind: 'account'; keys: SshKey[]; tokens: Token[] }
  | { kind: 'manage'; teams: Team[]; selected: { team: Team; access: Access } | null }
  | { kind: 'loading' }
  | { kind: 'missing'; available: boolean };

export interface Workspace {
  spaces: Space[];
  pane: Pane;
}

export interface Removal {
  resource: 'tokens' | 'ssh-keys' | 'members' | 'invitations' | 'automations';
  id: string;
}

export type Action =
  | { kind: 'team'; name: string }
  | { kind: 'token'; name: string }
  | { kind: 'automation'; name: string }
  | { kind: 'member'; login: string }
  | { kind: 'invitation'; login: string }
  | { kind: 'key'; publicKey: string }
  | ({ kind: 'remove' } & Removal);

export interface Disclosure {
  title: string;
  value: string;
  expiresAt?: string;
}

export type Outcome =
  | { kind: 'issued'; reveal: (pane: Pane) => Disclosure | null }
  | { kind: 'done'; message: string; teamId?: string };

// A failed refresh must still report the IDs from the list that succeeded.
export class IncompleteAccount extends Error {
  constructor(
    cause: unknown,
    readonly resource: 'tokens' | 'ssh-keys',
    readonly items: { id: string }[],
  ) {
    super('Could not refresh account', { cause });
  }
}

export async function load(api: Account, selection: Selection): Promise<Workspace> {
  const { items: spaces } = await api.read('/spaces', check.spaces);
  switch (selection.kind) {
    case 'account': {
      const settle = <T>(pending: Promise<T>) =>
        pending.then(
          (value) => ({ ok: true as const, value }),
          (reason: unknown) => {
            if (stale(reason)) {
              throw reason;
            }
            return { ok: false as const, reason };
          },
        );
      const [keys, tokens] = await Promise.all([
        settle(api.read('/me/ssh-keys', check.keys)),
        settle(api.read('/me/tokens', check.tokens)),
      ]);
      if (!keys.ok) {
        if (tokens.ok) {
          throw new IncompleteAccount(keys.reason, 'tokens', tokens.value.items);
        }
        throw keys.reason;
      }
      if (!tokens.ok) {
        throw new IncompleteAccount(tokens.reason, 'ssh-keys', keys.value.items);
      }
      return {
        spaces,
        pane: { kind: 'account', keys: keys.value.items, tokens: tokens.value.items },
      };
    }
    case 'manage': {
      const { items: teams } = await api.read('/admin/spaces', check.teams);
      const team = selection.id ? teams.find((item) => item.id === selection.id) : teams[0];
      const selected = team
        ? { team, access: await api.read('/admin/spaces/' + team.id + '/access', check.access) }
        : null;
      return { spaces, pane: { kind: 'manage', teams, selected } };
    }
    case 'space': {
      const id = selection.id ?? spaces.find((item) => item.kind === 'personal')?.id;
      if (selection.missing) {
        return {
          spaces,
          pane: {
            kind: 'missing',
            available: Boolean(id && spaces.some((item) => item.id === id)),
          },
        };
      }
      if (!id || !spaces.some((item) => item.id === id)) {
        return { spaces, pane: { kind: 'missing', available: false } };
      }
      try {
        const space = await api.read('/spaces/' + id, check.space);
        if (space.id !== id) {
          throw new Error('Unexpected space');
        }
        const { items } = await api.read('/me/tokens', check.tokens);
        return {
          spaces,
          pane: { kind: 'space', space, tokens: items.filter((token) => token.spaceId === id) },
        };
      } catch (error) {
        if (error instanceof HubError && error.status === 404) {
          const current = (await api.read('/spaces', check.spaces)).items;
          return {
            spaces: current,
            pane: { kind: 'missing', available: current.some((item) => item.id === id) },
          };
        }
        throw error;
      }
    }
  }
}

function selectedTeam(pane: Pane) {
  if (pane.kind !== 'manage' || !pane.selected) {
    throw new Error('Choose a shared space');
  }
  return pane.selected;
}

function removalPath(pane: Pane, { resource, id }: Removal) {
  const root =
    resource === 'tokens' || resource === 'ssh-keys'
      ? '/me'
      : '/admin/spaces/' + selectedTeam(pane).team.id;
  return root + '/' + resource + '/' + id;
}

// A lost response can establish only whether this exact grant is still listed.
export async function isActive(api: Account, pane: Pane, { resource, id }: Removal) {
  switch (resource) {
    case 'tokens': {
      // The member list can change before we check a lost DELETE. A missing
      // space is not evidence that the exact token has been revoked.
      if (pane.kind === 'missing') {
        return (await api.read('/me/tokens', check.tokens)).items.some((item) => item.id === id);
      }
      return pane.kind === 'account' || pane.kind === 'space'
        ? pane.tokens.some((item) => item.id === id)
        : undefined;
    }
    case 'ssh-keys':
      return pane.kind === 'account' ? pane.keys.some((item) => item.id === id) : undefined;
    case 'members':
      return pane.kind === 'manage'
        ? pane.selected?.access.members.some((item) => item.membershipId === id)
        : undefined;
    case 'invitations':
      return pane.kind === 'manage'
        ? pane.selected?.access.invitations.some((item) => item.id === id)
        : undefined;
    case 'automations':
      return pane.kind === 'manage'
        ? pane.selected?.access.automations.some((item) => item.actorId === id)
        : undefined;
  }
}

export async function perform(api: Account, pane: Pane, action: Action): Promise<Outcome> {
  switch (action.kind) {
    case 'remove':
      await api.revoke(removalPath(pane, action));
      return { kind: 'done', message: 'Access removed.' };
    case 'team': {
      const team = await api.create('/admin/spaces', { name: action.name }, check.team);
      return { kind: 'done', message: 'Shared space created.', teamId: team.id };
    }
    case 'key':
      await api.create('/me/ssh-keys', { publicKey: action.publicKey }, check.key);
      return { kind: 'done', message: 'SSH key registered.' };
    case 'token': {
      if (pane.kind !== 'space') {
        throw new Error('Choose a space');
      }
      const { id: spaceId, membershipId } = pane.space;
      const issued = await api.create(
        '/me/tokens',
        { name: action.name, spaceId, membershipId },
        check.issuedToken,
      );
      return {
        kind: 'issued',
        reveal: (current) => {
          if (
            current.kind !== 'space' ||
            current.space.id !== spaceId ||
            current.space.membershipId !== membershipId ||
            issued.spaceId !== spaceId
          ) {
            return null;
          }
          const match = current.tokens.find(
            (item) => item.id === issued.id && item.spaceId === spaceId,
          );
          return match
            ? {
                title: 'API token for ' + revealName(current.tokens, match),
                value: issued.token,
              }
            : null;
        },
      };
    }
    case 'member':
    case 'invitation':
    case 'automation': {
      const {
        team,
        access: { revision },
      } = selectedTeam(pane);
      const root = '/admin/spaces/' + team.id;
      if (action.kind === 'member') {
        await api.create(root + '/members', { login: action.login, revision }, check.member);
        return { kind: 'done', message: 'Member added.' };
      }
      if (action.kind === 'invitation') {
        const issued = await api.create(
          root + '/invitations',
          { login: action.login, revision },
          check.issuedInvitation,
        );
        return {
          kind: 'issued',
          reveal: (current) => {
            const { team: selected, access } = selectedTeam(current);
            const match = access.invitations.find((item) => item.id === issued.id);
            return selected.id === team.id &&
              match?.login === issued.login &&
              match.expiresAt === issued.expiresAt
              ? {
                  title: 'Invitation for ' + issued.login,
                  value: issued.inviteUrl,
                  expiresAt: issued.expiresAt,
                }
              : null;
          },
        };
      }
      const issued = await api.create(
        root + '/automations',
        { name: action.name, revision },
        check.issuedAutomation,
      );
      return {
        kind: 'issued',
        reveal: (current) => {
          const { team: selected, access } = selectedTeam(current);
          const match =
            selected.id === team.id && issued.spaceId === team.id
              ? access.automations.find(
                  (item) =>
                    item.id === issued.id &&
                    item.actorId === issued.actorId &&
                    item.spaceId === team.id,
                )
              : undefined;
          return match
            ? {
                title:
                  'Automation token for ' +
                  revealName(access.automations, match, (item) => item.actorId),
                value: issued.token,
              }
            : null;
        },
      };
    }
  }
}
