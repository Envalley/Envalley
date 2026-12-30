import { useState, type ReactNode } from 'react';
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  FormField,
  Input,
  Text,
} from '@docouno/unica';
import type { Client } from './client.js';
import { check } from './api.js';
import { field } from './fields.js';

export function Section({
  title,
  detail,
  children,
}: {
  title: string;
  detail?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle as="h2" size="heading-m">
          {title}
        </CardTitle>
        {detail && (
          <Text color="muted" size="body-s">
            {detail}
          </Text>
        )}
      </CardHeader>
      <CardBody>{children}</CardBody>
    </Card>
  );
}

export function Create({
  client,
  kind,
  label,
}: {
  client: Client;
  kind: 'team' | 'token' | 'automation';
  label: string;
}) {
  const [invalid, setInvalid] = useState(false);
  const invalidMessage = 'Use 1–80 characters after trimming spaces. Avoid control characters.';
  return (
    <form
      method="post"
      className="inline-form"
      onSubmit={(event) => {
        event.preventDefault();
        const raw = field(new FormData(event.currentTarget), 'name');
        // Keep the first through last non-space code point. The Hub trims
        // Unicode White_Space, which differs from JavaScript's trim().
        const name = raw.match(/\P{White_Space}(?:.*\P{White_Space})?/su)?.[0];
        if (!check.name(name)) {
          setInvalid(true);
          event.currentTarget.querySelector('input')?.focus();
          return;
        }
        client.change({ kind, name });
        event.currentTarget.reset();
      }}
    >
      <FormField
        label={label + ' name'}
        status={invalid ? 'danger' : undefined}
        message={invalid && invalidMessage}
      >
        <Input required name="name" autoComplete="off" onChange={() => setInvalid(false)} />
      </FormField>
      {invalid && (
        <span className="unica-visually-hidden" role="alert">
          {invalidMessage}
        </span>
      )}
      <Button type="submit">Create {label.toLowerCase()}</Button>
    </form>
  );
}

export function Item({
  children,
  label,
  action,
  onClick,
}: {
  children: ReactNode;
  label: string;
  action: string;
  onClick: () => void;
}) {
  return (
    <li>
      <div className="item">{children}</div>
      <Button
        size="s"
        tone="danger"
        variant="secondary"
        data-remove=""
        aria-label={label}
        onClick={onClick}
      >
        {action}
      </Button>
    </li>
  );
}

export function When({ at }: { at: string }) {
  return <time dateTime={at}>{new Date(at).toLocaleString()}</time>;
}
