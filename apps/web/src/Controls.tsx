import { field } from './fields.js';
import type { ReactNode } from 'react';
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
  return (
    <form
      method="post"
      className="inline-form"
      onSubmit={(event) => {
        event.preventDefault();
        const name = field(new FormData(event.currentTarget), 'name');
        client.change({ kind, name });
        event.currentTarget.reset();
      }}
    >
      <FormField label={label + ' name'}>
        <Input required name="name" autoComplete="off" />
      </FormField>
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
      <Button size="s" tone="danger" variant="secondary" aria-label={label} onClick={onClick}>
        {action}
      </Button>
    </li>
  );
}

export function When({ at }: { at: string }) {
  return <time dateTime={at}>{new Date(at).toLocaleString()}</time>;
}
