import { field } from './fields.js';
import { useRef, useState, type Ref } from 'react';
import {
  Alert,
  AlertTitle,
  Button,
  Card,
  CardBody,
  CardHeader,
  CardMedia,
  CardSection,
  CardTitle,
  FormField,
  Input,
  Text,
} from '@docouno/unica';
import type { Client, Notice } from './client.js';

const passwordFormat =
  'Use 15–256 Unicode scalar values after NFC normalization (compound characters may count more than once). Spaces are allowed; no line breaks or null characters.';
const newPasswordFormat =
  passwordFormat +
  ' Your password must differ from your login even if you change the capitalization, and cannot repeat one character.';

export function Message({ notice }: { notice: Notice | null }) {
  return (
    notice && (
      <Alert status={notice.tone} role={notice.tone === 'success' ? 'status' : 'alert'}>
        <AlertTitle>{notice.text}</AlertTitle>
      </Alert>
    )
  );
}

export function LoginField({ member = false, initial = '' }) {
  const [invalid, setInvalid] = useState(false);
  const guidance =
    'Use 1–64 ASCII characters: start with A–Z, a–z or 0–9. Periods, underscores and hyphens are allowed after the first character.';
  return (
    <FormField
      label={member ? 'Member login' : 'Login'}
      status={invalid ? 'danger' : undefined}
      message={invalid && guidance}
    >
      <Input
        name="login"
        required
        autoComplete={member ? 'off' : 'username'}
        defaultValue={initial}
        autoCapitalize="none"
        spellCheck={false}
        pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,63}"
        title={guidance}
        onInvalid={() => setInvalid(true)}
        onChange={() => setInvalid(false)}
      />
    </FormField>
  );
}

export function PasswordForm({ client, login }: { client: Client; login?: string }) {
  const [error, setError] = useState<{
    field: 'current' | 'password' | 'confirm';
    text: string;
  } | null>(null);
  const currentInput = useRef<HTMLInputElement>(null);
  const passwordInput = useRef<HTMLInputElement>(null);
  const confirmInput = useRef<HTMLInputElement>(null);
  return (
    <form
      method="post"
      className="stack"
      onSubmit={(event) => {
        event.preventDefault();
        const data = new FormData(event.currentTarget);
        const current = login ? field(data, 'current').normalize('NFC') : '';
        const currentLength = [...current].length;
        const password = field(data, 'password').normalize('NFC');
        const length = [...password].length;
        if (login && (currentLength < 15 || currentLength > 256 || /[\r\n\0]/.test(current))) {
          setError({
            field: 'current',
            text: passwordFormat,
          });
          currentInput.current?.focus();
        } else if (password !== field(data, 'confirm').normalize('NFC')) {
          setError({ field: 'confirm', text: 'The passwords do not match.' });
          confirmInput.current?.focus();
        } else if (
          length < 15 ||
          length > 256 ||
          /[\r\n\0]/.test(password) ||
          new Set([...password]).size === 1 ||
          password.toLowerCase() === login
        ) {
          setError({
            field: 'password',
            text: 'Use 15–256 Unicode scalar values after NFC normalization. Avoid your login and repeated copies of one character.',
          });
          passwordInput.current?.focus();
        } else if (login) {
          setError(null);
          client.changeCookie({
            kind: 'password',
            currentPassword: field(data, 'current'),
            newPassword: password,
          });
        } else {
          setError(null);
          client.accept(password);
        }
      }}
    >
      {login && (
        <>
          <input type="hidden" name="login" autoComplete="username" value={login} />
          <FormField
            label="Current password"
            description={passwordFormat}
            status={error?.field === 'current' ? 'danger' : undefined}
            message={error?.field === 'current' ? error.text : undefined}
          >
            <Input
              ref={currentInput}
              required
              type="password"
              name="current"
              autoComplete="current-password"
              onChange={() => setError(null)}
            />
          </FormField>
        </>
      )}
      <FormField
        label="New password"
        description={newPasswordFormat}
        status={error?.field === 'password' ? 'danger' : undefined}
        message={error?.field === 'password' ? error.text : undefined}
      >
        <Input
          ref={passwordInput}
          required
          type="password"
          name="password"
          autoComplete="new-password"
          onChange={() => setError(null)}
        />
      </FormField>
      <FormField
        label="Confirm new password"
        description="Re-enter your new password."
        status={error?.field === 'confirm' ? 'danger' : undefined}
        message={error?.field === 'confirm' ? error.text : undefined}
      >
        <Input
          ref={confirmInput}
          required
          type="password"
          name="confirm"
          autoComplete="new-password"
          onChange={() => setError(null)}
        />
      </FormField>
      {error && (
        <span className="unica-visually-hidden" role="alert">
          {error.text}
        </span>
      )}
      <Button type="submit" width={login ? 'auto' : 'full'}>
        {login ? 'Change password' : 'Accept invitation'}
      </Button>
    </form>
  );
}

function Valley() {
  return (
    <svg aria-hidden="true" viewBox="0 0 448 104">
      <path fill="#f3f5ff" d="M0 0h448v104H0z" />
      <circle cx="288" cy="50" r="26" fill="#ffb88d" />
      <path fill="#d9dffd" d="M0 0c93 0 138 88 232 69C314 53 375 1 448 8v96H0z" />
      <path fill="#a5aef1" d="M0 14c115 4 136 89 254 62 81-19 99-59 194-54v82H0z" />
      <path fill="#7478da" d="M0 56c115-28 173 81 321 14 49-22 87-33 127-31v65H0z" />
      <path fill="#4939c3" d="M0 63c105-9 162 44 259 32 76-10 110-33 189-30v39H0z" />
      <path fill="#322684" d="M0 77c129-5 172 60 333 20 53-13 81-11 115-9v16H0z" />
    </svg>
  );
}

export function SignIn({
  client,
  login,
  invited,
  notice,
  heading,
}: {
  client: Client;
  login: string;
  invited: boolean;
  notice: Notice | null;
  heading?: Ref<HTMLHeadingElement>;
}) {
  return (
    <Card className="entry" size="l">
      <CardSection placement="flush">
        <CardMedia aspectRatio="448 / 104">
          <Valley />
        </CardMedia>
      </CardSection>
      <CardHeader>
        <CardTitle ref={heading} tabIndex={-1} as="h1" size="heading-l">
          {invited ? 'Join a shared space' : 'Sign in'}
        </CardTitle>
        <Text color="muted" size="body-s">
          {invited
            ? 'Choose a password for your new Hub account.'
            : 'Use your Envalley Hub account.'}
        </Text>
      </CardHeader>
      <CardBody>
        <Message notice={notice} />
        {invited ? (
          <>
            <PasswordForm client={client} />
            <Button variant="ghost" data-back="" onClick={() => client.openInvitation(null)}>
              Back to sign in
            </Button>
          </>
        ) : (
          <form
            method="post"
            className="stack"
            onSubmit={(event) => {
              event.preventDefault();
              const data = new FormData(event.currentTarget);
              client.changeCookie({
                kind: 'login',
                login: field(data, 'login'),
                password: field(data, 'password'),
              });
            }}
          >
            <LoginField initial={login} />
            <FormField label="Password" description={passwordFormat}>
              <Input type="password" name="password" required autoComplete="current-password" />
            </FormField>
            <Button type="submit" width="full" size="l">
              Sign in
            </Button>
          </form>
        )}
      </CardBody>
    </Card>
  );
}
