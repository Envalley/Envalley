import {
  memo,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useSyncExternalStore,
} from 'react';
import { Badge, Button, CopyButton, Radio, RadioGroup, Text, Title } from '@docouno/unica';
import { Section, When } from './Controls.js';
import { distinctLabels } from './labels.js';
import type { Blocker, SiteList, Validation } from './siteContract.js';
import { stateOf, type SitePanel, type TimedSite } from './sitePanel.js';

const reasons: Record<Blocker, string> = {
  pending: 'Waiting for the first observation. Check again shortly.',
  offline:
    'The Hub lost contact. Wait for reconnection or choose another site. Resources may still be running.',
  unverified:
    'The Hub could not verify this Engine. Ask the operator to check the connection and identity.',
  stale: 'The observation is too old. Wait for fresh data or choose another site.',
  requirementsUnknown: 'Required information is missing. Ask the operator to check the Engine.',
  platformUnsupported: 'Choose a Linux amd64 site.',
  cpuLimitUnsupported: 'Choose a site with CPU period and quota support.',
  memoryLimitUnsupported: 'Choose a site with memory limit support.',
  cpuExceedsTotal: 'The CPU limit exceeds total capacity. Reduce it or choose another site.',
  memoryExceedsTotal: 'The memory limit exceeds total capacity. Reduce it or choose another site.',
  guestRouteMissing:
    'No guest route is declared. Ask the operator about routing or choose another site.',
};

function Blockers({ items }: { items: Blocker[] }) {
  return (
    <ul className="blockers">
      {items.map((reason) => (
        <li key={reason}>{reasons[reason]}</li>
      ))}
    </ul>
  );
}

const flag = (value: boolean | null) => (value === null ? 'Unknown' : value ? 'Yes' : 'No');
const age = (ms: number) => Math.floor(ms / 1000) + ' s ago';
const decimal = (n: number) => (n > 0 && n < 0.01 ? '<0.01' : String(Number(n.toFixed(2))));

function memorySize(bytes: number) {
  const mib = bytes / 1_048_576;
  const rounded = Number(mib.toFixed(2));
  return (rounded > mib && Number.isInteger(rounded) ? '<' + rounded : decimal(mib)) + ' MiB';
}

export function GpuReadings({
  present,
  assignable,
}: {
  present: boolean | null;
  assignable: number | null;
}) {
  return (
    <>
      <div>
        <dt>Host GPU present</dt>
        <dd>{flag(present)}</dd>
      </div>
      <div>
        <dt>Assignable GPUs</dt>
        <dd>{assignable ?? 'Unknown'}</dd>
      </div>
    </>
  );
}

const SiteDetails = memo(function SiteDetails({
  snapshot,
  lastAttemptAt,
}: {
  snapshot: NonNullable<TimedSite['snapshot']>;
  lastAttemptAt: string | null;
}) {
  const { capabilities: c, readings } = snapshot;
  const memory = readings.memoryTotal.value;
  const { containerCpu } = readings;
  return (
    <details>
      <summary>Capabilities and measurements</summary>
      <div className="site-details">
        <p>
          Engine · {c.os ?? 'Unknown OS'} / {c.architecture ?? 'Unknown architecture'}. CPU period
          support · {flag(c.cpuPeriod)}. CPU quota · {flag(c.cpuQuota)}. Memory limits ·{' '}
          {flag(c.memoryLimit)}.{memory !== null && <> Total memory · {memory} bytes.</>}
        </p>
        <p>
          Host · Free CPU, CPU load and free memory are unknown. Storage · Free disk space is
          unknown.
        </p>
        <p>Operator · Guest route declared · {flag(c.guestRouteProvided)}.</p>
        <p>
          Docker info received <When at={snapshot.receivedAt} />.
        </p>
        {containerCpu.value !== null && (
          <p>
            Docker stats measured <When at={containerCpu.measuredAt} />, received{' '}
            <When at={containerCpu.receivedAt} />. Interval · {containerCpu.intervalMs} ms.
          </p>
        )}
        {lastAttemptAt && (
          <p>
            Last attempt · <When at={lastAttemptAt} />.
          </p>
        )}
      </div>
    </details>
  );
});

function Measurements({ site }: { site: TimedSite }) {
  const snapshot = site.snapshot;
  if (!snapshot) {
    return (
      <Text color="muted" size="body-s">
        No verified measurements in this run.
      </Text>
    );
  }
  const { readings } = snapshot;
  const { cpuTotal, memoryTotal, containerCpu } = readings;
  const { elapsed } = site;
  const memory = memoryTotal.value;
  return (
    <>
      <Text color="muted" size="body-s">
        {stateOf(site) !== 'online' && 'Last known · '}
        Docker info received {age(snapshot.ageMs + elapsed)} · Snapshot {snapshot.sequence}
      </Text>
      <dl className="site-totals">
        <div>
          <dt>Logical CPUs</dt>
          <dd>{cpuTotal.value ?? 'Unknown'}</dd>
        </div>
        <div>
          <dt>Memory total</dt>
          <dd>{memory === null ? 'Unknown' : memorySize(memory)}</dd>
        </div>
        <GpuReadings
          present={readings.gpuPresent.value}
          assignable={readings.gpuAssignable.value}
        />
      </dl>
      <Text size="body-s">
        Container CPU ·{' '}
        {containerCpu.value === null ? (
          'Unknown'
        ) : (
          <>
            <strong>{decimal(containerCpu.value)}%</strong> over{' '}
            {containerCpu.intervalMs < 1000
              ? decimal(containerCpu.intervalMs) + ' ms'
              : decimal(containerCpu.intervalMs / 1000) + ' s'}
            {' · '}Docker stats received {age(containerCpu.ageMs + elapsed)}
          </>
        )}
      </Text>
      <SiteDetails snapshot={snapshot} lastAttemptAt={site.lastAttemptAt} />
    </>
  );
}

function SiteCard({ site, label }: { site: TimedSite; label: string }) {
  const statusId = useId();
  const state = stateOf(site);
  const blockers: Blocker[] = state === 'online' ? site.blockers : [state];
  return (
    <div className="site-card">
      <div className="heading">
        <Radio value={site.id} aria-describedby={statusId} label={<bdi>{label}</bdi>} />
        <Badge
          id={statusId}
          dot
          status={state === 'online' ? 'success' : state === 'pending' ? 'neutral' : 'warning'}
        >
          {state.slice(0, 1).toUpperCase() + state.slice(1)}
        </Badge>
      </div>
      <div className="actions site-id">
        <code>{site.id}</code>
        <CopyButton compact text={site.id} label={'Copy site ID for ' + label} />
      </div>
      <Measurements site={site} />
      {blockers.length > 0 && (
        <div>
          {state === 'online' && <strong>Default settings blocked</strong>}
          <Blockers items={blockers} />
        </div>
      )}
    </div>
  );
}

const Release = memo(function Release({ release }: { release: SiteList['release'] }) {
  return (
    <div className="site-release">
      <div className="actions">
        <Title as="h3" size="heading-s">
          {release.name}
        </Title>
        <Badge>
          {release.os} / {release.architecture}
        </Badge>
      </div>
      <code>{release.releaseId}</code>
      <details>
        <summary>Image, limits, storage and access</summary>
        <div className="site-details">
          <p>Recipe · {release.recipe}</p>
          <code>{release.image}</code>
          <p>
            CPU and memory are upper limits. The Engine must support CPU period, CPU quota and
            memory limits. No GPU or privileged mode is required.
          </p>
          <p>
            Network · {release.network}. Storage · A new named volume at {release.storage.mount}. No
            data is guaranteed to survive a rebuild.
          </p>
          <p>
            Guest access requires a declared route, a prepared guest, a verified run, a trusted host
            key and a ready service. The guest user is {release.access.user}. Files are limited to{' '}
            {release.access.fileRoots.join(', ')}. SSH also requires your registered key.
          </p>
          <p>
            Only validation is available. Create, start, stop, restart, rebuild and delete are
            unavailable. The web terminal, SSH and files require a guest.
          </p>
        </div>
      </details>
    </div>
  );
});

const Result = memo(function Result({ result }: { result: Validation }) {
  const { effective, sequence, compatible, checkedAt } = result;
  return (
    <div className={compatible ? 'result compatible' : 'result blocked'}>
      <strong>
        {compatible ? 'Compatible' : 'Incompatible'} · {effective.cpu} CPU · {effective.memoryMiB}{' '}
        MiB
      </strong>
      <p>
        Checked <When at={checkedAt} /> · Observation {sequence}
      </p>
      {compatible ? (
        <p>No capacity is reserved. Guest access and available resources are unconfirmed.</p>
      ) : (
        <Blockers items={result.blockers} />
      )}
    </div>
  );
});

function Setting<T extends number | string>({
  label,
  values,
  value,
  update,
}: {
  label: string;
  values: T[];
  value: T;
  update: (value: T) => void;
}) {
  return (
    <div>
      <Text size="body-s" weight="medium">
        {label}
      </Text>
      <RadioGroup
        orientation="horizontal"
        size="s"
        aria-label={label}
        value={String(value)}
        onValueChange={(raw) => {
          const next = values.find((n) => String(n) === raw);
          if (next !== undefined) {
            update(next);
          }
        }}
      >
        {values.map((choice) => (
          <Radio
            key={choice}
            value={String(choice)}
            label={
              typeof choice === 'number'
                ? String(choice)
                : choice.slice(0, 1).toUpperCase() + choice.slice(1)
            }
          />
        ))}
      </RadioGroup>
    </div>
  );
}

export function Sites({ panel }: { panel: SitePanel }) {
  const view = useSyncExternalStore(panel.subscribe, panel.snapshot);
  useEffect(() => panel.open(), [panel]);
  const section = useRef<HTMLDivElement>(null);
  const retry = useRef<HTMLButtonElement>(null);
  const focused = useRef(false);
  useLayoutEffect(() => {
    if (!focused.current) {
      return;
    }
    const active = document.activeElement;
    if (
      view.kind === 'failed' &&
      retry.current &&
      (!active || active === document.body || active === section.current)
    ) {
      retry.current.focus();
    } else if (!active || active === document.body) {
      section.current?.focus();
    }
  }, [view]);
  const draft = view.kind === 'ready' ? view.draft : null;
  const parameters = draft?.parameters;
  const sourceItems = view.kind === 'ready' ? view.sourceItems : null;
  const labels = useMemo(
    () =>
      sourceItems
        ? new Map(
            distinctLabels(sourceItems, (site) => site.name).map(({ item, label }) => [
              item.id,
              label,
            ]),
          )
        : null,
    [sourceItems],
  );
  const rows =
    view.kind === 'ready' && labels
      ? view.items.map((item) => ({ item, label: labels.get(item.id) ?? item.name }))
      : [];
  return (
    <div
      ref={section}
      tabIndex={-1}
      className="sites"
      onFocusCapture={() => {
        focused.current = true;
      }}
      onBlurCapture={(event) => {
        if (
          !(event.relatedTarget instanceof Node) ||
          !section.current?.contains(event.relatedTarget)
        ) {
          focused.current = false;
        }
      }}
    >
      <Section
        title="Sites"
        detail={
          rows.length > 0 &&
          'Choose a site to check a Linux workspace. Capacity is shared. 100% container CPU means one fully used logical CPU.'
        }
      >
        {view.kind === 'loading' && <Text role="status">Loading sites…</Text>}
        {view.kind === 'failed' && (
          <div className="heading">
            <Text role="alert">
              Could not verify access to sites. Check your connection and try again.
            </Text>
            <Button
              ref={retry}
              size="s"
              variant="secondary"
              onClick={() => {
                section.current?.focus();
                panel.retry();
              }}
            >
              Retry
            </Button>
          </div>
        )}
        {view.kind === 'ready' &&
          (rows.length === 0 ? (
            <Text size="body-s" color="muted">
              No sites registered in this space. Ask the Hub operator to connect a Docker Engine.
            </Text>
          ) : (
            <div className="stack">
              <RadioGroup
                className="site-options"
                aria-label="Choose a site"
                name="site"
                value={draft?.siteId ?? null}
                onValueChange={(id) => panel.choose(id)}
              >
                {rows.map(({ item, label }) => (
                  <SiteCard key={item.id} site={item} label={label} />
                ))}
              </RadioGroup>
              <Release release={view.release} />
              {draft && parameters && (
                <>
                  <div className="site-target">
                    <strong>
                      Selected site ·{' '}
                      <bdi>{rows.find(({ item }) => item.id === draft.siteId)?.label}</bdi>
                    </strong>
                    <code>{draft.siteId}</code>
                  </div>
                  <div className="site-settings">
                    <Setting
                      label="Preset"
                      value={draft.presetId ?? 'defaults'}
                      values={['defaults', view.preset.id]}
                      update={(value) => panel.usePreset(value === view.preset.id)}
                    />
                    <Setting
                      label="CPU limit"
                      values={view.release.parameters.cpu.allowed}
                      value={parameters.cpu}
                      update={(cpu) => panel.setLimits({ ...parameters, cpu })}
                    />
                    <Setting
                      label="Memory limit (MiB)"
                      values={view.release.parameters.memoryMiB.allowed}
                      value={parameters.memoryMiB}
                      update={(memoryMiB) => panel.setLimits({ ...parameters, memoryMiB })}
                    />
                  </div>
                  <div className="actions">
                    <Button type="button" loading={view.checking} onClick={() => panel.check()}>
                      Check selection
                    </Button>
                    <Text size="body-s" color="muted">
                      This check creates nothing and reserves no capacity.
                    </Text>
                  </div>
                </>
              )}
              <div className="selection-status" role="status" aria-atomic="true">
                {view.checking ? (
                  'Checking selection…'
                ) : view.result ? (
                  <Result result={view.result} />
                ) : (
                  view.message
                )}
              </div>
            </div>
          ))}
      </Section>
    </div>
  );
}
