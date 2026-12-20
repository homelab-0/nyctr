import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthProvider, useAuth } from '../auth';
import { setCsrfToken } from '../api';
import { scheduleFixture, scheduleOff } from '../test/schedule';
import type {
  CollectionSchedule,
  Catalog,
  Integration,
  IntegrationDiagnosticsReport,
  Mode,
  Role,
  Rules,
  User,
} from '../types';
import Integrations from './Integrations';
import { writeLine } from '../App';

const originalShowModal = Object.getOwnPropertyDescriptor(HTMLDialogElement.prototype, 'showModal');
const originalClose = Object.getOwnPropertyDescriptor(HTMLDialogElement.prototype, 'close');

/** Supplies only native dialog open state missing from jsdom; browser focus behavior stays unmocked in QA. */
function showModal(this: HTMLDialogElement) {
  this.setAttribute('open', '');
}

/** Mirrors dialog closure so the real modal component can clean up between test cases. */
function closeDialog(this: HTMLDialogElement) {
  this.removeAttribute('open');
}

/** Installs the minimal platform shim without replacing application modal or diagnostic logic. */
beforeAll(() => {
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', {
    configurable: true,
    value: showModal,
  });
  Object.defineProperty(HTMLDialogElement.prototype, 'close', {
    configurable: true,
    value: closeDialog,
  });
});

/** Restores any native implementations to keep the shim local to this suite. */
afterAll(() => {
  if (originalShowModal)
    Object.defineProperty(HTMLDialogElement.prototype, 'showModal', originalShowModal);
  else Reflect.deleteProperty(HTMLDialogElement.prototype, 'showModal');
  if (originalClose) Object.defineProperty(HTMLDialogElement.prototype, 'close', originalClose);
  else Reflect.deleteProperty(HTMLDialogElement.prototype, 'close');
});

const connection: Integration = {
  id: 'test-nextdns',
  provider: 'nextdns',
  name: 'Test DNS connection',
  status: 'configured',
  last_sync: null,
  last_error: null,
  config: { profile_id: 'abc123' },
  secret_ref: 'NYCTR_CONNECTOR_SECRET_TEST_DNS',
  capabilities: ['profile_configuration', 'blocked_queries'],
  provider_name: 'NextDNS',
  provides: ['dns.blocks', 'dns.exceptions'],
};

/** A fabricated catalog: one DNS integration that can open addresses and one that only reads. */
const catalog: Catalog = {
  capabilities: [
    { id: 'dns.blocks', name: 'Blocked lookups', changes_provider: false },
    { id: 'dns.exceptions', name: 'Open a blocked address for a while', changes_provider: true },
    { id: 'guest.passes', name: 'Guest passes', changes_provider: true },
  ],
  providers: [
    {
      id: 'nextdns',
      name: 'NextDNS',
      summary: 'One DNS profile.',
      letter: 'N',
      tone: 'teal',
      status: 'stable',
      secret_hint: 'An API key.',
      fields: [
        {
          key: 'profile_id',
          label: 'Profile',
          hint: 'Six characters.',
          placeholder: 'abc123',
          kind: 'text',
          required: true,
        },
      ],
      provides: [
        { id: 'dns.blocks', name: 'Blocked lookups', changes_provider: false },
        {
          id: 'dns.exceptions',
          name: 'Open a blocked address for a while',
          changes_provider: true,
        },
      ],
      reads: [{ id: 'profile:read', label: 'DNS profile configuration' }],
      changes: ['Open a blocked address for a while'],
      write_mode: 'disabled',
    },
    {
      id: 'acme_resolver',
      name: 'Acme Resolver',
      summary: 'A made-up resolver that only reports blocks.',
      letter: 'A',
      tone: 'rose',
      status: 'experimental',
      secret_hint: 'A password.',
      fields: [
        {
          key: 'base_url',
          label: 'Address',
          hint: 'Over HTTPS.',
          placeholder: 'https://resolver.example',
          kind: 'url',
          required: true,
        },
        {
          key: 'lookback_hours',
          label: 'Hours to read',
          hint: 'Between 1 and 72.',
          placeholder: '24',
          kind: 'number',
          required: false,
        },
      ],
      provides: [{ id: 'dns.blocks', name: 'Blocked lookups', changes_provider: false }],
      reads: [{ id: 'blocked_dns_logs:read', label: 'Recent blocked DNS queries' }],
      changes: [],
      write_mode: 'none',
    },
  ],
};

const partialReport: IntegrationDiagnosticsReport = {
  integration_id: connection.id,
  provider: connection.provider,
  checked_at: '2026-01-01T12:00:00Z',
  duration_ms: 450,
  outcome: 'partial',
  summary: 'Profile configuration was read; query evidence could not be verified.',
  read_only: true,
  checks: [
    {
      id: 'configuration',
      label: 'Configuration',
      status: 'passed',
      category: 'configuration',
      summary: 'Saved configuration is valid.',
      guidance: null,
    },
    {
      id: 'secret',
      label: 'Credential reference',
      status: 'passed',
      category: 'secret',
      summary: 'A configured server credential is available.',
      guidance: null,
    },
    {
      id: 'connectivity',
      label: 'Connectivity',
      status: 'passed',
      category: 'transport',
      summary: 'The provider API responded.',
      guidance: null,
    },
    {
      id: 'tls',
      label: 'TLS verification',
      status: 'passed',
      category: 'tls',
      summary: 'The provider certificate was verified.',
      guidance: null,
    },
    {
      id: 'authentication',
      label: 'Provider authentication',
      status: 'passed',
      category: 'authentication',
      summary: 'The credential was accepted for the supported read.',
      guidance: null,
    },
    {
      id: 'provider_contract',
      label: 'Provider response format',
      status: 'unknown',
      category: 'provider_contract',
      summary: 'Query response coverage was not verified.',
      guidance: 'Review the logging configuration and required provider permissions.',
    },
  ],
  capabilities: [
    {
      id: 'profile_configuration',
      label: 'Profile configuration',
      implementation: 'implemented',
      verification: 'verified',
      summary: 'The saved profile configuration was read.',
    },
    {
      id: 'blocked_queries',
      label: 'Blocked query observations',
      implementation: 'implemented',
      verification: 'unavailable',
      summary: 'Query logging is disabled for this profile.',
    },
    {
      id: 'identity',
      label: 'User attribution',
      implementation: 'not_implemented',
      verification: 'unknown',
      summary: 'A shared upstream profile does not identify a person.',
    },
  ],
  evidence_gaps: [
    {
      id: 'logs',
      title: 'Query logs unavailable',
      summary: 'No DNS block visibility was established by this run.',
    },
    {
      id: 'identity',
      title: 'Device-to-user identity is unverified',
      summary:
        'Do not assign upstream DNS observations to a person without reliable device evidence.',
    },
  ],
  snapshot_counts: { resources: 1, relationships: 0, observations: 0 },
};

/** Models the app's session boundary so a real API 401 removes the integration view. */
function SessionGate({ sources }: { sources?: Rules['sources'] }) {
  const { user, loading, error } = useAuth();
  if (loading) return <p>Loading session</p>;
  if (!user)
    return (
      <>
        <p>Signed out</p>
        {error && <p role="alert">{error}</p>}
      </>
    );
  return <Integrations sources={sources} />;
}

/** Creates synthetic transport responses while preserving production API and auth behavior. */
function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

/** Holds a response open to verify pending, cancellation, and stale-result behavior deterministically. */
function deferredResponse() {
  let resolve!: (response: Response) => void;
  const promise = new Promise<Response>((complete) => {
    resolve = complete;
  });
  return { promise, resolve };
}

/**
 * Renders a real authenticated integrations view with fabricated provider diagnostics.
 * No provider traffic is sent; only fetch is replaced, leaving CSRF and expiry intact.
 */
async function openIntegrations({
  mode = 'live',
  role = 'admin',
  diagnose = async () => jsonResponse(partialReport),
  source = connection,
  partial,
  schedule = scheduleFixture(),
  save = async () => jsonResponse(source),
  others = [],
  removal = async (method: string) => jsonResponse(method === 'GET' ? plan : {}),
  catalogue = async () => jsonResponse(catalog),
  collect,
  sources,
}: {
  mode?: Mode;
  role?: Role;
  diagnose?: () => Promise<Response>;
  source?: Integration;
  partial?: boolean;
  schedule?: CollectionSchedule;
  save?: (path: string) => Promise<Response>;
  others?: Integration[];
  removal?: (method: string) => Promise<Response>;
  catalogue?: () => Promise<Response>;
  collect?: () => Promise<Response>;
  sources?: Rules['sources'];
} = {}) {
  const user: User = {
    id: 'test-user',
    email: 'test@example.test',
    name: 'Test user',
    role,
    mode,
    csrf_token: 'fabricated-diagnostics-csrf',
  };
  const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input, options) => {
    const path = String(input);
    if (path === '/api/auth/me') return jsonResponse(user);
    if (path === '/api/integrations') return jsonResponse([source, ...others]);
    if (path === '/api/integrations/catalog') return catalogue();
    if (path === '/api/collection') return jsonResponse(schedule);
    if (path === `/api/integrations/${connection.id}/diagnostics`) return diagnose();
    if (path.startsWith('/api/integrations/') && options?.method === 'PUT') return save(path);
    if (path === `/api/integrations/${source.id}/removal`) return removal('GET');
    if (path === `/api/integrations/${source.id}` && options?.method === 'DELETE') {
      return removal('DELETE');
    }
    if (path === `/api/integrations/${connection.id}/sync`) {
      if (collect) return collect();
      return jsonResponse({ ok: true, resource_count: 1, observation_count: 0, partial });
    }
    throw new Error(`Unexpected synthetic request: ${options?.method || 'GET'} ${path}`);
  });
  vi.stubGlobal('fetch', fetchMock);
  render(
    <AuthProvider>
      <SessionGate sources={sources} />
    </AuthProvider>,
  );
  await screen.findByRole('heading', { name: connection.name });
  return { fetchMock, interaction: userEvent.setup(), user };
}

/** Removes session state and mounted dialogs between authorization and transport scenarios. */
afterEach(() => {
  cleanup();
  setCsrfToken('');
});

beforeEach(() => {
  setCsrfToken('');
  window.location.hash = '/integrations';
});

/** Covers diagnostic authorization, evidence limits, and the separation from snapshot collection. */
describe('integration connection diagnostics', () => {
  /** Partial reads must retain unknown/disabled coverage and expose no raw diagnostic payloads. */
  it('shows partial coverage, guidance, and identity gaps without importing a snapshot', async () => {
    const response = deferredResponse();
    const { fetchMock, interaction, user } = await openIntegrations({
      diagnose: () => response.promise,
    });
    await interaction.click(screen.getByRole('button', { name: 'Run diagnostics' }));
    const dialog = await screen.findByRole('dialog', { name: 'Connection diagnostics' });
    expect(within(dialog).getByText('Checking connection…')).toBeDefined();
    expect(within(dialog).getByRole('button', { name: 'Checking…' })).toHaveProperty(
      'disabled',
      true,
    );

    response.resolve(
      jsonResponse({
        ...partialReport,
        credential: 'must-not-render-secret',
        raw_logs: ['private-browsing.example.test'],
      }),
    );
    await within(dialog).findByRole('heading', { name: 'Partial verification' });
    expect(
      within(dialog).getByText(
        'Review the logging configuration and required provider permissions.',
      ),
    ).toBeDefined();
    expect(within(dialog).getByRole('columnheader', { name: 'Adapter support' })).toBeDefined();
    expect(within(dialog).getByRole('columnheader', { name: 'This check' })).toBeDefined();
    const blockedRow = within(dialog).getByRole('row', { name: /Blocked query observations/ });
    expect(within(blockedRow).getByText('Implemented')).toBeDefined();
    expect(within(blockedRow).getByText('Unavailable')).toBeDefined();
    expect(
      within(blockedRow).getByText('Query logging is disabled for this profile.'),
    ).toBeDefined();
    const identityRow = within(dialog).getByRole('row', { name: /User attribution/ });
    expect(within(identityRow).getByText('Not implemented')).toBeDefined();
    expect(within(identityRow).getByText('Unknown')).toBeDefined();
    expect(within(dialog).getByText('Device-to-user identity is unverified')).toBeDefined();
    expect(within(dialog).getByText('No snapshot was imported into your workspace.')).toBeDefined();
    expect(within(dialog).getByText(/does not establish network safety/)).toBeDefined();
    expect(screen.queryByText('must-not-render-secret')).toBeNull();
    expect(screen.queryByText('private-browsing.example.test')).toBeNull();
    const posts = fetchMock.mock.calls.filter(([, options]) => options?.method === 'POST');
    expect(posts).toHaveLength(1);
    expect(posts[0][0]).toBe(`/api/integrations/${connection.id}/diagnostics`);
    expect(posts[0][1]?.credentials).toBe('same-origin');
    expect(posts[0][1]?.body).toBeUndefined();
    expect(new Headers(posts[0][1]?.headers).get('X-CSRF-Token')).toBe(user.csrf_token);
  });

  /** Read verification cannot erase the provider's independent log/identity coverage limitations. */
  it('keeps evidence gaps visible when supported reads are verified', async () => {
    const { interaction } = await openIntegrations({
      diagnose: async () =>
        jsonResponse({
          ...partialReport,
          outcome: 'verified',
          summary: 'The supported bounded reads completed.',
          checks: partialReport.checks.map((check) => ({
            ...check,
            status: 'passed',
            guidance: null,
          })),
          capabilities: partialReport.capabilities.map((capability) =>
            capability.id === 'blocked_queries'
              ? {
                  ...capability,
                  verification: 'verified',
                  summary: 'The query endpoint was read; no blocked queries were returned.',
                }
              : capability,
          ),
          evidence_gaps: [
            {
              id: 'firewall_events',
              title: 'Firewall events are not collected',
              summary: 'No firewall block visibility was established by this run.',
            },
            partialReport.evidence_gaps[1],
          ],
        }),
    });
    await interaction.click(screen.getByRole('button', { name: 'Run diagnostics' }));
    await screen.findByRole('heading', { name: 'Supported reads verified' });
    expect(screen.getByRole('heading', { name: 'Remaining evidence gaps' })).toBeDefined();
    expect(
      screen.getByText('No firewall block visibility was established by this run.'),
    ).toBeDefined();
    expect(screen.queryByText(/^Healthy$|^Safe$/i)).toBeNull();
  });

  /** Diagnosed provider failures use a completed report, not a fabricated success or transport error. */
  it('shows failed and unavailable checks with their remediation guidance', async () => {
    const { interaction } = await openIntegrations({
      diagnose: async () =>
        jsonResponse({
          ...partialReport,
          outcome: 'failed',
          summary: 'The credential could not be used for a supported read.',
          checks: [
            {
              ...partialReport.checks[4],
              status: 'failed',
              summary: 'The provider rejected authentication.',
              guidance:
                'Replace the server credential with one permitted to read the configured source.',
            },
            {
              ...partialReport.checks[5],
              status: 'unavailable',
              summary: 'Response format was not checked after authentication failed.',
              guidance: null,
            },
          ],
          capabilities: partialReport.capabilities.map((capability) => ({
            ...capability,
            verification: 'unknown',
          })),
          snapshot_counts: null,
        }),
    });
    await interaction.click(screen.getByRole('button', { name: 'Run diagnostics' }));
    await screen.findByRole('heading', { name: 'Checks need attention' });
    expect(screen.getByText('The provider rejected authentication.')).toBeDefined();
    expect(
      screen.getByText(
        'Replace the server credential with one permitted to read the configured source.',
      ),
    ).toBeDefined();
    expect(
      screen.getByText('Response format was not checked after authentication failed.'),
    ).toBeDefined();
    expect(screen.queryByText('Records examined')).toBeNull();
  });

  /** Rejected diagnostics must stay errors and cannot reuse an older successful result. */
  it.each([403, 404, 409, 500])(
    'reports HTTP %s without inventing a diagnostic outcome',
    async (status) => {
      const { interaction } = await openIntegrations({
        diagnose: async () =>
          jsonResponse({ detail: `Diagnostic request rejected (${status}).` }, status),
      });
      await interaction.click(screen.getByRole('button', { name: 'Run diagnostics' }));
      expect((await screen.findByRole('alert')).textContent).toContain(
        `Diagnostic request rejected (${status}).`,
      );
      expect(screen.queryByRole('heading', { name: 'Capability coverage' })).toBeNull();
      expect(screen.getByRole('button', { name: 'Run again' })).toHaveProperty('disabled', false);
      expect(screen.queryByText('Signed out')).toBeNull();
    },
  );

  /** HTTP success cannot make an incomplete or incorrectly scoped body safe for the report renderer. */
  it.each([
    ['null body', null],
    ['empty object', {}],
    ['missing checks', { ...partialReport, checks: null }],
    ['wrong connection', { ...partialReport, integration_id: 'another-connection' }],
    ['wrong provider', { ...partialReport, provider: 'unifi_network' }],
    ['write-capable result', { ...partialReport, read_only: false }],
    ['oversized text', { ...partialReport, summary: 'x'.repeat(4001) }],
    [
      'oversized section',
      {
        ...partialReport,
        checks: Array.from({ length: 33 }, (_, id) => ({
          ...partialReport.checks[0],
          id: `check-${id}`,
        })),
      },
    ],
  ])('rejects a malformed HTTP 200 report: %s', async (_label, body) => {
    const { interaction } = await openIntegrations({ diagnose: async () => jsonResponse(body) });
    await interaction.click(screen.getByRole('button', { name: 'Run diagnostics' }));
    expect((await screen.findByRole('alert')).textContent).toContain(
      'Nyctr returned an invalid diagnostic report.',
    );
    expect(screen.getByRole('dialog', { name: 'Connection diagnostics' })).toBeDefined();
    expect(screen.queryByRole('heading', { name: 'Capability coverage' })).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Partial verification' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Run again' })).toHaveProperty('disabled', false);
  });

  /** Protected API expiry must remove the report and invalidate the real shared session. */
  it('signs out on HTTP 401 instead of leaving diagnostic evidence in the view', async () => {
    const { interaction } = await openIntegrations({
      diagnose: async () => jsonResponse({ detail: 'Session expired' }, 401),
    });
    await interaction.click(screen.getByRole('button', { name: 'Run diagnostics' }));
    await screen.findByText('Signed out');
    expect(screen.getByRole('alert').textContent).toContain(
      'Your session expired. Sign in to continue.',
    );
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  /** A failed rerun must clear the previous report immediately, including verified capability badges. */
  it('clears stale results while rerunning and preserves a real network failure', async () => {
    const retry = deferredResponse();
    const diagnose = vi
      .fn<() => Promise<Response>>()
      .mockResolvedValueOnce(jsonResponse(partialReport))
      .mockImplementationOnce(() => retry.promise)
      .mockRejectedValueOnce(new TypeError('Network connection failed'));
    const { interaction } = await openIntegrations({ diagnose });
    await interaction.click(screen.getByRole('button', { name: 'Run diagnostics' }));
    await screen.findByRole('heading', { name: 'Partial verification' });
    await interaction.click(screen.getByRole('button', { name: 'Run again' }));
    expect(screen.getByText('Checking connection…')).toBeDefined();
    expect(screen.queryByRole('heading', { name: 'Partial verification' })).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Capability coverage' })).toBeNull();
    retry.resolve(jsonResponse({ detail: 'The source is busy. Try again shortly.' }, 409));
    await screen.findByRole('alert');
    await interaction.click(screen.getByRole('button', { name: 'Run again' }));
    await waitFor(() =>
      expect(screen.getByRole('alert').textContent).toContain('Network connection failed'),
    );
    expect(screen.queryByRole('heading', { name: 'Capability coverage' })).toBeNull();
  });

  /** Even a transport that ignores cancellation cannot reopen a closed report with stale evidence. */
  it('aborts a closed report and ignores its late response', async () => {
    const response = deferredResponse();
    const { fetchMock, interaction } = await openIntegrations({ diagnose: () => response.promise });
    await interaction.click(screen.getByRole('button', { name: 'Run diagnostics' }));
    await interaction.click(screen.getByRole('button', { name: 'Close report' }));
    const request = fetchMock.mock.calls.find(([path]) => String(path).endsWith('/diagnostics'))!;
    expect(request[1]?.signal?.aborted).toBe(true);
    await act(async () => response.resolve(jsonResponse(partialReport)));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Partial verification' })).toBeNull();
  });

  /** Demonstration accounts must not be able to trigger real saved-source checks. */
  it('disables diagnostics in demo mode and explains why', async () => {
    const { fetchMock, interaction } = await openIntegrations({ mode: 'demo' });
    const button = screen.getByRole('button', { name: 'Run diagnostics' });
    expect(button).toHaveProperty('disabled', true);
    expect(
      screen.getByText(/Live connection diagnostics and collection are disabled/),
    ).toBeDefined();
    await interaction.click(button);
    expect(fetchMock.mock.calls.some(([path]) => String(path).endsWith('/diagnostics'))).toBe(
      false,
    );
  });

  /** An accidentally mounted admin view still exposes no diagnostic action to a member. */
  it('hides diagnostics from members', async () => {
    const { fetchMock } = await openIntegrations({ role: 'member' });
    expect(screen.queryByRole('button', { name: 'Run diagnostics' })).toBeNull();
    expect(fetchMock.mock.calls.some(([path]) => String(path).endsWith('/diagnostics'))).toBe(
      false,
    );
  });

  /** Collection remains an independent POST; diagnostics never silently replaces or invokes it. */
  it('retains the separate Collect snapshot action', async () => {
    const { fetchMock, interaction } = await openIntegrations();
    await interaction.click(screen.getByRole('button', { name: 'Collect snapshot' }));
    await screen.findByText('Snapshot collected: 1 resources and 0 observations.');
    const posts = fetchMock.mock.calls.filter(([, options]) => options?.method === 'POST');
    expect(posts.map(([path]) => path)).toEqual([`/api/integrations/${connection.id}/sync`]);
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.queryByText(/Only the most recent blocked lookups/)).toBeNull();
  });

  /** A refused collection is said on the card whose button was pressed, in the server's words. */
  it.each([
    'The source was changed while it was being read, so nothing was stored',
    'The limit on requests to this source is in use. Try again shortly.',
  ])('shows "%s" on the card when a collection is refused', async (detail) => {
    const { interaction } = await openIntegrations({
      collect: async () => jsonResponse({ detail }, 409),
    });
    await interaction.click(screen.getByRole('button', { name: 'Collect snapshot' }));
    const card = screen.getByRole('heading', { name: connection.name }).closest('.card')!;
    expect((await within(card as HTMLElement).findByRole('alert')).textContent).toBe(detail);
    expect(document.body.textContent).not.toContain('Request failed');
  });

  /** A failed collection is stored on the source and answered in the same words: the card says them once. */
  it('says a failed collection once, not again under the stored error', async () => {
    const detail = 'The source returned an answer Nyctr could not read.';
    const { interaction } = await openIntegrations({
      source: { ...connection, status: 'error', last_error: detail },
      collect: async () => jsonResponse({ detail }, 502),
    });
    await interaction.click(screen.getByRole('button', { name: 'Collect snapshot' }));
    await vi.waitFor(() =>
      expect(screen.getByRole('button', { name: 'Collect snapshot' })).toHaveProperty(
        'disabled',
        false,
      ),
    );
    const card = screen.getByRole('heading', { name: connection.name }).closest('.card')!;
    expect(within(card as HTMLElement).getAllByText(detail)).toHaveLength(1);
    expect(within(card as HTMLElement).queryByRole('alert')).toBeNull();
  });

  /** The confirmation must not read as a complete collection when the source held more than was read. */
  it('says so right after collecting when only the most recent blocked lookups were read', async () => {
    const { interaction } = await openIntegrations({ partial: true });
    await interaction.click(screen.getByRole('button', { name: 'Collect snapshot' }));
    await screen.findByText(
      "Snapshot collected: 1 resources and 0 observations. Only the most recent blocked lookups were read. Older ones in this source's time window were not.",
    );
  });
});

/** The page is built from the server's catalog, so an integration this app has never heard of still works. */
describe('integrations add capabilities', () => {
  /** Features are rows, integrations are columns, and a feature without a connected source says so. */
  it('says in plain words when only the most recent blocked lookups were read', async () => {
    await openIntegrations({
      source: { ...connection, status: 'partial', last_sync: '2026-11-09T12:00:00Z' },
    });
    expect(
      screen.getByText(
        /Only the most recent blocked lookups were read\. Older ones in this source's time window were not\./,
      ),
    ).toBeTruthy();
    // Says when waiting is enough and when it is not.
    expect(
      screen.getByText(
        /This clears once the missing ones are older than the time window and later collections read everything new\. If it stays, give this source a shorter time window\./,
      ),
    ).toBeTruthy();
    expect(screen.getByText('Partial')).toBeTruthy();
    expect(screen.queryByText('Error')).toBeNull();
    expect(screen.queryByText('Connected')).toBeNull();
  });

  it('shows no partial note for a source that was read completely', async () => {
    await openIntegrations({ source: { ...connection, status: 'connected' } });
    expect(screen.getByText('Connected')).toBeTruthy();
    expect(screen.queryByText(/Only the most recent blocked lookups/)).toBeNull();
  });

  it('says on the source card when it is next collected, or that it is only on request', async () => {
    await openIntegrations();
    expect((await screen.findByText('Next collection')).parentElement!.textContent).toBe(
      'Next collectionin 12 min',
    );
    cleanup();
    await openIntegrations({ schedule: scheduleOff() });
    expect(await screen.findByText('Only when you press Collect')).toBeDefined();
  });

  it('counts the next collection down on the source card while the page stays open', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      await openIntegrations();
      const card = (await screen.findByText('Next collection')).parentElement!;
      expect(card.textContent).toBe('Next collectionin 12 min');
      await act(() => vi.advanceTimersByTimeAsync(5 * 60_000));
      expect(card.textContent).toBe('Next collectionin 7 min');
    } finally {
      vi.useRealTimers();
    }
  });

  it('shows what each integration adds and which features have a connected source', async () => {
    await openIntegrations();
    const table = screen.getByRole('table');
    expect(within(table).getByRole('columnheader', { name: /Acme Resolver/ })).toBeDefined();
    const open = within(table).getByRole('row', { name: /Open a blocked address for a while/ });
    expect(within(open).getByText(/Working: a connected source offers it/)).toBeDefined();
    expect(within(open).getByText(/Changes the source/)).toBeDefined();
    expect(within(open).getAllByText('Yes')).toHaveLength(1);
    expect(within(open).getAllByText('No')).toHaveLength(1);
    const passes = within(table).getByRole('row', { name: /Guest passes/ });
    expect(within(passes).getByText(/No connected source offers it/)).toBeDefined();
    expect(within(passes).queryByText('Yes')).toBeNull();
    expect(screen.getByText('Reads only')).toBeDefined();
  });

  /** The connect form asks for exactly the fields the chosen integration declares. */
  it('builds the connection form from the chosen integration and sends only its fields', async () => {
    const { fetchMock, interaction } = await openIntegrations();
    fetchMock.mockImplementationOnce(async () => jsonResponse({ id: 'new' }, 201));
    await interaction.click(screen.getByRole('button', { name: /Add connection/ }));
    const dialog = await screen.findByRole('dialog', { name: 'Connect a source' });
    expect(within(dialog).getByLabelText(/^Profile/)).toBeDefined();
    await interaction.selectOptions(within(dialog).getByLabelText(/^Integration/), 'acme_resolver');
    expect(within(dialog).queryByLabelText(/^Profile/)).toBeNull();
    await interaction.type(within(dialog).getByLabelText(/^Connection name/), 'Branch resolver');
    await interaction.type(within(dialog).getByLabelText(/^Address/), 'https://resolver.example');
    await interaction.type(within(dialog).getByLabelText(/^Hours to read/), '12');
    await interaction.click(within(dialog).getByRole('radio', { name: 'Use a server secret' }));
    await interaction.type(
      within(dialog).getByLabelText(/^Server secret name/),
      'NYCTR_CONNECTOR_SECRET_BRANCH',
    );
    await interaction.click(within(dialog).getByRole('button', { name: /Save connection/ }));
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(
          ([path, options]) => path === '/api/integrations' && options?.method === 'POST',
        ),
      ).toBe(true),
    );
    const sent = fetchMock.mock.calls.find(
      ([path, options]) => path === '/api/integrations' && options?.method === 'POST',
    )!;
    expect(JSON.parse(String(sent[1]?.body))).toEqual({
      provider: 'acme_resolver',
      name: 'Branch resolver',
      config: { base_url: 'https://resolver.example', lookback_hours: 12 },
      secret_ref: 'NYCTR_CONNECTOR_SECRET_BRANCH',
      credential: 'server',
      key_action: 'keep',
    });
  });
});

/** A fabricated saved source of the made-up resolver kind, collected once. */
const resolver: Integration = {
  ...connection,
  provider: 'acme_resolver',
  provider_name: 'Acme Resolver',
  status: 'connected',
  last_sync: '2026-01-01T12:00:00Z',
  config: { base_url: 'https://resolver.example/api', lookback_hours: 24 },
  secret_ref: 'NYCTR_CONNECTOR_SECRET_RESOLVER',
};

/** Covers a source whose last collection could not read everything, and the links that lead to it. */
describe('a source that could not read everything', () => {
  const gappy: Integration = {
    ...resolver,
    gaps: [
      {
        id: 'acme_passes_unavailable',
        title: 'Guest passes could not be read',
        summary: 'Guest pass tracking is incomplete. This time the source had an error of its own.',
      },
    ],
  };

  it('is not shown as a clean connection and says what was missed and what it means', async () => {
    await openIntegrations({
      source: gappy,
      others: [{ ...resolver, id: 'whole', name: 'Whole' }],
    });
    const card = screen.getByRole('heading', { name: gappy.name }).closest('section')!;
    expect(within(card).getByText('Connected, with gaps')).toBeDefined();
    expect(within(card).queryByText('Connected')).toBeNull();
    expect(within(card).getByText('The last collection could not read everything')).toBeDefined();
    expect(within(card).getByText('Guest passes could not be read.')).toBeDefined();
    expect(within(card).getByText(/Guest pass tracking is incomplete\. This time/)).toBeDefined();
    // A source with no gaps looks as it did.
    const whole = screen.getByRole('heading', { name: 'Whole' }).closest('section')!;
    expect(within(whole).getByText('Connected')).toBeDefined();
    expect(within(whole).queryByText(/could not read everything/)).toBeNull();
  });

  it('says in the headline what the footer says of a source that was never read', async () => {
    const rule = (name: string, write_mode: string, collected: boolean, id = name) =>
      ({ id, name, write_mode, collected }) as unknown as Rules['sources'][number];
    const cases: [Rules['sources'], string, string][] = [
      [
        [rule('Read gateway', 'enabled', true), rule('Never read gateway', 'enabled', false)],
        'Nyctr may change Read gateway',
        'May change Read gateway',
      ],
      [
        [rule(connection.name, 'enabled', false, connection.id)],
        'Nyctr may change sources once they are collected',
        'May change sources once they are collected',
      ],
      [
        [rule('Read gateway', 'disabled', true)],
        'Read-only for every source',
        'Read-only for every source',
      ],
    ];
    for (const [sources, headline, footer] of cases) {
      await openIntegrations({ sources });
      expect(document.querySelector('.collection-banner strong')!.textContent).toBe(headline);
      expect(writeLine({ sources } as Rules, false)).toBe(footer);
      cleanup();
    }
    // The card of a source never read does not say it may be changed now.
    await openIntegrations({ sources: cases[1][0] });
    const card = screen.getByRole('heading', { name: connection.name }).closest('section')!;
    expect(within(card).getByText('Nyctr may change it once it is collected')).toBeDefined();
  });

  it('says the last collection failed and why, and dates the gaps to the one that worked', async () => {
    const failed = { ...gappy, last_error: 'The source returned HTTP 500.' };
    await openIntegrations({ source: failed });
    const card = screen.getByRole('heading', { name: failed.name }).closest('section')!;
    const failure = within(card).getByText('The last collection failed.');
    expect(failure.parentElement!.textContent).toBe(
      'The last collection failed. The source returned HTTP 500.',
    );
    expect(within(card).queryByText('The last collection could not read everything')).toBeNull();
    const earlier = within(card).getByText(
      /^The last collection that worked, .+ ago, could not read everything$/,
    );
    // The failure is said first, the earlier gaps after it.
    expect(
      failure.compareDocumentPosition(earlier) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });

  /** Resolves once the catalogue has arrived: only then can a link have opened anything. */
  const catalogueArrived = () =>
    waitFor(() =>
      expect(screen.getByRole('button', { name: 'Add connection' })).toHaveProperty(
        'disabled',
        false,
      ),
    );
  const form = () => screen.queryByRole('dialog', { name: 'Edit source' });

  it('opens the Edit form from a Briefing link once, however often the list is read again', async () => {
    window.location.hash = `/sources?edit=${connection.id}`;
    const { interaction, fetchMock } = await openIntegrations();
    const dialog = await screen.findByRole('dialog', { name: 'Edit source' });
    expect(within(dialog).getByLabelText(/^Connection name/)).toHaveProperty(
      'value',
      connection.name,
    );
    await interaction.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(form()).toBeNull());
    const reads = () => fetchMock.mock.calls.filter(([path]) => path === '/api/integrations');
    const before = reads().length;
    await interaction.click(screen.getByRole('button', { name: 'Collect snapshot' }));
    await screen.findByText(/Snapshot collected/);
    await waitFor(() => expect(reads().length).toBeGreaterThan(before));
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(form()).toBeNull();
  });

  it('goes to the card, not the form, from a link to the source', async () => {
    window.location.hash = `/sources?source=${gappy.id}`;
    await openIntegrations({ source: gappy });
    await waitFor(() =>
      expect(document.activeElement).toBe(screen.getByRole('heading', { name: gappy.name })),
    );
    await catalogueArrived();
    expect(form()).toBeNull();
  });

  it('waits for the catalogue when the list of sources arrives first', async () => {
    window.location.hash = `/sources?edit=${resolver.id}`;
    const held = deferredResponse();
    await openIntegrations({ source: resolver, catalogue: () => held.promise });
    await new Promise((resolve) => setTimeout(resolve, 20));
    // The console is still standing and nothing has opened on an empty catalogue.
    expect(screen.getByRole('heading', { name: resolver.name })).toBeDefined();
    expect(form()).toBeNull();
    await act(async () => held.resolve(jsonResponse(catalog)));
    const dialog = await screen.findByRole('dialog', { name: 'Edit source' });
    expect(within(dialog).getByLabelText(/^Integration/)).toHaveProperty('value', 'acme_resolver');
  });

  it('opens no form for a source whose integration this release lacks', async () => {
    const orphan = { ...resolver, provider: 'retired_kind', provider_name: 'Retired' };
    window.location.hash = `/sources?edit=${orphan.id}`;
    await openIntegrations({ source: orphan });
    await catalogueArrived();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(form()).toBeNull();
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it.each([
    ['a member', { role: 'member' as const }],
    ['the demo workspace', { mode: 'demo' as const }],
  ])('does not open the Edit form from a link for %s', async (_who, session) => {
    window.location.hash = `/sources?edit=${resolver.id}`;
    await openIntegrations({ source: resolver, ...session });
    await catalogueArrived();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(form()).toBeNull();
  });
});

describe('a collection that ended without storing', () => {
  it.each([
    ['interrupted', 'Cut short by a restart', 'The last collection was cut short by a restart.'],
    ['silent', 'No sign of life', 'No sign of life from the copy that was collecting.'],
    ['stopped', 'Stopped', 'The last collection was stopped.'],
  ])(
    'says %s in plain words, still offers Collect, and does not say the source is collecting or that collection failed',
    async (status, badge, notice) => {
      await openIntegrations({
        source: {
          ...connection,
          status,
          last_error: null,
          last_sync: '2026-01-01T12:00:00Z',
        },
      });
      const card = screen.getByRole('heading', { name: connection.name }).closest('section')!;
      expect(within(card).getByText(badge)).toBeTruthy();
      expect(within(card).getByText(notice)).toBeTruthy();
      expect(within(card).getByRole('button', { name: 'Collect snapshot' })).toBeTruthy();
      expect(within(card).getByRole('button', { name: 'Remove' })).toBeTruthy();
      expect(within(card).queryByText('Syncing')).toBeNull();
      expect(within(card).queryByText('Collecting…')).toBeNull();
      expect(within(card).queryByText(/The last collection failed/)).toBeNull();
    },
  );
});

/** Covers the edit form: what it shows, what it sends, how a refusal reads, and where focus lands. */
describe('editing a saved source', () => {
  it("opens the form filled in, keeps the kind and a collected source's address fixed, and saves a number", async () => {
    const { fetchMock, interaction, user } = await openIntegrations({ source: resolver });
    const button = screen.getByRole('button', { name: 'Edit' });
    button.focus();
    await interaction.keyboard('{Enter}');
    const dialog = await screen.findByRole('dialog', { name: 'Edit source' });
    expect(within(dialog).getByLabelText(/^Integration/)).toHaveProperty('disabled', true);
    expect(within(dialog).getByLabelText(/^Integration/)).toHaveProperty('value', 'acme_resolver');
    expect(within(dialog).getByText(/kind of source cannot be changed/)).toBeDefined();
    expect(within(dialog).getByLabelText(/^Connection name/)).toHaveProperty(
      'value',
      resolver.name,
    );
    expect(within(dialog).getByLabelText(/^Address/)).toHaveProperty(
      'value',
      'https://resolver.example/api',
    );
    expect(within(dialog).getByLabelText(/^Server secret name/)).toHaveProperty(
      'value',
      'NYCTR_CONNECTOR_SECRET_RESOLVER',
    );
    // It has collected, so where it reads is fixed and the form says why; numbers stay editable.
    expect(within(dialog).getByLabelText(/^Address/)).toHaveProperty('readOnly', true);
    expect(within(dialog).getByLabelText(/^Server secret name/)).toHaveProperty(
      'readOnly',
      true,
    );
    expect(within(dialog).getByText(/already collected, so where it reads/)).toBeDefined();
    // Fields that can no longer change say so in their label; the one that can does not.
    expect(within(dialog).getByLabelText(/^Address \(cannot be changed\)/)).toBeDefined();
    expect(
      within(dialog).getByLabelText(/^Server secret name \(cannot be changed\)/),
    ).toBeDefined();
    expect(within(dialog).queryByLabelText(/^Hours to read.*cannot be changed/)).toBeNull();
    const hours = within(dialog).getByLabelText(/^Hours to read/);
    expect(hours).toHaveProperty('value', '24');
    expect(hours).toHaveProperty('readOnly', false);
    await interaction.clear(hours);
    await interaction.type(hours, '6');
    await interaction.click(within(dialog).getByRole('button', { name: /Save changes/ }));
    await screen.findByText('Changes saved.');
    expect(screen.queryByRole('dialog')).toBeNull();
    const sent = fetchMock.mock.calls.find(([, options]) => options?.method === 'PUT')!;
    expect(sent[0]).toBe(`/api/integrations/${resolver.id}`);
    expect(new Headers(sent[1]?.headers).get('X-CSRF-Token')).toBe(user.csrf_token);
    expect(JSON.parse(String(sent[1]?.body))).toEqual({
      name: resolver.name,
      config: { base_url: 'https://resolver.example/api', lookback_hours: 6 },
      secret_ref: 'NYCTR_CONNECTOR_SECRET_RESOLVER',
      credential: 'server',
      key_action: 'keep',
    });
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Edit' }));
  });

  it('lets every field of a source that has not collected yet be corrected', async () => {
    const { interaction } = await openIntegrations({
      source: { ...resolver, status: 'error', last_sync: null, last_error: 'Unreachable.' },
    });
    await interaction.click(screen.getByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit source' });
    expect(within(dialog).getByLabelText(/^Address/)).toHaveProperty('readOnly', false);
    expect(within(dialog).getByLabelText(/^Server secret name/)).toHaveProperty(
      'readOnly',
      false,
    );
    expect(within(dialog).getByText(/has not collected yet, so every field/)).toBeDefined();
    expect(within(dialog).queryByText(/already collected/)).toBeNull();
    expect(within(dialog).queryByLabelText(/\(cannot be changed\)/)).toBeNull();
  });

  it('keeps a source shut while its save is unfinished, and a late save closes no other form', async () => {
    const response = deferredResponse();
    const { interaction } = await openIntegrations({
      source: resolver,
      save: () => response.promise,
    });
    await interaction.click(screen.getByRole('button', { name: 'Edit' }));
    const first = await screen.findByRole('dialog', { name: 'Edit source' });
    await interaction.click(within(first).getByRole('button', { name: /Save changes/ }));
    await interaction.click(within(first).getByRole('button', { name: 'Cancel' }));
    // Reopening now would fill the form with the values from before the save and could undo it.
    await interaction.click(screen.getByRole('button', { name: 'Edit' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.getByRole('button', { name: 'Edit' }).getAttribute('aria-disabled')).toBe('true');
    await interaction.click(screen.getByRole('button', { name: /Add connection/ }));
    const other = await screen.findByRole('dialog', { name: 'Connect a source' });
    await interaction.type(within(other).getByLabelText(/^Connection name/), 'Second');
    await act(async () => response.resolve(jsonResponse(resolver)));
    await screen.findByText('Changes saved.');
    expect(within(other).getByLabelText(/^Connection name/)).toHaveProperty('value', 'Second');
    await interaction.click(within(other).getByRole('button', { name: 'Cancel' }));
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Edit' }).getAttribute('aria-disabled')).toBe(
        'false',
      ),
    );
    await interaction.click(screen.getByRole('button', { name: 'Edit' }));
    expect(await screen.findByRole('dialog', { name: 'Edit source' })).toBeDefined();
  });

  it('keeps each of two sources shut for its own unfinished save', async () => {
    const saves = { first: deferredResponse(), second: deferredResponse() };
    const { interaction } = await openIntegrations({
      source: resolver,
      others: [{ ...resolver, id: 'second', name: 'Second resolver' }],
      save: (path) => (path.endsWith('/second') ? saves.second : saves.first).promise,
    });
    const edits = () => screen.getAllByRole('button', { name: 'Edit' });
    const shut = () => edits().map((button) => button.getAttribute('aria-disabled'));
    for (const index of [0, 1]) {
      await interaction.click(edits()[index]);
      const form = await screen.findByRole('dialog', { name: 'Edit source' });
      await interaction.click(within(form).getByRole('button', { name: /Save changes/ }));
      await interaction.click(within(form).getByRole('button', { name: 'Cancel' }));
    }
    // The second save must not take over the first one's mark.
    expect(shut()).toEqual(['true', 'true']);
    await act(async () => saves.first.resolve(jsonResponse(resolver)));
    // The first is read back and opens again; its reload must not open the second.
    await waitFor(() => expect(shut()).toEqual(['false', 'true']));
    await interaction.click(edits()[1]);
    expect(screen.queryByRole('dialog')).toBeNull();
    await act(async () => saves.second.resolve(jsonResponse(resolver)));
    await waitFor(() => expect(shut()).toEqual(['false', 'false']));
  });

  it('hides Edit and Remove from members and disables them in the demo workspace', async () => {
    await openIntegrations({ role: 'member' });
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Remove' })).toBeNull();
    cleanup();
    await openIntegrations({ mode: 'demo' });
    expect(screen.getByRole('button', { name: 'Edit' })).toHaveProperty('disabled', true);
    expect(screen.getByRole('button', { name: 'Remove' })).toHaveProperty('disabled', true);
  });
});

/** Server counts for removing the fabricated source. */
const plan = {
  name: connection.name,
  missing: 2,
  remove: {
    devices: 2,
    networks: 1,
    rules: 0,
    other_items: 0,
    lookups: 5,
    assignments: 1,
    links: 0,
  },
  keep: { requests: 1, exceptions: 0, passes: 0 },
  refusal: null,
  notice: null,
};

describe('removing a saved source', () => {
  it('states what goes and stays, and removes only once the name is typed', async () => {
    const { fetchMock, interaction } = await openIntegrations();
    await interaction.click(screen.getByRole('button', { name: 'Remove' }));
    const dialog = await screen.findByRole('dialog', { name: 'Remove source' });
    expect(
      await within(dialog).findByText(
        /2 devices, 1 network, 5 blocked lookups, 1 device assignment to a person/,
      ),
    ).toBeDefined();
    // What the source left out of its latest read goes too, counted apart from what is present.
    expect(within(dialog).getByText(/, 2 items not seen at the last collection\./)).toBeDefined();
    expect(within(dialog).getByText(/1 request, the activity history/)).toBeDefined();
    const confirm = within(dialog).getByRole('button', { name: 'Remove source' });
    expect(confirm).toHaveProperty('disabled', true);
    await interaction.type(within(dialog).getByLabelText(/^Type/), connection.name);
    await interaction.click(confirm);
    await screen.findByText(`${connection.name} was removed.`);
    expect(screen.queryByRole('dialog')).toBeNull();
    const sent = fetchMock.mock.calls.find(([, options]) => options?.method === 'DELETE')!;
    expect(JSON.parse(String(sent[1]?.body))).toEqual({ name: connection.name });
    // Its card is gone, so the keyboard lands on Add connection.
    expect(document.activeElement).toBe(screen.getByRole('button', { name: /Add connection/ }));
  });

  it('says why a source cannot be removed yet and offers no way to confirm', async () => {
    const refusal =
      'Not removed. Nyctr still has 1 open exception (end under Open now) at this source.';
    const { interaction } = await openIntegrations({
      removal: async () => jsonResponse({ ...plan, refusal }),
    });
    await interaction.click(screen.getByRole('button', { name: 'Remove' }));
    const dialog = await screen.findByRole('dialog', { name: 'Remove source' });
    expect(await within(dialog).findByText(refusal)).toBeDefined();
    expect(within(dialog).queryByLabelText(/^Type/)).toBeNull();
    expect(within(dialog).getByRole('button', { name: 'Remove source' })).toHaveProperty(
      'disabled',
      true,
    );
    await interaction.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Remove' }));
  });

  it('says in the dialog why a removal confirmed a moment too late was refused', async () => {
    const detail = 'Not removed. Nyctr still has 1 guest pass it issued (end under Guests).';
    const { interaction } = await openIntegrations({
      removal: async (method) =>
        method === 'GET' ? jsonResponse(plan) : jsonResponse({ detail }, 409),
    });
    await interaction.click(screen.getByRole('button', { name: 'Remove' }));
    const dialog = await screen.findByRole('dialog', { name: 'Remove source' });
    await interaction.type(await within(dialog).findByLabelText(/^Type/), connection.name);
    await interaction.click(within(dialog).getByRole('button', { name: 'Remove source' }));
    expect((await within(dialog).findByRole('alert')).textContent).toBe(detail);
  });

  it('warns that guests Nyctr let on stay on, and still lets the source be removed', async () => {
    const notice = '1 guest Nyctr let on stays let on at this source until its time ends.';
    const { interaction } = await openIntegrations({
      removal: async () => jsonResponse({ ...plan, notice }),
    });
    await interaction.click(screen.getByRole('button', { name: 'Remove' }));
    const dialog = await screen.findByRole('dialog', { name: 'Remove source' });
    expect(await within(dialog).findByText(notice)).toBeDefined();
    expect(within(dialog).getByLabelText(/^Type/)).toBeDefined();
  });
});

/** A fabricated source with a typed key saved. The page only ever learns that it exists. */
const typed: Integration = {
  ...connection,
  secret_ref: '',
  credential: {
    source: 'stored',
    saved: true,
    saved_at: '2026-11-03T10:00:00Z',
    saved_by: 'test-user',
    revision: 'rev-1',
    problem: null,
  },
};
const CANARY = 'canary-key-0000-fabricated';

/** Finds the one request of a kind that the page sent. */
const sentBody = (fetchMock: ReturnType<typeof vi.fn>, method: string) => {
  const call = fetchMock.mock.calls.find(([, options]) => options?.method === method)!;
  return JSON.parse(String(call[1].body));
};

describe('typing a source key', () => {
  const openEdit = async (source: Integration = typed, save?: () => Promise<Response>) => {
    const opened = await openIntegrations({ source, save });
    await opened.interaction.click(screen.getByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit source' });
    return { ...opened, dialog };
  };
  const openCreate = async () => {
    const opened = await openIntegrations();
    await opened.interaction.click(screen.getByRole('button', { name: /Add connection/ }));
    const dialog = await screen.findByRole('dialog', { name: 'Connect a source' });
    await opened.interaction.type(within(dialog).getByLabelText(/^Connection name/), 'Office DNS');
    await opened.interaction.type(within(dialog).getByLabelText(/^Profile/), 'abc123');
    return { ...opened, dialog };
  };

  it('offers the choice, defaults to typing, and keeps the field write-only', async () => {
    const { dialog } = await openCreate();
    const group = within(dialog).getByRole('group', {
      name: /Where the connection key comes from/,
    });
    expect(within(group).getByRole('radio', { name: 'Type the key' })).toHaveProperty(
      'checked',
      true,
    );
    const field = within(dialog).getByLabelText(/^Key/) as HTMLInputElement;
    expect(field.type).toBe('password');
    expect(field.autocomplete).toBe('new-password');
    expect(field.value).toBe('');
    expect(within(dialog).queryByLabelText(/^Server secret name/)).toBeNull();
  });

  it('sends a typed key once, with no revision for a new source, and keeps it out of storage', async () => {
    const { dialog, fetchMock, interaction } = await openCreate();
    await interaction.type(within(dialog).getByLabelText(/^Key/), CANARY);
    await interaction.click(within(dialog).getByRole('button', { name: /Save connection/ }));
    await screen.findByText(/Connection saved/);
    expect(sentBody(fetchMock, 'POST')).toEqual({
      provider: 'nextdns',
      name: 'Office DNS',
      config: { profile_id: 'abc123' },
      secret_ref: '',
      credential: 'stored',
      key_action: 'replace',
      api_key: CANARY,
    });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.body.innerHTML).not.toContain(CANARY);
    expect(window.location.href).not.toContain(CANARY);
    for (const store of [window.localStorage, window.sessionStorage])
      expect(JSON.stringify({ ...store })).not.toContain(CANARY);
  });

  it('starts every new form with an empty key field after a change of choice, cancel or leaving', async () => {
    const { dialog, interaction } = await openCreate();
    await interaction.type(within(dialog).getByLabelText(/^Key/), CANARY);
    await interaction.click(within(dialog).getByRole('radio', { name: 'Use a server secret' }));
    await interaction.click(within(dialog).getByRole('radio', { name: 'Type the key' }));
    expect(within(dialog).getByLabelText(/^Key/)).toHaveProperty('value', '');
    await interaction.type(within(dialog).getByLabelText(/^Key/), CANARY);
    await interaction.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await interaction.click(screen.getByRole('button', { name: /Add connection/ }));
    const again = await screen.findByRole('dialog', { name: 'Connect a source' });
    expect(within(again).getByLabelText(/^Key/)).toHaveProperty('value', '');
    await interaction.type(within(again).getByLabelText(/^Key/), CANARY);
    cleanup();
    await openIntegrations();
    await userEvent.click(screen.getByRole('button', { name: /Add connection/ }));
    const fresh = await screen.findByRole('dialog', { name: 'Connect a source' });
    expect(within(fresh).getByLabelText(/^Key/)).toHaveProperty('value', '');
    expect(document.body.innerHTML).not.toContain(CANARY);
  });

  it('clears the draft after a refused save and says why in an alert', async () => {
    const { dialog, interaction } = await openCreate();
    const refused = vi.mocked(fetch).getMockImplementation()!;
    vi.mocked(fetch).mockImplementation(async (input, options) =>
      options?.method === 'POST'
        ? jsonResponse({ detail: 'Not saved. That value is not a key that can be saved.' }, 422)
        : refused(input, options),
    );
    await interaction.type(within(dialog).getByLabelText(/^Key/), CANARY);
    await interaction.click(within(dialog).getByRole('button', { name: /Save connection/ }));
    expect((await within(dialog).findByRole('alert')).textContent).toContain('not a key');
    expect(within(dialog).getByLabelText(/^Key/)).toHaveProperty('value', '');
    expect(document.body.innerHTML).not.toContain(CANARY);
  });

  it('opens a saved key as a chip with no field, and never fills one from the server', async () => {
    const { dialog } = await openEdit();
    expect(within(dialog).getByText('Key saved')).toBeDefined();
    expect(within(dialog).getByText(/Saved 3 Nov 2026 by you/)).toBeDefined();
    expect(within(dialog).queryByLabelText(/^(New key|Key)$/)).toBeNull();
    expect(dialog.querySelector('input[type="password"]')).toBeNull();
  });

  it('keeps the saved key without sending a key or a revision', async () => {
    const { dialog, fetchMock, interaction } = await openEdit();
    await interaction.clear(within(dialog).getByLabelText(/^Connection name/));
    await interaction.type(within(dialog).getByLabelText(/^Connection name/), 'Renamed');
    await interaction.click(within(dialog).getByRole('button', { name: /Save changes/ }));
    await screen.findByText('Changes saved.');
    expect(sentBody(fetchMock, 'PUT')).toEqual({
      name: 'Renamed',
      config: { profile_id: 'abc123' },
      secret_ref: '',
      credential: 'stored',
      key_action: 'keep',
    });
  });

  it('replaces with the revision it was shown and starts with an empty field', async () => {
    const { dialog, fetchMock, interaction } = await openEdit();
    await interaction.click(within(dialog).getByRole('button', { name: 'Replace key' }));
    const field = within(dialog).getByLabelText(/^New key/) as HTMLInputElement;
    expect(field.value).toBe('');
    await interaction.type(field, CANARY);
    await interaction.click(within(dialog).getByRole('button', { name: /Save changes/ }));
    await screen.findByText('Changes saved.');
    expect(sentBody(fetchMock, 'PUT')).toMatchObject({
      credential: 'stored',
      key_action: 'replace',
      api_key: CANARY,
      expected_secret_revision: 'rev-1',
    });
  });

  it('removes the key with the revision, only after a server secret is named', async () => {
    const { dialog, fetchMock, interaction } = await openEdit();
    await interaction.click(within(dialog).getByRole('button', { name: 'Remove key' }));
    expect(within(dialog).getByRole('status').textContent).toMatch(/saved key will be deleted/);
    await interaction.type(
      within(dialog).getByLabelText(/^Server secret name/),
      'NYCTR_CONNECTOR_SECRET_TEST_DNS',
    );
    await interaction.click(within(dialog).getByRole('button', { name: /Save changes/ }));
    await screen.findByText('Changes saved.');
    expect(sentBody(fetchMock, 'PUT')).toMatchObject({
      secret_ref: 'NYCTR_CONNECTOR_SECRET_TEST_DNS',
      credential: 'server',
      key_action: 'remove',
      expected_secret_revision: 'rev-1',
    });
    expect(sentBody(fetchMock, 'PUT')).not.toHaveProperty('api_key');
  });

  it('reloads the source on a 409 and says it changed, with the key field empty', async () => {
    const newer: Integration = {
      ...typed,
      name: 'Changed elsewhere',
      credential: { ...typed.credential!, revision: 'rev-2' },
    };
    const { dialog, fetchMock, interaction } = await openEdit(typed, async () =>
      jsonResponse({ detail: 'Someone else saved this first. Reload and try again.' }, 409),
    );
    const original = fetchMock.getMockImplementation()!;
    fetchMock.mockImplementation(async (input, options) =>
      String(input) === '/api/integrations' && !options?.method
        ? jsonResponse([newer])
        : original(input, options),
    );
    await interaction.click(within(dialog).getByRole('button', { name: 'Replace key' }));
    await interaction.type(within(dialog).getByLabelText(/^New key/), CANARY);
    await interaction.click(within(dialog).getByRole('button', { name: /Save changes/ }));
    const reopened = await screen.findByRole('dialog', { name: 'Edit source' });
    const notice = await within(reopened).findByRole('alert');
    expect(notice.textContent).toMatch(/source changed/);
    expect(notice.textContent).toMatch(/Nothing was saved/);
    expect(notice.textContent).not.toMatch(/sent/);
    // On a phone the notice is at the bottom of the form, so it takes focus and comes into view.
    expect(notice.parentElement).toBe(document.activeElement);
    expect(within(reopened).getByLabelText(/^Connection name/)).toHaveProperty(
      'value',
      'Changed elsewhere',
    );
    expect(within(reopened).queryByLabelText(/^New key/)).toBeNull();
    expect(document.body.innerHTML).not.toContain(CANARY);
    await interaction.click(within(reopened).getByRole('button', { name: 'Replace key' }));
    await interaction.type(within(reopened).getByLabelText(/^New key/), CANARY);
    await interaction.click(within(reopened).getByRole('button', { name: /Save changes/ }));
    const puts = fetchMock.mock.calls.filter(([, options]) => options?.method === 'PUT');
    expect(JSON.parse(String(puts[1][1]?.body)).expected_secret_revision).toBe('rev-2');
  });

  it('keeps the form open and says so when the reload after a 409 fails', async () => {
    const { dialog, fetchMock, interaction } = await openEdit(typed, async () =>
      jsonResponse({ detail: 'Someone else saved this first. Reload and try again.' }, 409),
    );
    const original = fetchMock.getMockImplementation()!;
    fetchMock.mockImplementation(async (input, options) =>
      String(input) === '/api/integrations' && !options?.method
        ? jsonResponse({ detail: 'Down' }, 500)
        : original(input, options),
    );
    await interaction.click(within(dialog).getByRole('button', { name: 'Replace key' }));
    await interaction.type(within(dialog).getByLabelText(/^New key/), CANARY);
    await interaction.click(within(dialog).getByRole('button', { name: /Save changes/ }));
    expect((await within(dialog).findByRole('alert')).textContent).toMatch(/could not be loaded/);
    expect(screen.getByRole('dialog', { name: 'Edit source' })).toBe(dialog);
    expect(within(dialog).queryByLabelText(/^New key/)).not.toBeNull();
    expect(within(dialog).getByLabelText(/^New key/)).toHaveProperty('value', '');
  });

  it('does not let a late 409 from a closed form replace the form that is open now', async () => {
    const late = deferredResponse();
    const other: Integration = { ...typed, id: 'other', name: 'Other DNS' };
    const opened = await openIntegrations({
      source: typed,
      others: [other],
      save: () => late.promise,
    });
    await opened.interaction.click(screen.getAllByRole('button', { name: 'Edit' })[0]);
    let dialog = await screen.findByRole('dialog', { name: 'Edit source' });
    await opened.interaction.click(within(dialog).getByRole('button', { name: /Save changes/ }));
    await opened.interaction.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await opened.interaction.click(screen.getAllByRole('button', { name: 'Edit' })[1]);
    dialog = await screen.findByRole('dialog', { name: 'Edit source' });
    await opened.interaction.type(within(dialog).getByLabelText(/^Connection name/), ' draft');
    late.resolve(jsonResponse({ detail: 'Someone else saved this first.' }, 409));
    await new Promise((done) => setTimeout(done, 50));
    expect(within(dialog).getByLabelText(/^Connection name/)).toHaveProperty(
      'value',
      'Other DNS draft',
    );
    expect(within(dialog).queryByRole('alert')).toBeNull();
  });

  it('shows the reason the server gave for any other 409 and keeps the form as it is', async () => {
    const reason = 'Saved keys are locked. Ask whoever runs Nyctr to restore the key file.';
    const { dialog, fetchMock, interaction } = await openEdit(typed, async () =>
      jsonResponse({ detail: reason }, 409),
    );
    const lists = () =>
      fetchMock.mock.calls.filter(([path, o]) => path === '/api/integrations' && !o?.method).length;
    const before = lists();
    await interaction.click(within(dialog).getByRole('button', { name: 'Replace key' }));
    await interaction.type(within(dialog).getByLabelText(/^New key/), CANARY);
    await interaction.click(within(dialog).getByRole('button', { name: /Save changes/ }));
    expect((await within(dialog).findByRole('alert')).textContent).toBe(reason);
    expect(screen.getByRole('dialog', { name: 'Edit source' })).toBe(dialog);
    expect(lists()).toBe(before);
    expect(within(dialog).getByLabelText(/^New key/)).toHaveProperty('value', '');
  });

  it('moves keyboard focus to what replaces the button that was pressed', async () => {
    const { dialog, interaction } = await openEdit();
    await interaction.click(within(dialog).getByRole('button', { name: 'Replace key' }));
    expect(document.activeElement).toBe(within(dialog).getByLabelText(/^New key/));
    await interaction.click(within(dialog).getByRole('button', { name: 'Keep the saved key' }));
    expect(document.activeElement).toBe(
      within(dialog).getByRole('button', { name: 'Replace key' }),
    );
    await interaction.click(within(dialog).getByRole('button', { name: 'Remove key' }));
    expect(document.activeElement).toBe(
      within(dialog).getByLabelText(/^Server secret name/),
    );
    await interaction.click(within(dialog).getByRole('button', { name: 'Keep the saved key' }));
    expect(document.activeElement).toBe(
      within(dialog).getByRole('button', { name: 'Replace key' }),
    );
  });

  it('closes with the close button and opens the next form with an empty key field', async () => {
    const { dialog, interaction } = await openCreate();
    await interaction.type(within(dialog).getByLabelText(/^Key/), CANARY);
    await interaction.click(within(dialog).getByRole('button', { name: 'Close dialog' }));
    await interaction.click(screen.getByRole('button', { name: /Add connection/ }));
    const again = await screen.findByRole('dialog', { name: 'Connect a source' });
    expect(within(again).getByLabelText(/^Key/)).toHaveProperty('value', '');
  });

  it('shows the saved, problem and server states on the card', async () => {
    await openIntegrations({ source: typed });
    expect(screen.getByText('Key saved')).toBeDefined();
    expect(screen.queryByText(/not usable/)).toBeNull();
    cleanup();
    const problem = 'This saved key can’t be used. Type it again.';
    await openIntegrations({
      source: { ...typed, credential: { ...typed.credential!, problem } },
    });
    expect(screen.getByText('Key saved, but not usable')).toBeDefined();
    expect(screen.getByText(problem)).toBeDefined();
    cleanup();
    await openIntegrations({
      source: {
        ...connection,
        credential: { ...typed.credential!, source: 'server', saved: false },
      },
    });
    expect(screen.queryByText(/Key saved/)).toBeNull();
    cleanup();
    const unusable = "This saved key can't be used. Type it again.";
    await openIntegrations({
      source: {
        ...connection,
        secret_ref: '',
        credential: { ...typed.credential!, saved: false, problem: unusable },
      },
    });
    expect(screen.getByText('Key not usable')).toBeDefined();
    expect(screen.getByText(unusable)).toBeDefined();
    expect(screen.queryByText(/Key saved/)).toBeNull();
  });

  it('says a failed source never collected, or shows its last successful collection', async () => {
    await openIntegrations({
      source: { ...connection, status: 'error', last_sync: null, last_error: 'Unreachable.' },
    });
    expect(screen.getByText('Last successful collection')).toBeDefined();
    expect(screen.getByText('Never collected')).toBeDefined();
    expect(screen.queryByText('just now')).toBeNull();
    cleanup();
    await openIntegrations({
      source: {
        ...connection,
        status: 'error',
        last_sync: new Date(Date.now() - 3 * 3600_000).toISOString(),
        last_error: 'Unreachable.',
      },
    });
    expect(screen.getByText('Last successful collection')).toBeDefined();
    expect(screen.getByText('3 hr ago')).toBeDefined();
    expect(screen.getByText(/The last collection failed/)).toBeDefined();
  });

  it('never shows the id of whoever saved the key', async () => {
    await openIntegrations({
      source: { ...typed, credential: { ...typed.credential!, saved_by: 'u-9f3a-other' } },
    });
    expect(screen.getByText(/Saved 3 Nov 2026 by another administrator/)).toBeDefined();
    expect(document.body.innerHTML).not.toContain('u-9f3a-other');
  });

  it('puts the key field next in the keyboard order after the choice', async () => {
    const { dialog, interaction } = await openCreate();
    const radio = within(dialog).getByRole('radio', { name: 'Type the key' });
    radio.focus();
    await interaction.keyboard('{ArrowDown}');
    expect(within(dialog).getByRole('radio', { name: 'Use a server secret' })).toHaveProperty(
      'checked',
      true,
    );
    await interaction.keyboard('{ArrowUp}');
    await interaction.tab();
    expect(document.activeElement).toBe(within(dialog).getByLabelText(/^Key/));
  });
});
