import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockApi } from '../test/mock-api';
import type { AuditEvent, Integration } from '../types';
import Activity from './Activity';

const event = (id: string, action: string, details: Record<string, unknown>): AuditEvent => ({
  id,
  created_at: '2026-11-13T10:00:00Z',
  actor_id: 'admin',
  action,
  target_id: `source-${id}`,
  details,
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('Activity rows about a source', () => {
  it('names the source and says what a collection stored, never a raw id', async () => {
    mockApi({
      'GET /audit': [
        event('a', 'integration.collected', {
          name: 'Office DNS',
          resources: 6,
          observations: 4000,
          partial: true,
          rows_kept: 4000,
        }),
        event('b', 'integration.created', { provider: 'example_dns', name: 'Old name' }),
        // Older records hold no name: the current one is used, else the source is said to be gone.
        event('c', 'integration.diagnosed', { outcome: 'verified' }),
        event('d', 'integration.collection_failed', {}),
        event('e', 'integration.collected', {
          name: 'Gateway',
          resources: 3,
          observations: 0,
          partial: false,
          gaps: ['example_passes', 'example_ranges'],
          gap_causes: { example_passes: ['refused'] },
        }),
        event('f', 'integration.collected', { name: 'Whole', resources: 1, gaps: [] }),
      ],
      'GET /users': [{ id: 'admin', name: 'Alex' }],
      'GET /integrations': [{ id: 'source-c', name: 'Lab hypervisor' } as Integration],
    });
    render(<Activity />);
    const collected = (await screen.findByText('Collected from Office DNS')).closest('tr')!;
    expect(collected.textContent).toContain('6 items · 4,000 blocked lookups · most recent only');
    // What it could not read is counted; the codes themselves stay in the record.
    const gappy = (await screen.findByText('Collected from Gateway')).closest('tr')!;
    expect(gappy.textContent).toContain('2 things it could not read');
    expect(gappy.textContent).not.toMatch(/example_|refused/);
    const whole = screen.getByText('Collected from Whole').closest('tr')!;
    expect(whole.textContent).not.toContain('could not read');
    expect(screen.getByText('Added the source Old name')).toBeTruthy();
    expect(screen.getByText('Tested Lab hypervisor')).toBeTruthy();
    expect(screen.getByText('Could not collect from a source since removed')).toBeTruthy();
    expect(document.body.textContent).not.toMatch(/source-[abcd]/);
  });
});

describe('Activity rows the reviews found unworded', () => {
  it('reads each as a sentence, with no action name, setting key or reason code', async () => {
    mockApi({
      'GET /audit': [
        event('a', 'integration.retries_stopped', { name: 'Gateway', reason: 'schedule_off' }),
        event('b', 'collection.schedule_changed', {
          old: { enabled: false, interval_seconds: 900 },
          new: { enabled: true, interval_seconds: 1800 },
        }),
        event('c', 'integration.updated', {
          fields: ['name', 'config.lookback_hours'],
          retest: false,
        }),
        event('d', 'integration.removed', { name: 'Old resolver' }),
        event('e', 'access.open_undone', { domain: 'docs.example', execution: 'applied' }),
        event('f', 'guest.pass_undone', { execution: 'failed' }),
        event('g', 'access.closed', {
          domain: 'files.example',
          reason: 'removed_by_hand',
          execution: 'applied',
        }),
        event('h', 'guest.admit', { execution: 'not_applied' }),
        event('i', 'auth.sent_to_portal', {}),
        event('j', 'integration.nudged', {}),
        event('k', 'made.up_later', {}),
        event('l', 'access.approve_failed', {
          domain: 'shop.example',
          why: 'Nyctr is already changing shop.example at Resolver. Nothing was opened. Try again in a moment.',
        }),
      ],
      'GET /users': [],
      'GET /integrations': [{ id: 'source-c', name: 'Lab hypervisor' } as Integration],
    });
    render(<Activity />);
    const row = async (what: string) => (await screen.findByText(what)).closest('tr')!.textContent;
    expect(await row('Stopped retrying Gateway and showed it as failed')).toContain(
      'scheduled collection was turned off',
    );
    expect(await row('Changed the collection schedule')).toContain('now every 30 minutes');
    expect(await row('Edited the source Lab hypervisor')).toContain('2 fields changed');
    expect(await row('Removed the source Old resolver')).toBeTruthy();
    expect(await row('Access opened while its source was being removed or changed')).toContain(
      'docs.example · taken back out at the source',
    );
    expect(
      await row('A guest pass issued while its source was being removed or changed'),
    ).toContain('could not be ended, so end it at the source by hand');
    expect(await row('Access closed')).toContain(
      'files.example · removed at the source by hand, so nothing was sent',
    );
    expect(await row('Decided to let a waiting guest on')).toContain(
      'nothing changed at the source',
    );
    expect(await row('Was sent to the member portal to sign in')).toBeTruthy();
    expect(await row('Started a collection when the server was asked to')).toBeTruthy();
    expect(await row('Something this version of the page cannot describe')).toBeTruthy();
    expect(await row('Approved a request, and nothing was opened')).toContain(
      'shop.example · Nyctr is already changing shop.example at Resolver. Nothing was opened.',
    );
    expect(document.body.textContent).not.toMatch(/[a-z]+\.[a-z]+_|[a-z]_[a-z]|lookback/);
  });
});

describe('Activity rows about a change at a source', () => {
  it('says no more than the record knows, and never a change that was not applied', async () => {
    const closed = { domain: 'files.example', reason: 'revoked' };
    mockApi({
      'GET /audit': [
        event('a', 'access.opened', { domain: 'new.example', execution: 'applied', owned: true }),
        // Already allowed at the source before the exception: recorded as applied, nothing added.
        event('b', 'access.opened', { domain: 'was.example', execution: 'applied', owned: false }),
        event('c', 'access.opened', { domain: 'demo.example', execution: 'simulated' }),
        event('d', 'access.opened', { domain: 'read.example', execution: 'not_applied' }),
        // A close keeps how the exception was opened; it may have sent nothing.
        event('e', 'access.closed', { ...closed, execution: 'applied' }),
        event('f', 'access.closed', { ...closed, domain: 'sim.example', execution: 'simulated' }),
        event('g', 'access.open_undone', { domain: 'stuck.example', execution: 'failed' }),
        event('h', 'access.open_undone', { domain: 'left.example', execution: 'not_applied' }),
        // Recorded as applied when the guest was already without access and nothing was sent.
        event('i', 'guest.cut', { execution: 'applied', reason: 'Asked to leave' }),
        // Any error: the secret not set, no site found, a timeout. The source may never be asked.
        event('j', 'guest.lock', { execution: 'failed' }),
        event('k', 'guest.pass_issued', { execution: 'simulated', minutes: 60 }),
        event('l', 'guest.pass_ended', { execution: 'applied' }),
        event('m', 'access.approved', { execution: 'applied' }),
        event('n', 'access.denied', { execution: 'not_performed' }),
        event('o', 'made.up_later', { execution: 'applied' }),
        // What an ending did at the source, one row for each thing the record can say.
        ...['removed', 'already_gone', 'kept_for_another', 'not_owned'].map((removal) =>
          event(removal, 'access.closed', {
            domain: `${removal.replace(/_/g, '-')}.example`,
            execution: 'applied',
            removal,
          }),
        ),
        event('p', 'access.close_failed', { domain: 'held.example' }),
        event('q', 'guest.pass_ended', { execution: 'failed' }),
        event('r', 'integration.collection_failed', {
          name: 'Resolver',
          why: 'The source returned HTTP 500.',
          retry_at: '2026-11-13T10:42:00Z',
        }),
        event('s', 'integration.collection_failed', { name: 'Gateway', why: 'Could not connect.' }),
        // An opening the source did not confirm, and how its record ended: here the record does say.
        event('u', 'access.open_unconfirmed', { domain: 'unsure.example', execution: 'failed' }),
        event('v', 'access.closed', {
          domain: 'undone.example',
          reason: 'not_confirmed',
          execution: 'applied',
        }),
        event('w', 'access.closed', {
          domain: 'never.example',
          reason: 'not_confirmed',
          execution: 'not_applied',
          removal: 'nothing_removed',
          looked: 301,
        }),
        event('x', 'access.closed', {
          domain: 'handed.example',
          reason: 'not_confirmed',
          execution: 'not_applied',
          removal: 'kept_for_another',
        }),
        event('y', 'access.close_failed', { domain: 'trying.example', record: true }),
        ...['secret', 'secret_ref', 'missing'].map((reason) =>
          event(reason, 'integration.retries_stopped', { name: `Source ${reason}`, reason }),
        ),
      ],
      'GET /users': [],
      'GET /integrations': [],
    });
    render(<Activity />);
    await screen.findAllByText('Access opened');
    const detail = (text: string) =>
      screen.getByText(text, { selector: 'th' }).closest('tr')!.lastElementChild!.textContent;
    const about = (domain: string) =>
      screen.getByText(new RegExp(`^${domain.replace('.', '\\.')} · `)).textContent;
    expect(about('new.example')).toBe('new.example · allowed at the source');
    expect(about('was.example')).toBe(
      'was.example · already allowed at the source, left as it was',
    );
    expect(about('demo.example')).toBe('demo.example · simulated, nothing was sent to the source');
    expect(about('read.example')).toBe('read.example · nothing changed at the source');
    expect(about('files.example')).toBe(
      'files.example · this record does not say what was sent to the source · ended early by a person',
    );
    expect(about('sim.example')).toBe(
      'sim.example · simulated, nothing was sent to the source · ended early by a person',
    );
    expect(about('stuck.example')).toBe(
      'stuck.example · could not be taken back out, so remove it at the source by hand',
    );
    expect(about('left.example')).toBe(
      'left.example · already allowed at the source, left as it was',
    );
    expect(about('unsure.example')).toBe(
      'unsure.example · the opening could not be confirmed, so it may be open there',
    );
    // A record kept before the ending recorded its word says it from the outcome; later ones from the word.
    expect(about('undone.example')).toBe('undone.example · removed at the source');
    expect(about('never.example')).toBe(
      'never.example · nothing was removed at the source · settled 5 minutes after the attempt',
    );
    expect(about('handed.example')).toBe(
      'handed.example · left at the source, another open exception still needs it',
    );
    expect(about('trying.example')).toBe(
      'trying.example · could not be checked or removed at the source, so it stays listed as not confirmed',
    );
    // Never "Access closed" or "could not be closed" for something that was never access.
    const named = (domain: string) =>
      screen.getByText(domain, { exact: false }).closest('tr')!.textContent;
    for (const domain of ['undone.example', 'never.example', 'handed.example'])
      expect(named(domain)).toContain('Settled an opening that was never confirmed');
    expect(named('trying.example')).toContain(
      'Could not settle an opening that was never confirmed',
    );
    expect(detail('Cut a guest off')).toBe('without access at the source · Asked to leave');
    // A headline reads as done only when the record says applied.
    expect(detail('Tried to lock a guest out')).toBe('did not go through');
    expect(detail('Tried to end a guest pass')).toBe('did not go through');
    expect(detail('Simulated: issue a guest pass')).toBe(
      'simulated, nothing was sent to the source · 60 min',
    );
    expect(screen.getByText('Simulated: open access', { selector: 'th' })).toBeTruthy();
    expect(screen.getByText('Decided to open access', { selector: 'th' })).toBeTruthy();
    expect(screen.getByText('Simulated: close access', { selector: 'th' })).toBeTruthy();
    expect(screen.queryByText('Locked a guest out')).toBeNull();
    expect(about('removed.example')).toBe('removed.example · removed at the source');
    expect(about('already-gone.example')).toMatch(/nothing to remove, the entry was already gone/);
    expect(about('kept-for-another.example')).toMatch(/another open exception still needs it/);
    expect(about('not-owned.example')).toMatch(/nothing to remove, the entry was not Nyctr's$/);
    expect(detail('Access could not be closed')).toBe(
      'held.example · could not be removed at the source, so it is still open',
    );
    expect(detail('Could not collect from Resolver')).toMatch(
      /^The source returned HTTP 500\. · next try at \d/,
    );
    expect(detail('Could not collect from Gateway')).toBe('Could not connect.');
    expect(detail('Ended a guest pass')).toBe('ended at the source');
    expect(detail('Approved a request')).toBe('allowed at the source');
    expect(detail('Said no to a request')).toBe('');
    // An action this page does not know claims nothing about the source.
    expect(detail('Something this version of the page cannot describe')).toBe('');
    expect(detail('Stopped retrying Source secret and showed it as failed')).toBe(
      'its secret is no longer set on the server',
    );
    expect(detail('Stopped retrying Source secret_ref and showed it as failed')).toBe(
      'the name of its secret on the server is not a valid one',
    );
    expect(detail('Stopped retrying Source missing and showed it as failed')).toBe(
      'the source is no longer there',
    );
    expect(document.body.textContent).not.toMatch(/changed at the source ·|the source refused/);
    expect(document.body.textContent).toContain('a sign-in that failed');
  });
});

describe('Activity for an ending that could not ask the source', () => {
  it('says no removal was tried, only that nothing was ended', async () => {
    mockApi({
      'GET /audit': [event('a', 'access.close_failed', { domain: 'unasked.example', asked: true })],
      'GET /users': [],
      'GET /integrations': [],
    });
    render(<Activity />);
    expect((await screen.findByText(/^unasked\.example · /)).textContent).toBe(
      'unasked.example · the source could not be asked whether the entry is there, so nothing was ended and it is still open',
    );
  });
});

describe('Activity rows about the model', () => {
  it('says the model was changed or tested and how the test went, never a setting key', async () => {
    const about = (id: string, action: string, details: Record<string, unknown>) => ({
      ...event(id, action, details),
      target_id: 'model_connection',
    });
    mockApi({
      'GET /audit': [
        about('a', 'model.changed', {
          old: { endpoint: '', model: '', secret_ref: '', source: 'none' },
          new: {
            endpoint: 'https://llm.example:8443/private/v1',
            model: 'local/reasoner',
            secret_ref: 'NYCTR_MODEL_SECRET_MAIN',
            trace: 'proxy_body',
            timeout_seconds: 30,
          },
        }),
        about('g', 'model.changed', { new: { endpoint: 'not an address', model: 'local/other' } }),
        about('b', 'model.tested', { outcome: 'reachable', status: null }),
        about('c', 'model.tested', { outcome: 'refused', status: 401 }),
        about('d', 'model.tested', { outcome: 'not_reachable', status: null }),
        about('e', 'model.tested', { outcome: 'wrong_shape', status: null }),
        about('f', 'model.tested', { outcome: 'too_slow', status: null }),
      ],
      'GET /users': [],
      'GET /integrations': [],
    });
    // A browser from before late 2023 has no URL.canParse: the page must draw without it.
    const canParse = URL.canParse;
    Object.defineProperty(URL, 'canParse', { value: undefined, configurable: true });
    try {
      render(<Activity />);
      const [changed, unread] = (await screen.findAllByText('Changed the model connection')).map(
        (row) => row.closest('tr')!.textContent,
      );
      expect(changed).toContain('now local/reasoner at llm.example:8443');
      // An address that cannot be read names no server, and breaks nothing.
      expect(unread).toContain('now local/other');
      expect(unread).not.toContain(' at ');
    } finally {
      Object.defineProperty(URL, 'canParse', { value: canParse, configurable: true });
    }
    const tests = screen
      .getAllByText('Tested the model')
      .map((row) => row.closest('tr')!.textContent);
    expect(tests[0]).toContain('the model answered');
    expect(tests[1]).toContain('the endpoint refused (HTTP 401)');
    expect(tests[2]).toContain('the endpoint could not be reached');
    expect(tests[3]).toContain('the answer was not what a chat endpoint gives');
    expect(tests[4]).toContain('no answer came within the time limit');
    expect(document.body.textContent).not.toMatch(
      /[a-z]_[a-z]|NYCTR_|private|https:|not an address/,
    );
  });
});

describe('Activity when source names are unavailable', () => {
  it('never calls a source removed until the list loads, and offers to try again', async () => {
    let fail = true;
    mockApi({
      'GET /audit': [
        event('c', 'integration.diagnosed', {}),
        event('d', 'integration.collected', {}),
      ],
      'GET /users': [],
      'GET /integrations': () =>
        fail
          ? { __status: 500, detail: 'Unavailable' }
          : [{ id: 'source-c', name: 'Lab hypervisor' } as Integration],
    });
    render(<Activity />);
    expect(await screen.findByText('Source names could not be loaded.')).toBeTruthy();
    expect(screen.getByText('Tested a source')).toBeTruthy();
    expect(screen.getByText('Collected from a source')).toBeTruthy();
    expect(document.body.textContent).not.toContain('since removed');
    fail = false;
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('Tested Lab hypervisor')).toBeTruthy();
    expect(screen.getByText('Collected from a source since removed')).toBeTruthy();
    expect(screen.queryByText('Source names could not be loaded.')).toBeNull();
  });
});

describe('Activity rows about a sign-in tie', () => {
  it('says whose tie ended, on which device and why, and never that a conflict was a tie', async () => {
    const tie = (
      id: string,
      action: string,
      details: Record<string, unknown>,
      actor = 'admin',
    ) => ({
      ...event(id, action, details),
      actor_id: actor as string | null,
      target_id: 'device-1',
    });
    mockApi({
      'GET /audit': [
        tie('a', 'presence.conflict', { device_name: 'Workstation' }, 'kim'),
        tie('b', 'presence.tied', { device_name: 'Front desk tablet' }, 'kim'),
        tie('c', 'presence.ended', {
          user_id: 'kim',
          device_name: 'Front desk tablet',
          because: 'switched_off',
        }),
        tie('d', 'presence.ended', {
          user_id: 'sam',
          device_name: 'Laptop',
          because: 'switched_off',
        }),
        tie('e', 'presence.ended', { user_id: 'kim', device_name: 'Phone', because: 'assignment' }),
        tie('f', 'presence.ended', { user_id: 'sam', device_name: 'Old phone', because: 'lapsed' }),
        tie('g', 'presence.ended', {
          user_id: 'gone',
          device_name: 'Printer',
          because: 'device_removed',
        }),
        tie('h', 'presence.ended', { user_id: 'kim', device_name: 'Tablet' }, 'kim'),
        tie('i', 'presence.ended', { user_id: 'sam', device_name: 'Radio', because: 'new_code' }),
      ],
      'GET /users': [
        { id: 'admin', name: 'Alex' },
        { id: 'kim', name: 'Kim' },
        { id: 'sam', name: 'Sam' },
      ],
      'GET /integrations': [],
    });
    render(<Activity />);
    const conflict = (
      await screen.findByText('Signed in on a device and was not tied to it')
    ).closest('tr')!;
    expect(conflict.textContent).toContain('Workstation');
    expect(document.body.textContent).not.toMatch(/tied to someone else/);
    expect(
      screen.getByText('Signed in on a device and was tied to it').closest('tr')!.textContent,
    ).toContain('Front desk tablet');
    const ended = screen
      .getAllByText('Ended a tie between a person and a device')
      .map((cell) => cell.closest('tr')!.querySelector('td:last-child')!.textContent);
    expect(ended).toEqual([
      "Kim's tie to Front desk tablet · recognition was switched off",
      "Sam's tie to Laptop · recognition was switched off",
      "Kim's tie to Phone · an administrator changed who the device is for",
      "Sam's tie to Old phone · nobody signed in on it for 30 days",
      "a person's tie to Printer · the device is no longer in the inventory",
      "Kim's tie to Tablet",
      "Sam's tie to Radio · for a reason this version of the page cannot describe",
    ]);
    // The search finds a row by the person or the device it is about.
    fireEvent.change(screen.getByPlaceholderText('Find an action, person or address'), {
      target: { value: 'old phone' },
    });
    expect(screen.getAllByText('Ended a tie between a person and a device')).toHaveLength(1);
  });
});

describe('Activity when a collection stopped short', () => {
  it('says why that collection stopped, and does not call every one a restart', async () => {
    mockApi({
      'GET /audit': [
        event('a', 'integration.collection_interrupted', {
          name: 'Office DNS',
          why: 'The last collection was cut short by a restart.',
        }),
        event('b', 'integration.collection_interrupted', {
          name: 'Office DNS',
          why: 'No sign of life from the copy that was collecting.',
        }),
        event('c', 'integration.collection_interrupted', {
          name: 'Office DNS',
          why: 'The last collection was stopped.',
        }),
      ],
      'GET /users': [],
      'GET /integrations': [],
    });
    render(<Activity />);
    const rows = (await screen.findAllByText('Stopped collecting from Office DNS')).map((cell) =>
      cell.closest('tr')!,
    );
    expect(rows).toHaveLength(3);
    expect(rows[0].textContent).toContain('The last collection was cut short by a restart.');
    expect(rows[1].textContent).toContain('No sign of life from the copy that was collecting.');
    expect(rows[1].textContent).not.toContain('restart');
    expect(rows[2].textContent).toContain('The last collection was stopped.');
    expect(rows[2].textContent).not.toContain('restart');
    expect(document.body.textContent).not.toContain('integration.collection_interrupted');
  });
});

describe('Activity rows about saved keys', () => {
  it('words Forget, Re-encrypt and Make a new key, with no path, key or action name', async () => {
    mockApi({
      'GET /audit': [
        event('a', 'secrets.forgotten', {
          integration: 2,
          model: 1,
          notices: 1,
          file: 'set aside',
        }),
        event('b', 'secrets.reencrypted', { source: 'server' }),
        event('c', 'secrets.key_created', { source: 'generated' }),
        event('d', 'secrets.forgotten', {
          integration: 0,
          model: 0,
          notices: 0,
          file: 'none to set aside',
        }),
      ],
      'GET /users': [{ id: 'admin', name: 'Alex' }],
      'GET /integrations': [],
    });
    render(<Activity />);
    const forgotten = (await screen.findAllByText('Removed every saved key'))[0].closest('tr')!;
    expect(forgotten.textContent).toContain(
      '4 saved keys removed · the old key file was set aside',
    );
    expect(screen.getByText('Re-encrypted every saved key with the new key')).toBeTruthy();
    expect(screen.getByText('Made a new key for saved keys')).toBeTruthy();
    const none = screen.getAllByText('Removed every saved key')[1].closest('tr')!;
    expect(none.textContent).toContain('0 saved keys removed · there was no key file to set aside');
    expect(document.body.textContent).not.toMatch(/cannot describe|secrets\.|\.key/);
  });

  it('says a key was replaced instead of "0 fields changed"', async () => {
    mockApi({
      'GET /audit': [
        event('a', 'integration.updated', {
          name: 'Office DNS',
          fields: [],
          credential: 'stored',
          key_action: 'replaced',
        }),
        event('b', 'notices.changed', {
          credential: 'stored',
          key_action: 'replaced',
          address: 'https://hook.example',
        }),
        event('c', 'model.changed', { credential: 'stored', key_action: 'removed' }),
        event('d', 'integration.updated', {
          name: 'Gateway',
          fields: ['name'],
          key_action: 'kept',
        }),
      ],
      'GET /users': [{ id: 'admin', name: 'Alex' }],
      'GET /integrations': [],
    });
    render(<Activity />);
    const source = (await screen.findByText('Edited the source Office DNS')).closest('tr')!;
    expect(source.textContent).toContain('a key was replaced');
    expect(source.textContent).not.toContain('0 fields');
    const notices = screen.getByText('Changed where notices are sent').closest('tr')!;
    expect(notices.textContent).toContain('a key was replaced');
    expect(screen.getByText('Changed the model connection').closest('tr')!.textContent).toContain(
      'a key was removed',
    );
    const kept = screen.getByText('Edited the source Gateway').closest('tr')!;
    expect(kept.textContent).toContain('1 field changed');
    expect(kept.textContent).not.toContain('key was');
  });

  it('says a key was saved for a first save and replaced only when one was there', async () => {
    mockApi({
      'GET /audit': [
        event('a', 'integration.created', {
          name: 'Office DNS',
          credential: 'stored',
          key_action: 'saved',
        }),
        event('b', 'model.changed', { credential: 'stored', key_action: 'saved' }),
        event('c', 'notices.changed', {
          credential: 'stored',
          key_action: 'replaced',
          address: 'https://hook.example',
        }),
      ],
      'GET /users': [{ id: 'admin', name: 'Alex' }],
      'GET /integrations': [],
    });
    render(<Activity />);
    const source = (await screen.findByText('Added the source Office DNS')).closest('tr')!;
    expect(source.textContent).toContain('a key was saved');
    expect(source.textContent).not.toContain('replaced');
    const model = screen.getByText('Changed the model connection').closest('tr')!;
    expect(model.textContent).toContain('a key was saved');
    const notices = screen.getByText('Changed where notices are sent').closest('tr')!;
    expect(notices.textContent).toContain('a key was replaced');
  });
});
