import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setCsrfToken } from '../api';
import { mockApi } from '../test/mock-api';
import { NoticesPanel } from './NoticesPanel';

const empty = {
  target: '',
  secret_ref: '',
  unsigned: true,
  signing:
    'Notices are sent without a signature. Paste a signing secret, or name one on the server.',
  problem: null,
  editable: true,
  hosts: [],
  recent: [],
  credential: {
    source: 'none' as 'stored' | 'server' | 'none',
    saved: false,
    saved_at: null,
    saved_by: null,
    revision: null,
    problem: null,
  },
};

const withRev = (revision: string) => ({
  target: 'https://hooks.example',
  secret_ref: '',
  unsigned: false,
  signing: 'Signed.',
  problem: null,
  editable: true,
  hosts: [] as string[],
  recent: [] as { id: string; kind: string; state: string; words: string }[],
  credential: {
    source: 'stored' as const,
    saved: true,
    saved_at: '2026-11-16T12:00:00Z',
    saved_by: '8a6e0f8e-1111-4222-8333-944455556666',
    revision,
    problem: null,
  },
});

const savedKey = {
  ...empty,
  target: 'https://hooks.example',
  unsigned: false,
  signing: 'Notices are signed with a saved key. The key stays in Nyctr.',
  credential: {
    source: 'stored' as const,
    saved: true,
    saved_at: '2026-11-16T12:00:00Z',
    saved_by: 'Sam',
    revision: 'rev-1',
    problem: null,
  },
};

beforeEach(() => setCsrfToken('csrf'));
afterEach(() => {
  cleanup();
  setCsrfToken('');
  localStorage.clear();
  sessionStorage.clear();
  vi.unstubAllGlobals();
});

describe('the Notices card in Setup', () => {
  it('says a notice is unsigned until a secret is named, and saves the address', async () => {
    let current = empty;
    const calls = mockApi({
      'GET /notices': () => current,
      'PUT /notices': (body: unknown) => {
        current = {
          ...empty,
          ...(body as object),
          unsigned: (body as { credential: string }).credential === 'none',
          signing: 'Notices are signed with the secret named here. The secret stays on the server.',
          credential: {
            source: 'server' as const,
            saved: false,
            saved_at: null,
            saved_by: null,
            revision: null,
            problem: null,
          },
        };
        return current;
      },
      'POST /notices/test': () => ({
        ...current,
        recent: [{ id: 'n1', kind: 'test', state: 'sent', words: 'Sent.' }],
      }),
    });
    const user = userEvent.setup();
    render(<NoticesPanel />);
    expect(
      await screen.findByText(/Paste a signing secret, or name one on the server/),
    ).toBeDefined();
    expect(screen.queryByText(/Name a secret to sign them/)).toBeNull();
    expect(screen.getByText(/Only a public HTTPS address/)).toBeDefined();
    expect((screen.getByRole('button', { name: 'Test' }) as HTMLButtonElement).disabled).toBe(true);
    await user.type(await screen.findByLabelText(/^Address/), 'https://hooks.example/nyctr');
    await user.selectOptions(screen.getByLabelText(/^Signing/, { selector: 'select' }), 'server');
    await user.type(screen.getByLabelText(/^Name of the secret/), 'NYCTR_NOTICE_SECRET_MAIN');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved.')).toBeDefined();
    expect(calls.filter((call) => call.method === 'PUT').map((call) => call.body)).toEqual([
      {
        target: 'https://hooks.example/nyctr',
        secret_ref: 'NYCTR_NOTICE_SECRET_MAIN',
        credential: 'server',
        key_action: 'keep',
      },
    ]);
    await user.click(screen.getByRole('button', { name: 'Test' }));
    expect(await screen.findAllByText('Sent.')).not.toHaveLength(0);
    expect(calls.some((call) => call.method === 'POST' && call.path === '/notices/test')).toBe(
      true,
    );
  });

  it('shows a failed test as an alert, and names the kind and time of a send', async () => {
    const current = {
      ...empty,
      target: 'https://hooks.example',
      recent: [],
    };
    mockApi({
      'GET /notices': () => current,
      'POST /notices/test': () => ({
        ...current,
        recent: [
          {
            id: 'n1',
            kind: 'test',
            state: 'gave_up',
            at: '2026-11-16T12:00:00Z',
            words: 'The server refused the notice, so Nyctr will not try again.',
          },
        ],
      }),
    });
    const user = userEvent.setup();
    render(<NoticesPanel />);
    const test = await screen.findByRole('button', { name: 'Test' });
    await waitFor(() => expect((test as HTMLButtonElement).disabled).toBe(false));
    await user.click(test);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('refused the notice');
    expect(screen.queryByRole('status')).toBeNull();
    const item = screen.getByRole('listitem');
    expect(item.textContent).toContain('Test');
    expect(item.querySelector('time')?.getAttribute('dateTime')).toBe('2026-11-16T12:00:00Z');
    expect(screen.getByText('The last few sends')).toBeDefined();
  });

  it('keeps an address typed while a test is still sending', async () => {
    let release: (value: unknown) => void = () => {};
    const pending = new Promise((resolve) => {
      release = resolve;
    });
    const current = {
      ...empty,
      target: 'https://hooks.example',
      unsigned: false,
      credential: { ...empty.credential, source: 'server' as const },
    };
    mockApi({
      'GET /notices': () => current,
      'POST /notices/test': () => pending,
    });
    const user = userEvent.setup();
    render(<NoticesPanel />);
    const address = await screen.findByLabelText(/^Address/);
    await waitFor(() => expect((address as HTMLInputElement).value).toBe('https://hooks.example'));
    const test = screen.getByRole('button', { name: 'Test' });
    await waitFor(() => expect((test as HTMLButtonElement).disabled).toBe(false));
    await user.click(test);
    await user.type(address, '/more');
    await user.type(screen.getByLabelText(/^Name of the secret/), 'NYCTR_NOTICE_SECRET_LATER');
    release({
      ...current,
      recent: [{ id: 'n1', kind: 'test', state: 'sent', words: 'Sent.' }],
    });
    expect(await screen.findByRole('status')).toBeDefined();
    expect((screen.getByLabelText(/^Address/) as HTMLInputElement).value).toBe(
      'https://hooks.example/more',
    );
    expect((screen.getByLabelText(/^Name of the secret/) as HTMLInputElement).value).toBe(
      'NYCTR_NOTICE_SECRET_LATER',
    );
  });

  it('reads the test when a newer send of another kind is first', async () => {
    const current = { ...empty, target: 'https://hooks.example' };
    mockApi({
      'GET /notices': () => current,
      'POST /notices/test': () => ({
        ...current,
        recent: [
          {
            id: 'stuck',
            kind: 'lease_stuck',
            state: 'sent',
            at: '2026-11-16T12:05:00Z',
            words: 'Sent.',
          },
          {
            id: 'n1',
            kind: 'test',
            state: 'gave_up',
            at: '2026-11-16T12:00:00Z',
            words: 'The server refused the notice, so Nyctr will not try again.',
          },
        ],
      }),
    });
    const user = userEvent.setup();
    render(<NoticesPanel />);
    const test = await screen.findByRole('button', { name: 'Test' });
    await waitFor(() => expect((test as HTMLButtonElement).disabled).toBe(false));
    await user.click(test);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('refused the notice');
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('says when the test is missing from the last few sends', async () => {
    const current = { ...empty, target: 'https://hooks.example' };
    mockApi({
      'GET /notices': () => current,
      'POST /notices/test': () => ({
        ...current,
        recent: [
          {
            id: 'stuck',
            kind: 'lease_stuck',
            state: 'sent',
            words: 'Sent.',
          },
        ],
      }),
    });
    const user = userEvent.setup();
    render(<NoticesPanel />);
    const test = await screen.findByRole('button', { name: 'Test' });
    await waitFor(() => expect((test as HTMLButtonElement).disabled).toBe(false));
    await user.click(test);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('The test is not among the last few sends.');
  });

  it('shows a saved key without its value, and sends a replacement only when one is typed', async () => {
    const calls = mockApi({
      'GET /notices': () => savedKey,
      'PUT /notices': () => ({
        ...savedKey,
        credential: { ...savedKey.credential, revision: 'rev-2' },
      }),
    });
    const user = userEvent.setup();
    render(<NoticesPanel />);
    expect(await screen.findByText(/Key saved/)).toBeDefined();
    expect(screen.getByText(/by Sam/)).toBeDefined();
    expect(screen.queryByLabelText(/^Signing secret/)).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Replace key' }));
    const field = screen.getByLabelText(/^Signing secret/) as HTMLInputElement;
    expect(field.value).toBe('');
    expect(field.type).toBe('password');
    expect(field.autocomplete).toBe('new-password');
    await user.type(field, 'fabricated-notice-key-typed');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved.')).toBeDefined();
    expect(calls.filter((call) => call.method === 'PUT').map((call) => call.body)).toEqual([
      {
        target: 'https://hooks.example',
        secret_ref: '',
        credential: 'stored',
        key_action: 'replace',
        api_key: 'fabricated-notice-key-typed',
        expected_secret_revision: 'rev-1',
      },
    ]);
    expect(screen.queryByLabelText(/^Signing secret/)).toBeNull();
    expect(document.body.textContent).not.toContain('fabricated-notice-key-typed');
  });

  it('removes the saved key only when the administrator chooses not to sign', async () => {
    const calls = mockApi({
      'GET /notices': () => savedKey,
      'PUT /notices': () => ({
        ...empty,
        target: 'https://hooks.example',
      }),
    });
    const user = userEvent.setup();
    render(<NoticesPanel />);
    await screen.findByText(/Key saved/);
    await user.selectOptions(screen.getByLabelText(/^Signing/, { selector: 'select' }), 'none');
    expect(screen.queryByLabelText(/^Signing secret/)).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved.')).toBeDefined();
    expect(calls.filter((call) => call.method === 'PUT').map((call) => call.body)).toEqual([
      {
        target: 'https://hooks.example',
        secret_ref: '',
        credential: 'none',
        key_action: 'remove',
        expected_secret_revision: 'rev-1',
      },
    ]);
  });

  it('reloads after a conflict and does not send the secret again', async () => {
    const calls = mockApi({
      'GET /notices': () => savedKey,
      'PUT /notices': () => ({
        __status: 409,
        detail: 'Someone else saved this first. Reload and try again.',
      }),
    });
    const user = userEvent.setup();
    render(<NoticesPanel />);
    await user.click(await screen.findByRole('button', { name: 'Replace key' }));
    const field = await screen.findByLabelText(/^Signing secret/);
    await user.type(field, 'fabricated-notice-key-typed');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Someone else saved this first. Try again.')).toBeDefined();
    expect(screen.queryByText(/Reload and try again/)).toBeNull();
    await waitFor(() => expect(calls.filter((call) => call.method === 'GET')).toHaveLength(2));
    expect(calls.filter((call) => call.method === 'PUT')).toHaveLength(1);
    expect(screen.queryByLabelText(/^Signing secret/)).toBeNull();
  });

  it('drops a typed secret when the choice changes, and does not store it in the browser', async () => {
    mockApi({ 'GET /notices': () => savedKey });
    const user = userEvent.setup();
    const view = render(<NoticesPanel />);
    await user.click(await screen.findByRole('button', { name: 'Replace key' }));
    const field = (await screen.findByLabelText(/^Signing secret/)) as HTMLInputElement;
    await user.type(field, 'fabricated-notice-key-typed');
    expect(JSON.stringify(localStorage)).not.toContain('fabricated-notice-key-typed');
    expect(JSON.stringify(sessionStorage)).not.toContain('fabricated-notice-key-typed');
    await user.selectOptions(screen.getByLabelText(/^Signing/, { selector: 'select' }), 'none');
    await user.selectOptions(screen.getByLabelText(/^Signing/, { selector: 'select' }), 'stored');
    await user.click(screen.getByRole('button', { name: 'Replace key' }));
    expect((screen.getByLabelText(/^Signing secret/) as HTMLInputElement).value).toBe('');
    view.unmount();
    render(<NoticesPanel />);
    await user.click(await screen.findByRole('button', { name: 'Replace key' }));
    expect(((await screen.findByLabelText(/^Signing secret/)) as HTMLInputElement).value).toBe('');
  });

  it('after one save, a 409 reload gives the next replace the new revision', async () => {
    let serverRev = 'rev-1';
    let puts = 0;
    const calls = mockApi({
      'GET /notices': () => withRev(serverRev),
      'PUT /notices': () => {
        puts += 1;
        if (puts === 1) return withRev('rev-1');
        if (puts === 2) {
          serverRev = 'rev-2';
          return { __status: 409, detail: 'Someone else saved this first. Reload and try again.' };
        }
        return withRev('rev-3');
      },
    });
    const user = userEvent.setup();
    render(<NoticesPanel />);
    const address = await screen.findByLabelText(/^Address/);
    await user.clear(address);
    await user.type(address, 'https://hooks.example/two');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByText('Saved.');
    await user.click(screen.getByRole('button', { name: 'Replace key' }));
    await user.type(screen.getByLabelText(/^Signing secret/), 'fabricated-one');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByText('Someone else saved this first. Try again.');
    expect(screen.queryByText(/Reload and try again/)).toBeNull();
    await waitFor(() => expect(calls.filter((call) => call.method === 'GET')).toHaveLength(2));
    await user.click(screen.getByRole('button', { name: 'Replace key' }));
    await user.type(screen.getByLabelText(/^Signing secret/), 'fabricated-two');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(calls.filter((call) => call.method === 'PUT')).toHaveLength(3));
    const third = calls.filter((call) => call.method === 'PUT')[2].body as Record<string, string>;
    expect(third.expected_secret_revision).toBe('rev-2');
  });

  it("does not preselect don't sign on a fresh card", async () => {
    mockApi({
      'GET /notices': () => ({ ...empty, target: '', unsigned: true }),
    });
    render(<NoticesPanel />);
    const select = (await screen.findByLabelText(/^Signing/, {
      selector: 'select',
    })) as HTMLSelectElement;
    expect(select.value).toBe('stored');
  });

  it('stacks the saved key chip so the date and the name stay together', async () => {
    mockApi({ 'GET /notices': () => savedKey });
    render(<NoticesPanel />);
    const label = await screen.findByText('Key saved');
    const chip = label.closest('.notice-key');
    expect(chip).not.toBeNull();
    expect(chip!.children).toHaveLength(2);
    expect(chip!.children[1].querySelector('time')).not.toBeNull();
    expect(chip!.children[1].textContent).toMatch(/by Sam/);
  });

  it('names a person on the chip and hides an account id', async () => {
    mockApi({ 'GET /notices': () => withRev('rev-1') });
    render(<NoticesPanel />);
    await screen.findByText(/Key saved/);
    expect(screen.getByText(/by an administrator/)).toBeDefined();
    expect(document.body.textContent).not.toContain('8a6e0f8e-1111-4222-8333-944455556666');
  });

  it('never shows an email as who saved the key', async () => {
    mockApi({
      'GET /notices': () => ({
        ...savedKey,
        credential: { ...savedKey.credential, saved_by: 'sam@example.test' },
      }),
    });
    render(<NoticesPanel />);
    await screen.findByText('Key saved');
    expect(screen.getByText(/by an administrator/)).toBeDefined();
    expect(document.body.textContent).not.toContain('sam@example.test');
  });

  it('says the key is saved but not usable when saved keys are locked, like the Model and Source chips', async () => {
    const reason = 'Saved keys are locked. Ask whoever runs Nyctr to restore the key file.';
    mockApi({
      'GET /notices': () => ({
        ...savedKey,
        problem: reason,
        credential: { ...savedKey.credential, problem: reason },
      }),
    });
    render(<NoticesPanel />);
    const label = await screen.findByText('Key saved, but not usable');
    expect(screen.queryByText('Key saved')).toBeNull();
    const chip = label.closest('.key-chip')!;
    expect(chip.classList.contains('problem')).toBe(true);
    expect(chip.querySelector('svg')).not.toBeNull();
  });

  it('shows the green check chip when the key is usable', async () => {
    mockApi({ 'GET /notices': () => savedKey });
    render(<NoticesPanel />);
    const chip = (await screen.findByText('Key saved')).closest('.key-chip')!;
    expect(chip.classList.contains('problem')).toBe(false);
    expect(chip.querySelector('svg')).not.toBeNull();
  });

  it('has Replace key and Remove key, and removes the key with the same request the choice makes', async () => {
    const calls = mockApi({
      'GET /notices': () => savedKey,
      'PUT /notices': () => ({ ...empty, target: 'https://hooks.example' }),
    });
    const user = userEvent.setup();
    render(<NoticesPanel />);
    await screen.findByText('Key saved');
    expect(screen.getByRole('button', { name: 'Replace key' })).toBeDefined();
    await user.click(screen.getByRole('button', { name: 'Remove key' }));
    expect(screen.getByText('The saved key will be deleted when you save.')).toBeDefined();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved.')).toBeDefined();
    expect(calls.filter((call) => call.method === 'PUT').map((call) => call.body)).toEqual([
      {
        target: 'https://hooks.example',
        secret_ref: '',
        credential: 'none',
        key_action: 'remove',
        expected_secret_revision: 'rev-1',
      },
    ]);
  });

  it('goes back to the saved key when Keep the saved key is pressed', async () => {
    mockApi({ 'GET /notices': () => savedKey });
    const user = userEvent.setup();
    render(<NoticesPanel />);
    await user.click(await screen.findByRole('button', { name: 'Replace key' }));
    await user.type(screen.getByLabelText(/^Signing secret/), 'fabricated-notice-key-typed');
    await user.click(screen.getByRole('button', { name: 'Keep the saved key' }));
    expect(screen.queryByLabelText(/^Signing secret/)).toBeNull();
    expect(screen.getByRole('button', { name: 'Replace key' })).toBeDefined();
    expect((screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('shows the saved date the way the Model and Source cards do', async () => {
    mockApi({ 'GET /notices': () => savedKey });
    render(<NoticesPanel />);
    await screen.findByText('Key saved');
    expect(document.body.textContent).toContain('Saved 16 Nov 2026');
  });

  it('disables Replace key and Remove key in the demo, where nothing can be saved', async () => {
    mockApi({ 'GET /notices': () => ({ ...savedKey, editable: false }) });
    render(<NoticesPanel />);
    await screen.findByText('Key saved');
    expect(
      (screen.getByRole('button', { name: 'Replace key' }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect((screen.getByRole('button', { name: 'Remove key' }) as HTMLButtonElement).disabled).toBe(
      true,
    );
  });
});
