import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthProvider } from '../auth';
import { setCsrfToken } from '../api';
import { mockApi } from '../test/mock-api';
import { modelConnected, modelFixture, modelWithKey } from '../test/model';
import type { ModelConnection } from '../types';
import { ModelPanel } from './ModelPanel';

const CANARY = 'canary-KEY-0123456789abcdef';
const STALE = 'Someone else saved this first. Reload and try again.';
const LOCKED = 'Saved keys are locked. Ask whoever runs Nyctr to restore the key file.';
const me = {
  id: 'admin-1',
  email: 'a@example.test',
  name: 'A',
  role: 'admin',
  csrf_token: 'csrf',
  mode: 'live',
};
type Answer = ModelConnection | { __status: number; detail: string };

/** The card over a fabricated connection. A save answers with the next queued answer, or applies the body. */
function open(first: ModelConnection, saves: Answer[] = []) {
  let current = first;
  const fresh: (ModelConnection | Error)[] = [];
  const calls = mockApi({
    'GET /auth/me': me,
    'GET /model': () => {
      const next = fresh.shift();
      if (next instanceof Error) throw next;
      return next ?? current;
    },
    'PUT /model': () => {
      const next = saves.shift();
      if (next && '__status' in next) return next;
      current = next ?? current;
      return current;
    },
    'POST /model/test': { outcome: 'reachable', status: null },
  });
  const view = render(
    <AuthProvider>
      <ModelPanel />
    </AuthProvider>,
  );
  return { calls, fresh, view, user: userEvent.setup() };
}

const puts = (calls: { method: string; body: unknown }[]) =>
  calls.filter((c) => c.method === 'PUT').map((c) => c.body as Record<string, unknown>);
const radio = (name: string) => screen.findByRole('radio', { name }) as Promise<HTMLInputElement>;
const password = () => document.querySelector<HTMLInputElement>('input[type="password"]');
const button = (name: string) => screen.getByRole('button', { name }) as HTMLButtonElement;

beforeEach(() => setCsrfToken('csrf'));
afterEach(() => {
  cleanup();
  setCsrfToken('');
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.localStorage.clear();
  window.sessionStorage.clear();
  window.location.hash = '';
});

describe('the key choices on the Model card', () => {
  it('offers a typed key, a server secret and no key, and the server’s key only where one applies', async () => {
    open(modelFixture());
    await radio('Type the key here');
    expect(screen.getByRole('group', { name: /Where the model's key comes from/ })).toBeDefined();
    expect(
      screen.getAllByRole('radio').map((r) => (r as HTMLInputElement).labels?.[0].textContent),
    ).toEqual(['Type the key here', 'Use a server secret', 'No key']);
    expect(((await radio('No key')) as HTMLInputElement).checked).toBe(true);
    cleanup();
    open(modelConnected({ source: 'deployment', key: 'server', secret_ref: '' }));
    expect(await radio('Use the key set on the server')).toBeDefined();
  });

  it('opens on the choice in force, and the choices can be reached and changed from the keyboard', async () => {
    const { user } = open(modelConnected());
    expect((await radio('Use a server secret')).checked).toBe(true);
    (await radio('Use a server secret')).focus();
    await user.keyboard('{ArrowUp}');
    expect((await radio('Type the key here')).checked).toBe(true);
    expect(password()).not.toBeNull();
  });

  it('can be changed in no way in the demo workspace', async () => {
    open(modelFixture({ editable: false, hosts: [] }));
    expect((await radio('Type the key here')).matches(':disabled')).toBe(true);
  });
});

describe('typing the model’s key', () => {
  it('gives an empty, masked field that never autocompletes, and sends the key once, with no revision', async () => {
    const { calls, user } = open(modelFixture(), [modelWithKey()]);
    await user.type(await screen.findByLabelText(/^Endpoint/), 'https://llm.example/v1');
    await user.type(screen.getByLabelText(/^Model/), 'local/reasoner');
    await user.click(await radio('Type the key here'));
    const field = password()!;
    expect(field.value).toBe('');
    expect(field.type).toBe('password');
    expect(field.getAttribute('autocomplete')).toBe('new-password');
    expect(field.labels?.[0].textContent).toMatch(/^Key/);
    await user.type(field, CANARY);
    expect(button('Test').disabled).toBe(true);
    await user.click(button('Save'));
    await screen.findByText(/^Saved\. Press Test/);
    expect(puts(calls)).toEqual([
      expect.objectContaining({ credential: 'stored', key_action: 'replace', api_key: CANARY }),
    ]);
    expect(puts(calls)[0]).not.toHaveProperty('expected_secret_revision');
    expect(puts(calls)[0].secret_ref).toBe('');
    // After the save the key is gone from the card, the page address and browser storage.
    expect(password()).toBeNull();
    expect(document.body.innerHTML).not.toContain(CANARY);
    expect(window.location.href).not.toContain(CANARY);
    expect(JSON.stringify({ ...window.localStorage })).not.toContain(CANARY);
    expect(JSON.stringify({ ...window.sessionStorage })).not.toContain(CANARY);
  });

  it('never puts the key in a log line', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => undefined),
    );
    const { user } = open(modelFixture(), [{ __status: 422, detail: 'Not saved. Try again.' }]);
    await user.type(await screen.findByLabelText(/^Endpoint/), 'https://llm.example/v1');
    await user.type(screen.getByLabelText(/^Model/), 'm');
    await user.click(await radio('Type the key here'));
    await user.type(password()!, CANARY);
    await user.click(button('Save'));
    await screen.findByRole('alert');
    expect(JSON.stringify(spies.map((s) => s.mock.calls))).not.toContain(CANARY);
  });

  it('clears the key after a refused save and keeps the other fields', async () => {
    const { user } = open(modelFixture(), [
      { __status: 422, detail: 'Not saved. That is not a key.' },
    ]);
    await user.type(await screen.findByLabelText(/^Endpoint/), 'https://llm.example/v1');
    await user.type(screen.getByLabelText(/^Model/), 'local/reasoner');
    await user.click(await radio('Type the key here'));
    await user.type(password()!, CANARY);
    await user.click(button('Save'));
    expect((await screen.findByRole('alert')).textContent).toBe('Not saved. That is not a key.');
    expect(password()!.value).toBe('');
    expect((screen.getByLabelText(/^Model/) as HTMLInputElement).value).toBe('local/reasoner');
    expect(document.activeElement).toBe(screen.getByRole('alert').parentElement);
  });

  it('clears the key on discard, on a change of choice and when the card goes away', async () => {
    const { user, view } = open(modelFixture());
    await user.type(await screen.findByLabelText(/^Endpoint/), 'https://llm.example/v1');
    await user.click(await radio('Type the key here'));
    await user.type(password()!, CANARY);
    await user.click(button('Discard changes'));
    expect((await radio('No key')).checked).toBe(true);
    expect(password()).toBeNull();
    await user.click(await radio('Type the key here'));
    await user.type(password()!, CANARY);
    await user.click(await radio('Use a server secret'));
    await user.click(await radio('Type the key here'));
    expect(password()!.value).toBe('');
    await user.type(password()!, CANARY);
    view.unmount();
    render(
      <AuthProvider>
        <ModelPanel />
      </AuthProvider>,
    );
    await user.click(await radio('Type the key here'));
    expect(password()!.value).toBe('');
  });
});

describe('a saved key', () => {
  it('shows that it is saved, when and by whom, and has no field with it in', async () => {
    open(modelWithKey());
    expect(await screen.findByText('Key saved')).toBeDefined();
    expect(await screen.findByText('Saved 10 Dec 2026 by you')).toBeDefined();
    expect(password()).toBeNull();
    expect(document.querySelector('input[value]:not([type="radio"])')).not.toBeNull();
    expect(
      [...document.querySelectorAll('input')].some(
        (i) => i.type === 'password' || /key/i.test(i.value),
      ),
    ).toBe(false);
  });

  it('says another administrator saved it, never an id', async () => {
    open(modelWithKey({ saved_by: 'admin-77' }));
    expect(await screen.findByText('Saved 10 Dec 2026 by another administrator')).toBeDefined();
    expect(document.body.textContent).not.toContain('admin-77');
  });

  it('says in plain words that a locked or unusable key cannot be used', async () => {
    open(modelWithKey({ problem: LOCKED }, { connected: false, problem: LOCKED }));
    expect(await screen.findByText('Key saved, but not usable')).toBeDefined();
    expect(screen.getAllByText(new RegExp(LOCKED.slice(0, 20))).length).toBeGreaterThan(0);
  });

  it('keeps the key on an ordinary save, sending neither a key nor a revision', async () => {
    const { calls, user } = open(modelWithKey(), [modelWithKey()]);
    await user.type(await screen.findByLabelText(/^Model/), '-2');
    await user.click(button('Save'));
    await screen.findByText(/^Saved\. Press Test/);
    expect(puts(calls)).toEqual([
      expect.objectContaining({ credential: 'stored', key_action: 'keep' }),
    ]);
    expect(puts(calls)[0]).not.toHaveProperty('api_key');
    expect(puts(calls)[0]).not.toHaveProperty('expected_secret_revision');
  });

  it('replaces the key only when asked, sending the revision it read, and focuses the new field', async () => {
    const { calls, user } = open(modelWithKey(), [modelWithKey({ revision: 'rev-2' })]);
    await user.click(await screen.findByRole('button', { name: 'Replace key' }));
    expect(document.activeElement).toBe(password());
    expect(password()!.value).toBe('');
    expect(password()!.labels?.[0].textContent).toMatch(/^New key/);
    await user.type(password()!, CANARY);
    await user.click(button('Save'));
    await screen.findByText(/^Saved\. Press Test/);
    expect(puts(calls)).toEqual([
      expect.objectContaining({
        credential: 'stored',
        key_action: 'replace',
        api_key: CANARY,
        expected_secret_revision: 'rev-1',
      }),
    ]);
    expect(password()).toBeNull();
  });

  it('can change its mind about replacing, and keeps the saved key', async () => {
    const { user } = open(modelWithKey());
    await user.click(await screen.findByRole('button', { name: 'Replace key' }));
    await user.type(password()!, CANARY);
    await user.click(button('Keep the saved key'));
    expect(password()).toBeNull();
    expect(document.activeElement).toBe(button('Replace key'));
    expect(button('Save').disabled).toBe(true);
  });

  it('removes the key explicitly, with the revision, after saying so', async () => {
    const { calls, user } = open(modelWithKey(), [
      modelFixture({
        credential: { ...modelWithKey().credential, source: 'none', saved: false, revision: null },
        source: 'console',
        connected: true,
      }),
    ]);
    await user.click(await screen.findByRole('button', { name: 'Remove key' }));
    expect(screen.getByText(/The saved key will be deleted when you save/)).toBeDefined();
    expect(document.activeElement).toBe(await radio('No key'));
    await user.click(button('Save'));
    await screen.findByText(/^Saved\. Press Test/);
    expect(puts(calls)).toEqual([
      expect.objectContaining({
        credential: 'none',
        key_action: 'remove',
        expected_secret_revision: 'rev-1',
      }),
    ]);
    expect(screen.queryByText('Key saved')).toBeNull();
  });

  it('asks for a new key before the saved one is used at another address', async () => {
    const { user } = open(modelWithKey());
    const endpoint = await screen.findByLabelText(/^Endpoint/);
    await user.type(endpoint, '/other');
    expect(screen.getByText(/belongs to the address it was saved for/)).toBeDefined();
    expect(button('Save').disabled).toBe(true);
    await user.click(button('Replace key'));
    await user.type(password()!, CANARY);
    expect(button('Save').disabled).toBe(false);
  });
});

describe('a conflict or a refusal on save', () => {
  it('reloads only for the stale revision, says so, and sends the new revision next time', async () => {
    const newer = modelWithKey(
      { revision: 'rev-9', saved_by: 'admin-77' },
      { model: 'someone/else' },
    );
    const { calls, fresh, user } = open(modelWithKey(), [
      { __status: 409, detail: STALE },
      modelWithKey({ revision: 'rev-10' }),
    ]);
    fresh.push(newer);
    await user.click(await screen.findByRole('button', { name: 'Replace key' }));
    await user.type(password()!, CANARY);
    await user.click(button('Save'));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toMatch(/changed while you were editing.*Nothing was saved/);
    expect(document.activeElement).toBe(alert.parentElement);
    expect(calls.filter((c) => c.method === 'GET' && c.path === '/model')).toHaveLength(2);
    expect((screen.getByLabelText(/^Model/) as HTMLInputElement).value).toBe('someone/else');
    expect(password()).toBeNull();
    expect(screen.getByText('Saved 10 Dec 2026 by another administrator')).toBeDefined();
    await user.click(screen.getByRole('button', { name: 'Replace key' }));
    await user.type(password()!, CANARY);
    await user.click(button('Save'));
    await screen.findByText(/^Saved\. Press Test/);
    expect(puts(calls).map((b) => b.expected_secret_revision)).toEqual(['rev-1', 'rev-9']);
  });

  it.each([
    ['locked store', LOCKED],
    ['demo workspace', 'The model cannot be connected in the demo workspace'],
  ])('shows the server’s own words for a %s and does not reload', async (_name, detail) => {
    const { calls, user } = open(modelWithKey(), [{ __status: 409, detail }]);
    await user.click(await screen.findByRole('button', { name: 'Replace key' }));
    await user.type(password()!, CANARY);
    await user.click(button('Save'));
    expect((await screen.findByRole('alert')).textContent).toBe(detail);
    expect(calls.filter((c) => c.method === 'GET' && c.path === '/model')).toHaveLength(1);
    expect(password()!.value).toBe('');
    expect(screen.getByRole('button', { name: 'Keep the saved key' })).toBeDefined();
  });

  it('says so when the new version could not be loaded', async () => {
    const { fresh, user } = open(modelWithKey(), [{ __status: 409, detail: STALE }]);
    await user.click(await screen.findByRole('button', { name: 'Replace key' }));
    fresh.push(new TypeError('offline'));
    await user.type(password()!, CANARY);
    await user.click(button('Save'));
    await waitFor(() =>
      expect(screen.getByRole('alert').textContent).toMatch(/could not be loaded/),
    );
  });
});

describe('testing the model', () => {
  it('uses what is saved, and cannot be pressed while a key is waiting to be saved', async () => {
    const { calls, user } = open(modelWithKey());
    await user.click(await screen.findByRole('button', { name: 'Replace key' }));
    expect(button('Test').disabled).toBe(true);
    await user.click(button('Keep the saved key'));
    expect(button('Test').disabled).toBe(false);
    await user.click(button('Test'));
    expect(await screen.findByText('The model answered.')).toBeDefined();
    expect(calls.find((c) => c.path === '/model/test')?.body).toEqual({});
    expect(within(document.body).queryByText(CANARY)).toBeNull();
  });
});

describe('follow-ups from the reviews', () => {
  it('empties the key field when changes are discarded, then replacing again starts empty', async () => {
    const { user } = open(modelWithKey());
    await user.click(await screen.findByRole('button', { name: 'Replace key' }));
    await user.type(password()!, CANARY);
    await user.click(button('Discard changes'));
    await user.click(await screen.findByRole('button', { name: 'Replace key' }));
    expect(password()!.value).toBe('');
  });

  it('sends no secret name unless the choice is a server secret', async () => {
    const { calls, user } = open(modelConnected(), [modelFixture({ source: 'console' })]);
    expect(((await screen.findByLabelText(/^Name of the secret/)) as HTMLInputElement).value).toBe(
      'NYCTR_MODEL_SECRET_MAIN',
    );
    await user.click(await radio('No key'));
    await user.click(button('Save'));
    await screen.findByText(/^Saved\. Press Test/);
    expect(puts(calls)).toEqual([
      expect.objectContaining({ credential: 'none', key_action: 'keep', secret_ref: '' }),
    ]);
  });

  it('clears an old error as soon as the form changes', async () => {
    const { user } = open(modelWithKey(), [
      { __status: 422, detail: 'Not saved. Try again.' },
      { __status: 422, detail: 'Not saved. Try again.' },
    ]);
    await user.type(await screen.findByLabelText(/^Model/), '-2');
    await user.click(button('Save'));
    await screen.findByRole('alert');
    await user.type(screen.getByLabelText(/^Model/), '3');
    expect(screen.queryByRole('alert')).toBeNull();
    await user.click(button('Save'));
    await screen.findByRole('alert');
    await user.click(await screen.findByRole('button', { name: 'Remove key' }));
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('moves focus back to an error that repeats word for word', async () => {
    const same = { __status: 422, detail: 'Not saved. Try again.' };
    const { user } = open(modelWithKey(), [same, same]);
    await user.type(await screen.findByLabelText(/^Model/), '-2');
    await user.click(button('Save'));
    const first = await screen.findByRole('alert');
    expect(document.activeElement).toBe(first.parentElement);
    button('Save').focus();
    await user.click(button('Save'));
    await waitFor(() =>
      expect(document.activeElement).toBe(screen.getByRole('alert').parentElement),
    );
  });

  it('says what is used when the key is a server secret, the server’s or none', async () => {
    open(modelConnected());
    expect(
      await screen.findByText('Using the server secret NYCTR_MODEL_SECRET_MAIN.'),
    ).toBeDefined();
    cleanup();
    open(modelFixture());
    expect(await screen.findByText('No key is sent with requests to the model.')).toBeDefined();
  });
});
