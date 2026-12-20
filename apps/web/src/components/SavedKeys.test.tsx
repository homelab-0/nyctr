import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { setCsrfToken } from '../api';
import { savedKeysChanged } from '../lib/key-cards';
import { mockApi } from '../test/mock-api';
import { SavedKeys, type KeyStatus } from './SavedKeys';

const CANARY = 'CANARY-saved-keys-card-9f3a';

const generated: KeyStatus = {
  state: 'ready',
  message: '/var/lib/nyctr/keys/secrets.key',
  source: 'generated',
  location: '/var/lib/nyctr/keys/secrets.key',
  count: 2,
  attention: '',
  owners: { integration: 1, model: 1, notices: 0 },
};

function renderCard(status: KeyStatus, routes: Record<string, unknown> = {}) {
  const calls = mockApi({ 'GET /secrets/status': status, ...routes });
  render(<SavedKeys />);
  return calls;
}

beforeEach(() => setCsrfToken('csrf'));
afterEach(() => {
  cleanup();
  setCsrfToken('');
});

describe('saved keys card', () => {
  it('shows where the key is and how many secrets it locks, never a value', async () => {
    renderCard({ ...generated, message: `${generated.message} ${CANARY}` });
    expect(await screen.findByRole('heading', { name: 'Saved keys' })).toBeDefined();
    expect(screen.getByText('Unlocked')).toBeDefined();
    expect(screen.getByText(/Nyctr made this key/)).toBeDefined();
    const path = screen.getByText(generated.location);
    expect(path.classList.contains('key-path')).toBe(true);
    expect(
      screen.getByText('2 saved keys: 1 for sources, 1 for the model and none for notices.'),
    ).toBeDefined();
    expect(screen.getByRole('button', { name: 'Make a new key' })).toBeDefined();
    expect(screen.queryByText(/first line of the key file/)).toBeNull();
    expect(screen.queryByRole('button', { name: 'Re-encrypt saved keys' })).toBeNull();
    expect(document.body.textContent).not.toContain(CANARY);
  });

  it('makes a new key and shows the status that comes back', async () => {
    const next = {
      ...generated,
      count: 2,
      attention: 'Nyctr made its key. Back it up with the database.',
    };
    const calls = renderCard(generated, { 'POST /secrets/rotate': next });
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Make a new key' }));
    expect(
      await screen.findByText('Nyctr is using a new key. Back it up with the database.'),
    ).toBeDefined();
    expect(screen.getByText(next.attention)).toBeDefined();
    expect(calls.filter((call) => call.method === 'POST')).toEqual([
      { method: 'POST', path: '/secrets/rotate', body: {} },
    ]);
  });

  it('re-encrypts when the key comes from the server', async () => {
    const server: KeyStatus = {
      ...generated,
      source: 'server',
      message: 'Key from the server',
      location: '/run/secrets/nyctr.key',
    };
    const calls = renderCard(server, { 'POST /secrets/reencrypt': server });
    expect(await screen.findByText(/Key from the server/)).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Make a new key' })).toBeNull();
    expect(screen.getByText(/new key on the first line of the key file/)).toBeDefined();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Re-encrypt saved keys' }));
    expect(
      await screen.findByText(
        'Saved keys were re-encrypted. You can take the old key out of the file.',
      ),
    ).toBeDefined();
    expect(calls.filter((call) => call.method === 'POST')).toEqual([
      { method: 'POST', path: '/secrets/reencrypt', body: {} },
    ]);
  });

  it('forgets only after the word forget, and does not show what was typed anywhere else', async () => {
    // Nyctr makes its new key as part of Forget, so the status that comes back is already unlocked.
    const gone: KeyStatus = {
      ...generated,
      count: 0,
      owners: { integration: 0, model: 0, notices: 0 },
    };
    const calls = renderCard(generated, { 'POST /secrets/forget': gone });
    const user = userEvent.setup();
    const button = await screen.findByRole('button', { name: 'Forget saved keys' });
    const field = screen.getByRole('textbox', {
      name: /^Type forget to remove every saved key/,
    });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await user.type(field, 'forgot');
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await user.clear(field);
    await user.type(field, CANARY);
    expect(screen.queryByText(CANARY)).toBeNull();
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(calls.filter((call) => call.method === 'POST')).toEqual([]);
    await user.clear(field);
    await user.type(field, 'forget');
    expect((button as HTMLButtonElement).disabled).toBe(false);
    await user.click(button);
    expect(
      await screen.findByText(
        'Every saved key has been removed. Type each one again where it is used.',
      ),
    ).toBeDefined();
    expect(screen.getByText('No saved keys yet.')).toBeDefined();
    expect(screen.getByText(generated.location)).toBeDefined();
    expect(calls.filter((call) => call.method === 'POST')).toEqual([
      { method: 'POST', path: '/secrets/forget', body: { confirm: 'forget' } },
    ]);
  });

  async function forgetInto(status: KeyStatus, from: KeyStatus = generated) {
    renderCard(from, { 'POST /secrets/forget': status });
    const user = userEvent.setup();
    await user.type(
      await screen.findByRole('textbox', { name: /^Type forget to remove every saved key/ }),
      'forget',
    );
    await user.click(screen.getByRole('button', { name: 'Forget saved keys' }));
  }

  it('says to restart when Nyctr could not make its new key, and never to type into a lock', async () => {
    await forgetInto({
      ...generated,
      state: 'unavailable',
      count: 0,
      message: 'Saved keys are not available until Nyctr starts again.',
      owners: { integration: 0, model: 0, notices: 0 },
    });
    expect(
      await screen.findByText(
        'Every saved key has been removed. Restart Nyctr so it can make a new key, then type each one again.',
      ),
    ).toBeDefined();
    expect(screen.queryByText(/Type each one again where/)).toBeNull();
  });

  it('says what is needed when there is nowhere lasting to keep a key, not to restart', async () => {
    const nowhere =
      'Nyctr has nowhere lasting to keep its key. Mount a volume at /var/lib/nyctr, or provide a key file.';
    await forgetInto({
      ...generated,
      state: 'unavailable',
      count: 0,
      message: nowhere,
      owners: { integration: 0, model: 0, notices: 0 },
    });
    expect(await screen.findByText(`Every saved key has been removed. ${nowhere}`)).toBeDefined();
    expect(screen.queryByText(/Restart Nyctr so it can make/)).toBeNull();
  });

  it("asks for a new key file when the key file is the operator's and unusable", async () => {
    const server: KeyStatus = {
      ...generated,
      source: 'server',
      location: '/run/secrets/nyctr.key',
    };
    await forgetInto(
      {
        ...server,
        state: 'locked',
        count: 0,
        message:
          "The key file the server provides can't be read. Ask whoever runs Nyctr to restore it.",
        owners: { integration: 0, model: 0, notices: 0 },
      },
      server,
    );
    expect(
      await screen.findByText(
        'Every saved key has been removed. Give Nyctr a new key file. It is read the next time a key is used.',
      ),
    ).toBeDefined();
  });

  it('offers no action in the demo, and still offers forget when the key is locked', async () => {
    renderCard({
      state: 'demo',
      message: 'Saved keys are off in the demo.',
      source: '',
      location: '',
      count: 0,
      attention: '',
      owners: { integration: 0, model: 0, notices: 0 },
    });
    expect(await screen.findByText('Off')).toBeDefined();
    expect(screen.getByText('Saved keys are off in the demo.')).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Make a new key' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Forget saved keys' })).toBeNull();
    cleanup();
    renderCard({
      ...generated,
      state: 'locked',
      message:
        "Nyctr's key file is damaged. Move it away so Nyctr can make a new one, or restore it from backup.",
    });
    expect(await screen.findByText('Locked')).toBeDefined();
    expect(screen.getByText(/Move it away/)).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Make a new key' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Forget saved keys' })).toBeDefined();
  });

  it('shows the server note when the file step is the part that failed', async () => {
    const note =
      'Saved keys use the new key. The old key is still in the file; try again to remove it.';
    renderCard(generated, { 'POST /secrets/rotate': { ...generated, note } });
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Make a new key' }));
    expect(await screen.findByText(note)).toBeDefined();
    expect(screen.queryByText(/Nyctr is using a new key/)).toBeNull();
  });

  it('clears the forget word when forget is refused, and reads the status again', async () => {
    let reads = 0;
    mockApi({
      'GET /secrets/status': () => {
        reads += 1;
        return reads === 1 ? generated : { ...generated, attention: 'Read again.' };
      },
      'POST /secrets/forget': {
        __status: 409,
        detail:
          'Nyctr is still writing its key. Wait a moment and start again. Nothing new was saved.',
      },
    });
    render(<SavedKeys />);
    const user = userEvent.setup();
    const field = await screen.findByRole('textbox', {
      name: /^Type forget to remove every saved key/,
    });
    await user.type(field, 'forget');
    await user.click(screen.getByRole('button', { name: 'Forget saved keys' }));
    expect(await screen.findByText(/Nothing new was saved/)).toBeDefined();
    expect((field as HTMLInputElement).value).toBe('');
    expect(
      (screen.getByRole('button', { name: 'Forget saved keys' }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(await screen.findByText('Read again.')).toBeDefined();
    expect(reads).toBeGreaterThan(1);
  });

  it('replaces the count kept from the last action when a model or notice save reads it again', async () => {
    const gates: ((status: KeyStatus) => void)[] = [];
    let reads = 0;
    mockApi({
      'GET /secrets/status': () => {
        reads += 1;
        if (reads === 1) return generated;
        return new Promise<KeyStatus>((resolve) => {
          gates.push(resolve);
        });
      },
      'POST /secrets/rotate': { ...generated, count: 4 },
    });
    render(<SavedKeys />);
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Make a new key' }));
    expect(await screen.findByText(/4 saved keys/)).toBeDefined();
    savedKeysChanged();
    await waitFor(() => expect(reads).toBe(2));
    expect(screen.getByText(/4 saved keys/)).toBeDefined();
    gates[0]({ ...generated, count: 7 });
    expect(await screen.findByText(/7 saved keys/)).toBeDefined();
    expect(screen.queryByText(/4 saved keys/)).toBeNull();
  });

  it('keeps a newer count when the read after a lost forget finishes later', async () => {
    const gates: ((status: KeyStatus) => void)[] = [];
    let reads = 0;
    mockApi({
      'GET /secrets/status': () => {
        reads += 1;
        if (reads === 1) return { ...generated, count: 1 };
        return new Promise<KeyStatus>((resolve) => {
          gates.push(resolve);
        });
      },
      'POST /secrets/rotate': { ...generated, count: 4 },
      'POST /secrets/forget': () => {
        throw new Error('lost');
      },
    });
    render(<SavedKeys />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Make a new key' }));
    expect(await screen.findByText(/4 saved keys/)).toBeDefined();
    await user.type(
      screen.getByRole('textbox', { name: /^Type forget to remove every saved key/ }),
      'forget',
    );
    await user.click(screen.getByRole('button', { name: 'Forget saved keys' }));
    await waitFor(() => expect(reads).toBe(2));
    savedKeysChanged();
    await waitFor(() => expect(reads).toBe(3));
    expect(screen.getByText(/4 saved keys/)).toBeDefined();
    expect(screen.queryByText(/1 saved key/)).toBeNull();
    gates[1]({ ...generated, count: 7 });
    expect(await screen.findByText(/7 saved keys/)).toBeDefined();
    await act(async () => {
      gates[0]({ ...generated, count: 1 });
    });
    expect(screen.getByText(/7 saved keys/)).toBeDefined();
    expect(screen.queryByText(/1 saved key/)).toBeNull();
  });

  it('says the count may be out of date when the read after forget fails, and tries that read again', async () => {
    let reads = 0;
    mockApi({
      'GET /secrets/status': () => {
        reads += 1;
        if (reads === 1) return generated;
        if (reads === 2) throw new Error('offline');
        return { ...generated, count: 5 };
      },
      'POST /secrets/forget': () => {
        throw new Error('lost');
      },
    });
    render(<SavedKeys />);
    const user = userEvent.setup();
    await user.type(
      await screen.findByRole('textbox', { name: /^Type forget to remove every saved key/ }),
      'forget',
    );
    await user.click(screen.getByRole('button', { name: 'Forget saved keys' }));
    expect(await screen.findByText('Unable to reach Nyctr.')).toBeDefined();
    expect(screen.getByText(/This count may be out of date/)).toBeDefined();
    expect(screen.getByRole('button', { name: 'Try again' })).toBeDefined();
    expect(screen.getByText(/2 saved keys/)).toBeDefined();
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText(/5 saved keys/)).toBeDefined();
    expect(screen.queryByText(/This count may be out of date/)).toBeNull();
    expect(screen.queryByText('Unable to reach Nyctr.')).toBeNull();
    expect(reads).toBe(3);
  });
});
