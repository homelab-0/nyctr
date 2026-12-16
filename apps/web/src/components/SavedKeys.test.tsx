import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { setCsrfToken } from '../api';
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
    expect(screen.getByText(generated.location)).toBeDefined();
    expect(
      screen.getByText('2 saved keys: 1 for sources, 1 for the model and none for notices.'),
    ).toBeDefined();
    expect(screen.getByRole('button', { name: 'Make a new key' })).toBeDefined();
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
    const gone: KeyStatus = {
      ...generated,
      state: 'unavailable',
      count: 0,
      message: 'Saved keys are not available until Nyctr starts again.',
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
    expect(calls.filter((call) => call.method === 'POST')).toEqual([
      { method: 'POST', path: '/secrets/forget', body: { confirm: 'forget' } },
    ]);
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
});
