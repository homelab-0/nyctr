import type { ModelConnection, ModelCredential } from '../types';

const noKey: ModelCredential = {
  source: 'none',
  saved: false,
  saved_at: null,
  saved_by: null,
  revision: null,
  problem: null,
};

/** A fabricated installation with no model connected, unless overridden. */
export const modelFixture = (extra: Partial<ModelConnection> = {}): ModelConnection => ({
  connected: false,
  endpoint: '',
  model: '',
  secret_ref: '',
  key: 'none',
  credential: noKey,
  trace: 'standard',
  timeout_seconds: 60,
  source: 'none',
  problem: null,
  editable: true,
  hosts: ['https://llm.example'],
  styles: ['off', 'standard', 'proxy', 'proxy_body'],
  seconds: [5, 120],
  ...extra,
});

/** The same installation after an administrator connected a model in the Console. */
export const modelConnected = (extra: Partial<ModelConnection> = {}) =>
  modelFixture({
    connected: true,
    endpoint: 'https://llm.example/v1',
    model: 'local/reasoner',
    secret_ref: 'NYCTR_MODEL_SECRET_MAIN',
    key: 'reference',
    credential: { ...noKey, source: 'reference' },
    source: 'console',
    ...extra,
  });

/** The same connection with a key typed in the Console, saved by the given administrator. */
export const modelWithKey = (
  extra: Partial<ModelCredential> = {},
  rest: Partial<ModelConnection> = {},
) =>
  modelConnected({
    secret_ref: '',
    key: 'stored',
    credential: {
      source: 'stored',
      saved: true,
      saved_at: '2026-12-10T09:30:00Z',
      saved_by: 'admin-1',
      revision: 'rev-1',
      problem: null,
      ...extra,
    },
    ...rest,
  });
