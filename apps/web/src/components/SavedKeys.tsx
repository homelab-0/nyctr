import { useEffect, useRef, useState } from 'react';
import { api, post, useApi } from '../api';
import { savedKeysForgotten, watchSavedKeys } from '../lib/key-cards';
import { failureText } from '../lib/schedule';
import { ErrorState, Field, InlineError, Loading, Notice, Panel, Success } from './ui';

/** What GET /api/secrets/status returns. Counts only: the values stay on the server. */
export interface KeyStatus {
  state: string;
  message: string;
  source: string;
  location: string;
  count: number;
  attention: string;
  owners: { integration: number; model: number; notices: number };
  /** Set when the rows were saved and the last file step was not. */
  note?: string;
}

const BACKUP =
  'The key and the database are a pair. Back them up on the same days, and keep the copies apart. If the key is lost, every key typed into Nyctr is gone. A secret that stays on the server is not affected.';

function standing(state: string): string {
  if (state === 'ready') return 'Unlocked';
  if (state === 'locked') return 'Locked';
  if (state === 'demo') return 'Off';
  return 'Not available';
}

function origin(source: string): string {
  if (source === 'generated') return 'Nyctr made this key';
  if (source === 'server') return 'Key from the server';
  return '';
}

function named(count: number, label: string): string {
  if (count === 0) return `none for ${label}`;
  return `${count} for ${label}`;
}

const DONE: Record<'rotate' | 'reencrypt' | 'forget', string> = {
  rotate: 'Nyctr is using a new key. Back it up with the database.',
  reencrypt: 'Saved keys were re-encrypted. You can take the old key out of the file.',
  forget: 'Every saved key has been removed. Type each one again where it is used.',
};

/**
 * Typing works again at once when Nyctr has a key. For a key file the operator named, Nyctr
 * cannot make one, so the person is told what to do instead of being asked to type into a lock.
 */
function afterForget(status: KeyStatus): string {
  if (status.state === 'ready') return DONE.forget;
  if (status.source === 'server')
    return 'Every saved key has been removed. Give Nyctr a new key file. It is read the next time a key is used.';
  // Nowhere lasting to keep a key: a restart would not help, so the status says what does.
  if (status.message.startsWith('Nyctr has nowhere lasting'))
    return `Every saved key has been removed. ${status.message}`;
  return 'Every saved key has been removed. Restart Nyctr so it can make a new key, then type each one again.';
}

function tally(status: KeyStatus): string {
  if (!status.count) return 'No saved keys yet.';
  const head = status.count === 1 ? '1 saved key' : `${status.count} saved keys`;
  const { integration, model, notices } = status.owners;
  return `${head}: ${named(integration, 'sources')}, ${named(model, 'the model')} and ${named(notices, 'notices')}.`;
}

/**
 * Saved keys for an administrator: where the key is, how many secrets it locks, and the recovery
 * actions. The values are never on this card.
 */
export function SavedKeys() {
  const read = useApi<KeyStatus>('/secrets/status');
  const [held, setHeld] = useState<KeyStatus | null>(null);
  const [outOfDate, setOutOfDate] = useState(false);
  const [word, setWord] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [busy, setBusy] = useState<'rotate' | 'reencrypt' | 'forget' | 'read' | null>(null);
  // A later read wins. An earlier one, still on its way, cannot put its answer back.
  const generation = useRef(0);
  const publish = (next: KeyStatus, ticket: number) => {
    if (ticket !== generation.current) return false;
    setHeld(next);
    setOutOfDate(false);
    return true;
  };
  const readStatus = async (ticket: number) => {
    try {
      return publish(await api<KeyStatus>('/secrets/status'), ticket);
    } catch (readError) {
      if (ticket !== generation.current) return false;
      setOutOfDate(true);
      setError(failureText(readError));
      return false;
    }
  };
  const readAgain = async () => {
    const ticket = ++generation.current;
    setBusy('read');
    try {
      if (await readStatus(ticket)) setError(null);
    } finally {
      setBusy(null);
    }
  };
  useEffect(
    () =>
      watchSavedKeys(async () => {
        await readStatus(++generation.current);
      }),
    [],
  );
  const status = held ?? read.data;
  if (!status)
    return read.error ? (
      <ErrorState message={read.error} retry={read.reload} />
    ) : (
      <Loading text="Loading saved keys…" />
    );
  const generated = status.source === 'generated' && status.state === 'ready';
  const server = status.source === 'server' && status.state === 'ready';
  const live = status.state !== 'demo';
  const run = async (kind: 'rotate' | 'reencrypt' | 'forget') => {
    setBusy(kind);
    setError(null);
    setNote(null);
    try {
      const path =
        kind === 'rotate'
          ? '/secrets/rotate'
          : kind === 'reencrypt'
            ? '/secrets/reencrypt'
            : '/secrets/forget';
      const next = await post<KeyStatus>(path, kind === 'forget' ? { confirm: 'forget' } : {});
      publish(next, ++generation.current);
      if (kind === 'forget') {
        setWord('');
        savedKeysForgotten();
      }
      setNote(next.note || (kind === 'forget' ? afterForget(next) : DONE[kind]));
    } catch (caught) {
      // Keep the count on screen. The read that follows says whether it is still true.
      if (kind === 'forget') setWord('');
      setError(failureText(caught));
      await readStatus(++generation.current);
    }
    setBusy(null);
  };
  return (
    <Panel title="Saved keys" hint={BACKUP}>
      <div className="stack">
        <p>
          <strong>{standing(status.state)}</strong>
          {origin(status.source) ? `. ${origin(status.source)}` : ''}
        </p>
        {status.location && !(status.state === 'unavailable' && status.count === 0) && (
          <p className="mono key-path">{status.location}</p>
        )}
        <p>{tally(status)}</p>
        {outOfDate && (
          <p>
            This count may be out of date.{' '}
            <button type="button" className="linklike" onClick={() => void readAgain()}>
              Try again
            </button>
          </p>
        )}
        {status.attention && <Notice>{status.attention}</Notice>}
        {status.state !== 'ready' && <p>{status.message}</p>}
        {generated && (
          <button
            type="button"
            className="button secondary full"
            disabled={busy !== null}
            onClick={() => void run('rotate')}
          >
            Make a new key
          </button>
        )}
        {server && (
          <p className="aside">
            Before you re-encrypt, put the new key on the first line of the key file and the current
            key on the second.
          </p>
        )}
        {server && (
          <button
            type="button"
            className="button secondary full"
            disabled={busy !== null}
            onClick={() => void run('reencrypt')}
          >
            Re-encrypt saved keys
          </button>
        )}
        {live && (
          <>
            <Field
              label="Type forget to remove every saved key"
              hint="This removes every key typed into Nyctr. Secrets that stay on the server are kept."
            >
              <input
                value={word}
                autoComplete="off"
                spellCheck={false}
                disabled={busy !== null}
                onChange={(event) => setWord(event.target.value)}
              />
            </Field>
            <button
              type="button"
              className="button danger full"
              disabled={word !== 'forget' || busy !== null}
              onClick={() => void run('forget')}
            >
              Forget saved keys
            </button>
          </>
        )}
        <InlineError message={error} />
        {note && <Success>{note}</Success>}
      </div>
    </Panel>
  );
}
