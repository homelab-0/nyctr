import { useEffect, useRef, useState } from 'react';
import { Check, KeyRound, TriangleAlert } from 'lucide-react';
import { useAuth } from '../auth';
import type { SourceCredential } from '../types';
import { Field } from './ui';

export type KeyChoice = 'stored' | 'server';

const when = (value: string | null) =>
  value
    ? new Date(value).toLocaleDateString('en-GB', {
        day: 'numeric',
        month: 'short',
        year: 'numeric',
        timeZone: 'UTC',
      })
    : 'an unknown date';

/** Says a key is saved, when, and by whom, and any reason it cannot be used. Never the key. */
export function KeyChip({ credential }: { credential?: SourceCredential }) {
  const { user } = useAuth();
  if (!credential?.saved) {
    if (credential?.source !== 'stored' || !credential.problem) return null;
    return (
      <div className="key-chip problem">
        <span className="key-chip-head">
          <TriangleAlert size={13} />
          Key not usable
        </span>
        <span className="small-text">{credential.problem}</span>
      </div>
    );
  }
  const by = credential.saved_by === user?.id ? 'you' : 'another administrator';
  return (
    <div className={`key-chip${credential.problem ? ' problem' : ''}`}>
      <span className="key-chip-head">
        {credential.problem ? <TriangleAlert size={13} /> : <Check size={13} />}
        {credential.problem ? 'Key saved, but not usable' : 'Key saved'}
      </span>
      <span className="tiny muted">
        Saved {when(credential.saved_at)} by {by}
      </span>
      {credential.problem && <span className="small-text">{credential.problem}</span>}
    </div>
  );
}

interface Props {
  credential?: SourceCredential;
  choice: KeyChoice;
  onChoice: (choice: KeyChoice) => void;
  replacing: boolean;
  onReplacing: (replacing: boolean) => void;
  draft: string;
  onDraft: (value: string) => void;
  secret: string;
  onSecret: (value: string) => void;
  secretHint: string;
  nameLocked: boolean;
  disabled: boolean;
}

/** The choice between a key typed here and a server secret, and the write-only key field. */
export function SourceKeyFields(p: Props) {
  const saved = Boolean(p.credential?.saved);
  const typing = p.choice === 'stored' && (!saved || p.replacing);
  // The button that was pressed goes away, so keyboard focus is moved to what replaces it.
  const keyField = useRef<HTMLInputElement>(null);
  const nameField = useRef<HTMLInputElement>(null);
  const replaceButton = useRef<HTMLButtonElement>(null);
  const [next, setNext] = useState<'key' | 'name' | 'replace' | null>(null);
  useEffect(() => {
    if (!next) return;
    const target = { key: keyField, name: nameField, replace: replaceButton }[next];
    target.current?.focus();
    setNext(null);
  }, [next, typing, p.choice]);
  const pick = (choice: KeyChoice) => {
    p.onReplacing(false);
    p.onDraft('');
    p.onChoice(choice);
  };
  return (
    <>
      <fieldset className="key-choice" disabled={p.disabled}>
        <legend>Where the connection key comes from</legend>
        <label>
          <input
            type="radio"
            name="key-choice"
            checked={p.choice === 'stored'}
            onChange={() => pick('stored')}
          />
          Type the key
        </label>
        <label>
          <input
            type="radio"
            name="key-choice"
            checked={p.choice === 'server'}
            onChange={() => pick('server')}
          />
          Use a server secret
        </label>
      </fieldset>
      {p.choice === 'stored' && saved && (
        <div className="key-saved">
          <KeyChip credential={p.credential} />
          <div className="key-actions">
            {!p.replacing ? (
              <button
                type="button"
                className="button secondary small"
                ref={replaceButton}
                onClick={() => {
                  p.onReplacing(true);
                  setNext('key');
                }}
              >
                <KeyRound size={14} />
                Replace key
              </button>
            ) : (
              <button
                type="button"
                className="button secondary small"
                onClick={() => {
                  p.onDraft('');
                  p.onReplacing(false);
                  setNext('replace');
                }}
              >
                Keep the saved key
              </button>
            )}
            <button
              type="button"
              className="button secondary small"
              onClick={() => {
                pick('server');
                setNext('name');
              }}
            >
              Remove key
            </button>
          </div>
        </div>
      )}
      {typing && (
        <Field
          label={saved ? 'New key' : 'Key'}
          hint="Nyctr saves it encrypted and never shows it again. To change it later, replace it."
        >
          <input
            ref={keyField}
            type="password"
            autoComplete="new-password"
            autoCapitalize="off"
            spellCheck={false}
            required
            maxLength={4096}
            pattern="[!-~]+"
            title="Letters, numbers and symbols, with no spaces."
            value={p.draft}
            onChange={(e) => p.onDraft(e.target.value)}
            disabled={p.disabled}
          />
        </Field>
      )}
      {p.choice === 'server' && (
        <>
          {saved && (
            <p className="key-note" role="status">
              The saved key will be deleted when you save. Name the server secret to use instead.
            </p>
          )}
          <Field
            label={`Credential environment reference${p.nameLocked ? ' (cannot be changed)' : ''}`}
            hint={`${p.secretHint} It stays on the server: enter the name of its environment variable, not the secret itself.`}
          >
            <input
              ref={nameField}
              required
              value={p.secret}
              onChange={(e) => p.onSecret(e.target.value)}
              placeholder="NYCTR_CONNECTOR_SECRET_HEAD_OFFICE"
              pattern="NYCTR_CONNECTOR_SECRET_[A-Z0-9_]+"
              className="mono"
              readOnly={p.nameLocked}
            />
          </Field>
          {saved && (
            <button
              type="button"
              className="button secondary small"
              onClick={() => {
                pick('stored');
                setNext('replace');
              }}
            >
              Keep the saved key
            </button>
          )}
        </>
      )}
    </>
  );
}
