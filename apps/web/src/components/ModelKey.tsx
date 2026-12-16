import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Check, KeyRound, TriangleAlert } from 'lucide-react';
import { useSignedInId } from '../auth';
import type { ModelCredential, ModelKeyChoice } from '../types';
import { Field } from './ui';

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
export function ModelKeyChip({ credential }: { credential: ModelCredential }) {
  const me = useSignedInId();
  if (!credential.saved) return null;
  const by = me !== null && credential.saved_by === me ? 'you' : 'another administrator';
  return (
    <div className={`model-key-chip${credential.problem ? ' problem' : ''}`}>
      <span className="model-key-head">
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

const CHOICES: { value: ModelKeyChoice; label: string }[] = [
  { value: 'stored', label: 'Type the key here' },
  { value: 'reference', label: 'Use a server secret' },
  { value: 'server', label: 'Use the key set on the server' },
  { value: 'none', label: 'No key' },
];

interface Props {
  credential: ModelCredential;
  choice: ModelKeyChoice;
  onChoice: (choice: ModelKeyChoice) => void;
  replacing: boolean;
  onReplacing: (replacing: boolean) => void;
  draft: string;
  onDraft: (value: string) => void;
  /** The name of a server secret, and the field that takes it. */
  reference: ReactNode;
  offerServer: boolean;
  /** The name of the server secret in force, for the line that says what is used. */
  secretName: string;
  /** The saved key belongs to the address it was saved for, and the address now differs. */
  moved: boolean;
  disabled: boolean;
}

/** The choice of key, and the write-only field for a typed one. Nothing typed is kept anywhere else. */
export function ModelKeyFields(p: Props) {
  const saved = p.credential.saved;
  const typing = p.choice === 'stored' && (!saved || p.replacing);
  // The button that was pressed goes away, so the keyboard is moved to what replaces it.
  const keyField = useRef<HTMLInputElement>(null);
  const replaceButton = useRef<HTMLButtonElement>(null);
  const radios = useRef<HTMLFieldSetElement>(null);
  const [next, setNext] = useState<'key' | 'replace' | 'choice' | null>(null);
  useEffect(() => {
    if (!next) return;
    if (next === 'choice') radios.current?.querySelector<HTMLInputElement>(':checked')?.focus();
    else (next === 'key' ? keyField : replaceButton).current?.focus();
    setNext(null);
  }, [next, typing, p.choice]);
  const pick = (choice: ModelKeyChoice) => {
    p.onReplacing(false);
    p.onDraft('');
    p.onChoice(choice);
  };
  return (
    <>
      <fieldset className="model-key" ref={radios} disabled={p.disabled}>
        <legend>Where the model's key comes from</legend>
        {CHOICES.filter((c) => c.value !== 'server' || p.offerServer).map((c) => (
          <label className="choice" key={c.value}>
            <input
              type="radio"
              name="model-key-choice"
              checked={p.choice === c.value}
              onChange={() => pick(c.value)}
            />
            {c.label}
          </label>
        ))}
      </fieldset>
      {p.choice === 'stored' && saved && (
        <div className="model-key">
          <ModelKeyChip credential={p.credential} />
          {p.moved && !p.replacing && (
            <p className="model-key-note" role="status">
              The saved key belongs to the address it was saved for. Replace the key, or remove it,
              to use a different address.
            </p>
          )}
          <div className="model-key-actions">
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
                pick('none');
                setNext('choice');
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
      {p.choice !== 'stored' && saved && (
        <p className="model-key-note" role="status">
          The saved key will be deleted when you save. Choose what to use instead, or save to use no
          key.
        </p>
      )}
      {p.choice === p.credential.source && p.choice === 'none' && (
        <p className="tiny muted">No key is sent with requests to the model.</p>
      )}
      {p.choice === p.credential.source && p.choice === 'reference' && p.secretName && (
        <p className="tiny muted">Using the server secret {p.secretName}.</p>
      )}
      {p.choice === 'reference' && p.reference}
      {p.choice === 'server' && (
        <p className="tiny muted">
          The key set on the server with NYCTR_AI_API_KEY is sent, and only to the address set
          beside it.
        </p>
      )}
    </>
  );
}
