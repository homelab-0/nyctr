import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Check, KeyRound, TriangleAlert } from 'lucide-react';
import { ApiError, api, post, put, useApi } from '../api';
import { when } from '../lib/format';
import { savedKeysChanged, watchForgottenKeys, whenForgottenSettled } from '../lib/key-cards';
import { failureText } from '../lib/schedule';
import { ErrorState, Field, InlineError, Loading, Notice, Panel, Success } from './ui';

interface NoticeSend {
  id: string;
  kind: string;
  state: string;
  words: string;
  at?: string;
}

function kindWords(kind: string): string {
  if (kind === 'test') return 'Test';
  if (kind === 'request_waiting') return 'Someone is waiting';
  if (kind === 'lease_stuck') return 'An opening could not be removed';
  return 'Notice';
}

type Choice = 'stored' | 'server' | 'none';

const CONFLICT = 'Someone else saved this first. Reload and try again.';
const TRIED = 'Someone else saved this first. Try again.';

interface Credential {
  source: Choice;
  saved: boolean;
  saved_at: string | null;
  saved_by: string | null;
  revision: string | null;
  problem: string | null;
}

interface Notices {
  target: string;
  secret_ref: string;
  unsigned: boolean;
  signing: string;
  problem: string | null;
  editable: boolean;
  hosts: string[];
  recent: NoticeSend[];
  credential?: Credential;
}

function choiceOf(row: Notices): Choice {
  const source = row.credential?.source;
  if (source === 'stored') return 'stored';
  if (source === 'server' || row.secret_ref) return 'server';
  if (source === 'none' && row.target) return 'none';
  if (!row.target && !row.credential?.saved) return 'stored';
  return 'none';
}

function savedByWords(savedBy: string | null): string {
  if (!savedBy) return '';
  // An account id, or an email an identity provider sent in place of a name, is never shown.
  if (
    savedBy.includes('@') ||
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(savedBy)
  ) {
    return ' by an administrator';
  }
  return ` by ${savedBy}`;
}

/**
 * Where Nyctr sends a notice when someone is waiting. The form takes an address and, when the
 * administrator chooses, a signing secret. The secret is write-only: it is never shown again.
 */
export function NoticesPanel() {
  const read = useApi<Notices>('/notices');
  const [saved, setSaved] = useState<Notices | null>(null);
  const [target, setTarget] = useState('');
  const [secretRef, setSecretRef] = useState('');
  const [choice, setChoice] = useState<Choice | null>(null);
  const [draft, setDraft] = useState('');
  const [replacing, setReplacing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<'save' | 'test' | null>(null);
  const [note, setNote] = useState<string | null>(null);
  // Forget reads the credential again without replacing the form, so an address or a secret that
  // is still being typed stays.
  const [credentialNow, setCredentialNow] = useState<Credential | null>(null);
  const credentialRef = useRef<Credential | null>(null);
  const now = saved ?? read.data;
  useEffect(() => {
    let live = true;
    const stop = watchForgottenKeys(async () => {
      try {
        const next = await api<Notices>('/notices');
        if (!live) return;
        credentialRef.current = next.credential ?? null;
        setCredentialNow(next.credential ?? null);
      } catch {
        // The next save sends the revision still on screen. A failed read does not invent one.
      }
    });
    return () => {
      live = false;
      stop();
    };
  }, []);
  // The first read fills the form. A later save or test must not replace a draft typed since it began.
  useEffect(() => {
    if (!read.data) return;
    setTarget(read.data.target);
    setSecretRef(read.data.secret_ref);
    setChoice(choiceOf(read.data));
  }, [read.data]);
  useEffect(() => () => setDraft(''), []);
  if (!now)
    return read.error ? (
      <ErrorState message={read.error} retry={read.reload} />
    ) : (
      <Loading text="Loading notices…" />
    );
  const current = choiceOf(now);
  const shown = choice ?? current;
  const changed =
    target !== now.target || secretRef !== now.secret_ref || shown !== current || draft !== '';
  const hosts = now.hosts.length
    ? `Whoever runs this server allows notices to ${now.hosts.join(', ')}.`
    : 'Only a public HTTPS address. Whoever runs this server can list another in NYCTR_NOTICE_HOSTS.';
  const pick = (next: Choice) => {
    setChoice(next);
    setReplacing(false);
    setDraft('');
    setNote(null);
  };
  const run = async (kind: 'save' | 'test') => {
    const sentTarget = target;
    const sentSecret = secretRef;
    const sentDraft = draft;
    setBusy(kind);
    setError(null);
    setNote(null);
    if (kind === 'save') {
      setDraft('');
      setReplacing(false);
    }
    const keepDraft = (next: Notices) => {
      setSaved(next);
      setTarget((value) => (value === sentTarget ? next.target : value));
      setSecretRef((value) => (value === sentSecret ? next.secret_ref : value));
      const source = next.credential?.source;
      if (source === 'stored' || source === 'server' || source === 'none') setChoice(source);
    };
    try {
      // A save started while forget is still reading the credential waits, then uses that read.
      await whenForgottenSettled();
      if (kind === 'test') {
        const next = await post<Notices>('/notices/test');
        keepDraft(next);
        const latest = next.recent.find((item) => item.kind === 'test');
        if (!latest) setError('The test is not among the last few sends.');
        else if (latest.state !== 'sent') setError(latest.words);
        else setNote(latest.words);
      } else {
        const live = credentialRef.current ?? now.credential;
        const removing = (shown === 'none' || shown === 'server') && Boolean(live?.saved);
        const action = shown === 'stored' && sentDraft ? 'replace' : removing ? 'remove' : 'keep';
        const body: Record<string, string> = {
          target,
          credential: shown,
          key_action: action,
          secret_ref: shown === 'server' ? secretRef : '',
        };
        if (action === 'replace') body.api_key = sentDraft;
        const revision = live?.revision;
        if ((action === 'replace' || action === 'remove') && revision)
          body.expected_secret_revision = revision;
        const next = await put<Notices>('/notices', body);
        credentialRef.current = next.credential ?? null;
        setCredentialNow(null);
        keepDraft(next);
        savedKeysChanged();
        setNote('Saved.');
      }
    } catch (caught) {
      const message = failureText(caught);
      setError(message === CONFLICT ? TRIED : message);
      if (caught instanceof ApiError && caught.status === 409) {
        setCredentialNow(null);
        setSaved(null);
        void read.reload();
      }
    }
    setBusy(null);
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void run('save');
  };
  const credential = credentialNow ?? now.credential;
  credentialRef.current = credential ?? null;
  return (
    <Panel
      title="Notices"
      hint="Nyctr can tell you when someone is waiting, at an address you set. The message has no key, and the link only works after you sign in."
    >
      <form className="form-stack" onSubmit={submit} aria-busy={busy !== null}>
        {!now.editable && <Notice>This is the demo workspace. Notices cannot be set here.</Notice>}
        {now.unsigned && now.editable && <Notice>{now.signing}</Notice>}
        {!now.unsigned && !now.problem && <p className="aside">{now.signing}</p>}
        {now.problem && <InlineError message={now.problem} />}
        <Field
          label="Address"
          hint="Where to send the notice. It must be https unless whoever runs this server listed it."
        >
          <input
            maxLength={500}
            disabled={!now.editable}
            spellCheck={false}
            value={target}
            onChange={(event) => {
              setTarget(event.target.value);
              setNote(null);
            }}
          />
        </Field>
        <Field
          label="Signing"
          hint="Paste a secret, name one that already exists on the server, or don't sign."
        >
          <select
            disabled={!now.editable}
            value={shown}
            onChange={(event) => pick(event.target.value as Choice)}
          >
            <option value="stored">Paste a signing secret</option>
            <option value="server">Use a server secret</option>
            <option value="none">Don't sign</option>
          </select>
        </Field>
        {shown === 'stored' && (!credential?.saved || replacing) && (
          <Field
            label="Signing secret"
            hint="Paste the secret. Nyctr saves it and does not show it again."
          >
            <input
              type="password"
              maxLength={4096}
              autoComplete="new-password"
              spellCheck={false}
              disabled={!now.editable}
              value={draft}
              onChange={(event) => {
                setDraft(event.target.value);
                setNote(null);
              }}
            />
          </Field>
        )}
        {shown === 'server' && (
          <Field
            label="Name of the secret"
            hint="The name of a secret on the server, starting with NYCTR_NOTICE_SECRET_. Never type the secret itself."
          >
            <input
              maxLength={120}
              autoComplete="off"
              spellCheck={false}
              disabled={!now.editable}
              value={secretRef}
              onChange={(event) => {
                setSecretRef(event.target.value);
                setNote(null);
              }}
            />
          </Field>
        )}
        {credential?.saved && (
          <p className="chips">
            <span className={`key-chip notice-key${credential.problem ? ' problem' : ''}`}>
              <span className="key-chip-head">
                {credential.problem ? <TriangleAlert size={13} /> : <Check size={13} />}
                {credential.problem ? 'Key saved, but not usable' : 'Key saved'}
              </span>
              <span className="tiny muted">
                Saved{' '}
                <time dateTime={credential.saved_at ?? undefined}>{when(credential.saved_at)}</time>
                {savedByWords(credential.saved_by)}
              </span>
            </span>
          </p>
        )}
        {shown === 'stored' && credential?.saved && (
          <div className="model-key-actions">
            {!replacing ? (
              <button
                type="button"
                className="button secondary small"
                disabled={!now.editable}
                onClick={() => setReplacing(true)}
              >
                <KeyRound size={14} />
                Replace key
              </button>
            ) : (
              <button
                type="button"
                className="button secondary small"
                onClick={() => {
                  setDraft('');
                  setReplacing(false);
                }}
              >
                Keep the saved key
              </button>
            )}
            <button
              type="button"
              className="button secondary small"
              disabled={!now.editable}
              onClick={() => pick('none')}
            >
              Remove key
            </button>
          </div>
        )}
        {shown !== 'stored' && credential?.saved && credential.source === 'stored' && (
          <p className="tiny muted" role="status">
            The saved key will be deleted when you save.
          </p>
        )}
        <p className="aside">{hosts}</p>
        {now.recent.length > 0 && (
          <>
            <p className="aside">The last few sends</p>
            <ul>
              {now.recent.map((item) => (
                <li key={item.id}>
                  {kindWords(item.kind)}
                  {item.at ? (
                    <>
                      {' '}
                      <time dateTime={item.at}>{new Date(item.at).toLocaleString()}</time>
                    </>
                  ) : null}
                  {`. ${item.words}`}
                </li>
              ))}
            </ul>
          </>
        )}
        <div className="bar">
          <span className="bar">
            <button
              className="button secondary"
              type="button"
              disabled={busy !== null || changed || !now.editable || !now.target}
              title={changed ? 'Save first: the test uses what is saved.' : undefined}
              onClick={() => void run('test')}
            >
              {busy === 'test' ? 'Sending…' : 'Test'}
            </button>
            <button
              className="button primary"
              type="submit"
              disabled={busy !== null || !changed || !now.editable}
            >
              {busy === 'save' ? 'Saving…' : 'Save'}
            </button>
          </span>
        </div>
        <InlineError message={error} />
        {note && <Success>{note}</Success>}
      </form>
    </Panel>
  );
}
