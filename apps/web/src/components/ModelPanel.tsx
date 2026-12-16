import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiError, api, post, put, useApi } from '../api';
import { savedKeysChanged, watchForgottenKeys, whenForgottenSettled } from '../lib/key-cards';
import { failureText } from '../lib/schedule';
import type {
  ModelConnection,
  ModelCredential,
  ModelKeyChoice,
  ModelTest,
  TraceStyle,
} from '../types';
import { ModelKeyFields } from './ModelKey';
import { ErrorState, Field, InlineError, Loading, Notice, Panel, Success } from './ui';

/** The fixed sentence the API sends when the saved key changed since the card was read. */
const STALE = 'Someone else saved this first. Reload and try again.';
const CHANGED =
  'This model connection changed while you were editing. The card now shows what is saved. Nothing was saved; check it and save again.';

/** Each way to trace calls, in the words the list shows. `proxy` and `proxy_body` send the same request. */
const TRACE: Record<TraceStyle, string> = {
  off: 'Off: nothing extra is sent',
  standard: 'A trace number only',
  proxy:
    'Only for a tracing proxy, inside the request. Some endpoints refuse a field they do not know.',
  proxy_body:
    'Only for a tracing proxy, inside the request. Some endpoints refuse a field they do not know.',
};

/** One line for `proxy` and `proxy_body`. The value stays whichever of the two was saved. */
function traceChoices(styles: readonly TraceStyle[], current: TraceStyle) {
  const choices: { value: TraceStyle; label: string }[] = [];
  let showedBody = false;
  for (const style of styles) {
    if (style === 'proxy' || style === 'proxy_body') {
      if (showedBody) continue;
      showedBody = true;
      const value: TraceStyle = current === 'proxy' || current === 'proxy_body' ? current : 'proxy';
      choices.push({ value, label: TRACE.proxy });
    } else {
      choices.push({ value: style, label: TRACE[style] });
    }
  }
  return choices;
}

/** What one test found, in plain words. Nothing the endpoint said is shown. */
function testText({ outcome, status }: ModelTest): string {
  if (outcome === 'reachable') return 'The model answered.';
  if (outcome === 'not_reachable')
    return 'Nyctr could not reach the endpoint. Check the address, and that the server can reach it.';
  if (outcome === 'too_slow') return 'No answer came within the time limit.';
  if (outcome === 'wrong_shape')
    return 'Something answered, but not the way a chat endpoint does. Check the address and the model.';
  if (status && status >= 300 && status < 400)
    return `The endpoint sent Nyctr somewhere else (HTTP ${status}). Nyctr never follows that, so nothing more was sent.`;
  if (status === 401 || status === 403)
    return `The endpoint refused the key (HTTP ${status}). Check the secret.`;
  if (status === 404) return 'The endpoint does not know that address or that model (HTTP 404).';
  return `The endpoint refused the question (HTTP ${status}).`;
}

type Draft = Pick<
  ModelConnection,
  'endpoint' | 'model' | 'secret_ref' | 'trace' | 'timeout_seconds'
>;
/**
 * The form as it opens: what is in force, tracing included, so the list never reads as on when
 * nothing is traced. With no model anywhere the server offers a trace number only.
 */
const draftOf = (now: ModelConnection): Draft => ({
  endpoint: now.endpoint,
  model: now.model,
  secret_ref: now.secret_ref,
  trace: now.trace,
  timeout_seconds: now.timeout_seconds,
});

/**
 * Where the model is, set by an administrator. A key typed here goes to the server in one request
 * and is never shown again; the card holds it only while it is being typed. The server decides
 * which hosts an endpoint may be on.
 */
export function ModelPanel() {
  const read = useApi<ModelConnection>('/model');
  const [saved, setSaved] = useState<ModelConnection | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<'save' | 'test' | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [result, setResult] = useState<ModelTest | null>(null);
  // A typed key lives only in this state: never prefilled, never stored, and gone after a save,
  // a failed save, a discard, a change of choice and when the card goes away.
  const [choice, setChoice] = useState<ModelKeyChoice>('none');
  const [replacing, setReplacing] = useState(false);
  const [keyDraft, setKeyDraft] = useState('');
  // Forget reads the credential again without replacing `now`, which would wipe an unsaved
  // endpoint, model, trace or a key that is still being typed.
  const [credentialNow, setCredentialNow] = useState<ModelCredential | null>(null);
  const credentialRef = useRef<ModelCredential | null>(null);
  const now = saved ?? read.data;
  useEffect(() => {
    let live = true;
    const stop = watchForgottenKeys(async () => {
      try {
        const next = await api<ModelConnection>('/model');
        if (!live) return;
        credentialRef.current = next.credential;
        setCredentialNow(next.credential);
      } catch {
        // The next save sends the revision still on screen. A failed read does not invent one.
      }
    });
    return () => {
      live = false;
      stop();
    };
  }, []);
  useEffect(() => {
    if (!now) return;
    setDraft(draftOf(now));
    setChoice(now.credential.source);
    setReplacing(false);
  }, [now]);
  // A new error takes focus, so it is read out and is on screen at phone width.
  const errorBox = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (error) errorBox.current?.focus();
  }, [error]);
  if (!now || !draft)
    return read.error ? (
      <ErrorState message={read.error} retry={read.reload} />
    ) : (
      <Loading text="Loading the model…" />
    );
  const credential = credentialNow ?? now.credential;
  credentialRef.current = credential;
  const typing = choice === 'stored' && (!credential.saved || replacing);
  const changed =
    JSON.stringify(draft) !== JSON.stringify(draftOf(now)) ||
    choice !== credential.source ||
    typing ||
    keyDraft !== '';
  // A saved key opens only for the address it was saved for.
  const moved =
    choice === 'stored' &&
    credential.saved &&
    !replacing &&
    draft.endpoint.trim().replace(/\/+$/, '') !== now.endpoint;
  const discard = () => {
    setDraft(draftOf(now));
    setChoice(credential.source);
    setReplacing(false);
    setKeyDraft('');
    setNote(null);
    setResult(null);
    setError(null);
  };
  /** What the save sends. Replace and remove carry the revision just read; keep carries neither. */
  const saveBody = () => {
    const live = credentialRef.current ?? credential;
    const typingNow = choice === 'stored' && (!live.saved || replacing);
    const fields = { ...draft, secret_ref: choice === 'reference' ? draft.secret_ref : '' };
    const revision = live.revision ? { expected_secret_revision: live.revision } : {};
    if (choice === 'stored' && typingNow)
      return {
        ...fields,
        credential: choice,
        key_action: 'replace',
        api_key: keyDraft,
        ...revision,
      };
    if (choice !== 'stored' && live.saved)
      return { ...fields, credential: choice, key_action: 'remove', ...revision };
    return { ...fields, credential: choice, key_action: 'keep' };
  };
  const edit = (change: Partial<Draft>) => {
    setDraft({ ...draft, ...change });
    setError(null);
    setNote(null);
    setResult(null);
  };
  const run = async (kind: 'save' | 'test') => {
    setBusy(kind);
    setError(null);
    setNote(null);
    setResult(null);
    try {
      // A save started while forget is still reading the credential waits, then uses that read.
      await whenForgottenSettled();
      if (kind === 'test') setResult(await post<ModelTest>('/model/test'));
      else {
        const next = await put<ModelConnection>('/model', saveBody());
        credentialRef.current = next.credential;
        setCredentialNow(null);
        setSaved(next);
        savedKeysChanged();
        setNote('Saved. Press Test to check that the model answers.');
      }
    } catch (e) {
      // Only the stale-revision conflict reloads. The API also uses 409 for a locked key store and
      // for the demo workspace; those say their own reason and keep what was typed.
      if (kind === 'save' && e instanceof ApiError && e.status === 409 && e.message === STALE) {
        try {
          const next = await api<ModelConnection>('/model');
          credentialRef.current = next.credential;
          setCredentialNow(null);
          setSaved(next);
          setError(CHANGED);
        } catch {
          setError(
            'This model connection changed, and the new version could not be loaded. Save again to retry.',
          );
        }
      } else setError(failureText(e));
    } finally {
      setKeyDraft('');
    }
    setBusy(null);
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void run('save');
  };
  const [least, most] = now.seconds;
  return (
    <Panel
      title="Model"
      hint="The model answers questions and explains findings. It sees only the evidence Nyctr shows it, and it cannot change anything."
    >
      <form className="form-stack" onSubmit={submit} aria-busy={busy !== null}>
        {!now.editable ? (
          <Notice>
            {now.connected
              ? 'This is the demo workspace. Its model was set on the server and cannot be changed here.'
              : 'This is the demo workspace. It answers from samples, and a model cannot be connected here.'}
          </Notice>
        ) : (
          !now.connected &&
          !now.problem && (
            <Notice>
              No model is connected, so the assistant is off. The list of what needs you is
              rule-based and always works.
            </Notice>
          )
        )}
        {now.problem && (
          <InlineError
            message={
              // What was saved here, or what the server itself was given: the sentence says which.
              now.source === 'console'
                ? `The saved model cannot be used right now. ${now.problem}`
                : now.problem
            }
          />
        )}
        <Field
          label="Endpoint"
          hint={
            !now.editable
              ? 'The address of a chat endpoint.'
              : now.hosts.length
                ? `The address of a chat endpoint, for example ${now.hosts[0]}/v1. Whoever runs the Nyctr server allows these servers, each exactly as written: ${now.hosts.join(', ')}.`
                : 'The address of a chat endpoint. Whoever runs the Nyctr server has not allowed any server yet (NYCTR_MODEL_HOSTS).'
          }
        >
          <input
            required
            maxLength={300}
            disabled={!now.editable}
            value={draft.endpoint}
            onChange={(e) => edit({ endpoint: e.target.value })}
          />
        </Field>
        <Field label="Model" hint="The model's name, as the endpoint knows it.">
          <input
            required
            maxLength={200}
            disabled={!now.editable}
            value={draft.model}
            onChange={(e) => edit({ model: e.target.value })}
          />
        </Field>
        <ModelKeyFields
          credential={credential}
          choice={choice}
          onChoice={(next) => {
            setChoice(next);
            setNote(null);
            setResult(null);
          }}
          replacing={replacing}
          onReplacing={(value) => {
            setReplacing(value);
            setError(null);
          }}
          secretName={now.secret_ref}
          draft={keyDraft}
          onDraft={setKeyDraft}
          offerServer={
            now.source === 'deployment' || now.key === 'server' || credential.source === 'server'
          }
          moved={moved}
          disabled={!now.editable || busy !== null}
          reference={
            <Field
              label="Name of the secret"
              hint="The name of a secret on the server that holds the key. It starts with NYCTR_MODEL_SECRET_. Never type the key itself here."
            >
              <input
                required
                maxLength={120}
                autoComplete="off"
                spellCheck={false}
                disabled={!now.editable}
                value={draft.secret_ref}
                onChange={(e) => edit({ secret_ref: e.target.value })}
              />
            </Field>
          }
        />
        {/* Each field keeps its own height: the two hints are not the same length. */}
        <div className="grid2" style={{ alignItems: 'start' }}>
          <Field
            label="Tracing"
            hint={
              'A trace lets a tracing proxy in front of the model group calls and review them. It says what a call is for and which Nyctr version sent it, never a person, a device or the key. Choose a tracing proxy only when one sits in front of the model, because some endpoints refuse a request field they do not know. Otherwise choose A trace number only.' +
              (now.source === 'deployment'
                ? ' The choice shown was set on the server (NYCTR_AI_TRACE). Saving keeps it unless you pick another.'
                : '')
            }
          >
            <select
              disabled={!now.editable}
              value={draft.trace}
              onChange={(e) => edit({ trace: e.target.value as TraceStyle })}
            >
              {traceChoices(now.styles, draft.trace).map((choice) => (
                <option key={choice.value} value={choice.value}>
                  {choice.label}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Time limit" hint={`Seconds to wait for an answer, ${least} to ${most}.`}>
            <input
              type="number"
              required
              min={least}
              max={most}
              disabled={!now.editable}
              value={draft.timeout_seconds}
              onChange={(e) => edit({ timeout_seconds: Number(e.target.value) })}
            />
          </Field>
        </div>
        <div className="bar">
          <span className="aside">
            {now.source === 'console' && 'Saved here. It replaces what was set on the server.'}
            {now.source === 'deployment' &&
              'This starting value was set on the server with NYCTR_AI_BASE_URL and NYCTR_AI_MODEL. What you save here replaces it.'}
            {now.source === 'none' &&
              now.editable &&
              'Nothing is set on the server and nothing is saved here.'}
          </span>
          <span className="bar">
            <button
              className="button secondary"
              type="button"
              disabled={busy !== null || changed || !now.connected}
              title={changed ? 'Save first: the test uses what is saved.' : undefined}
              onClick={() => void run('test')}
            >
              {busy === 'test' ? 'Testing…' : 'Test'}
            </button>
            {changed && (
              <button
                className="button secondary"
                type="button"
                disabled={busy !== null}
                onClick={discard}
              >
                Discard changes
              </button>
            )}
            <button
              className="button primary"
              type="submit"
              disabled={busy !== null || !changed || !now.editable || moved}
            >
              {busy === 'save' ? 'Saving…' : 'Save'}
            </button>
          </span>
        </div>
        {error && (
          <div ref={errorBox} tabIndex={-1} className="model-error-focus">
            <InlineError message={error} />
          </div>
        )}
        {note && <Success>{note}</Success>}
        {result &&
          (result.outcome === 'reachable' ? (
            <Success>{testText(result)}</Success>
          ) : (
            <InlineError message={testText(result)} />
          ))}
      </form>
    </Panel>
  );
}
