# The model

Nyctr's assistant answers an administrator's questions and explains findings
through one chat endpoint that speaks the common chat-completions interface
(`POST <endpoint>/chat/completions`). The model sees only the bounded, redacted
evidence pack, has no credentials and no tools, and cannot change anything. With
no model connected the assistant is off; the list of what needs a person is
rule-based and always works.

## Connecting it

An administrator connects the model in the console: **Setup, This installation,
Model**. The card takes the endpoint, the model's name, the name of the secret
that holds the key, how calls are traced and a time limit of 5 to 120 seconds.
**Test** sends one tiny fixed question and says how it went: the model answered,
the endpoint refused (with the HTTP status), it could not be reached, something
answered in the wrong shape, or no answer came in time. Nothing the endpoint
said is repeated.

The key can be typed in the card (**Type the key here**) or named as a server secret
(**Use a server secret**). A typed key is stored encrypted, shown only as saved,
never read back, and cleared from the page once saved. It needs the key that
unlocks saved keys: see the [deploy README](../deploy/README.md#encryption-key).
While that key is missing or does not match, the model is off and says why. It
does not use the server's own key instead. After a lost key, **Forget saved
keys** removes the saved value and the key is typed again.

The server's own settings keep working. `NYCTR_AI_BASE_URL`, `NYCTR_AI_MODEL`
and `NYCTR_AI_API_KEY` are the starting value; once an administrator saves in
the console, the console's value is the one in force, and the card says which
of the two it is. An installation with only the server's settings sends what it
always sent: no trace header, unless the operator sets `NYCTR_AI_TRACE`. Every save is audited with the old and new settings. The demo
workspace cannot connect a model.

## Where the key may be sent

Whoever runs the server decides this, not the administrator in the browser:

| Server setting | Effect |
| --- | --- |
| `NYCTR_MODEL_HOSTS` | Comma-separated servers an endpoint may be on. A bare name, `llm.example.org`, allows HTTPS on port 443 only. Any other port, or plain HTTP, must be written in full with no path: `https://llm.example.org:8443`, `http://proxy.internal:4000`. A name is a plain server name in either form: no wildcard and no trailing dot. The server in `NYCTR_AI_BASE_URL` is always allowed, on its own scheme and port only. Empty allows no other server. |
| `NYCTR_MODEL_SECRET_<NAME>` | One key the console can name. The console takes the name, never the key. |

- The secret's name must match `NYCTR_MODEL_SECRET_*` and be set on the server.
  A source's secret (`NYCTR_CONNECTOR_SECRET_*`) is refused here, and a model's
  is refused for a source.
- `NYCTR_AI_API_KEY` is sent only to the server in `NYCTR_AI_BASE_URL` (same
  scheme, host and port). An endpoint saved in the console on any other server
  gets a key only by naming a `NYCTR_MODEL_SECRET_*`.
- A listed name is never trusted in clear text or on another port. Listing
  `llm.example.org` does not allow `http://llm.example.org` or
  `https://llm.example.org:8443`: each of those is another entry, and the
  operator writes it only if it is meant. So a proxy inside the same cluster or
  Compose network on plain HTTP is listed as, say, `http://proxy.internal:4000`,
  and that traffic should stay off any shared network.
- The same holds for the server's own endpoint: its scheme and port are part
  of where `NYCTR_AI_API_KEY` may go, and of what the console may save without
  a list entry.
- An endpoint saved in the console with a sign-in name, a password, a question
  mark or a `#` is refused, and so is a cloud metadata or link-local address,
  listed or not. That refusal applies to connections made in the console. The
  server's own `NYCTR_AI_BASE_URL` is the operator's choice and is not checked
  that way.
- No redirect is followed. An endpoint that answers with one is reported as
  refused, and the key goes nowhere else.
- Both lists are checked when a value is saved and again before every call, so
  taking a server or a secret away on the server stops the calls. The assistant
  is then off, and the list of what needs a person says why.
- A server address that cannot be used (`NYCTR_AI_BASE_URL` with no server name,
  or a port that is not a number from 1 to 65535) does not stop the server. The
  model is off, and the card and the list of what needs a person say that the
  server's setting must be corrected.
- A saved value that a version of Nyctr cannot read (after a rollback, for
  example) never falls back to the server's own endpoint and key. The model is
  off, the card and the list of what needs a person say the setting must be
  saved again, and nothing is sent until it is.

In the Helm chart these are `assistant.hosts` and `assistant.secrets`; in
Compose, `NYCTR_MODEL_HOSTS` and one `NYCTR_MODEL_SECRET_<NAME>` line per key.

## Putting a tracing proxy in front

To see every call the model receives, point the endpoint at a proxy that speaks
the same chat-completions interface and records what passes through it, and let
the proxy hold the real provider's key. Allow the proxy in
`NYCTR_MODEL_HOSTS` (in full if it is on plain HTTP or its own port), give Nyctr the proxy's own key as a `NYCTR_MODEL_SECRET_*`,
and connect it in the console.

Nyctr describes each call in the request. The card's **Tracing** choice sets
how much. When no model is set on the server, a new connection saved in the
console sends a trace number only unless the administrator picks otherwise.
When the server already sets a model, the card starts from the server's trace
choice and keeps it until the administrator changes it. A setting already saved as `proxy`
or `proxy_body` still sends the fields in the body's `metadata`. The server's
own settings are not traced unless `NYCTR_AI_TRACE` is set to `standard`,
`proxy` or `proxy_body` (`assistant.trace` in the Helm chart); the default
there is `off`:

| Choice | What is sent |
| --- | --- |
| Off | No trace header and no `metadata`. |
| A trace number only | `traceparent`, the W3C header, with a new 32-hex trace id per call. |
| Only for a tracing proxy, inside the request | `traceparent`, and the fields below in the body's `metadata` object. Choose this only when a tracing proxy such as LiteLLM sits in front of the model, because some endpoints refuse a request field they do not know. Otherwise choose a trace number only. |

`proxy` and `proxy_body` send the same request. A setting saved under either
name still loads after an upgrade. Nyctr does not rewrite it, and the
administrator does not have to save it again. The card shows one line for both.

No header Nyctr adds has an underscore in its name. A gateway in front of the
proxy rejects or drops such a header before the proxy sees the call: Envoy
answers HTTP 400 (`http1.unexpected_underscore`), and nginx drops the header
in its usual setup. The fields therefore go in `metadata`. A tracing proxy
that records calls from that object reads these names. LiteLLM does, and
passes them to Langfuse.

| Field | Name in `metadata` | Value |
| --- | --- | --- |
| Trace id | `trace_id` | The trace id in `traceparent`. |
| What the call is for | `trace_name` | `nyctr.question`, `nyctr.explanation`, `nyctr.test`, or `nyctr.analysis` for a verdict on a blocked name. |
| What it is about | `session_id` | `finding:` and 16 hex characters of a keyed digest of the finding's id, so calls about one finding group together. Absent when a call is about nothing in particular. |
| The rest | `trace_metadata` | An object: `nyctr_version`, `prompt_version`, `purpose`, `subject_kind`, `mode`. |
| Version | `trace_release` | The Nyctr version. |

The field names sit in one table in `nyctr/model.py`.
Nyctr does not know or care which proxy is there. Nothing about a person or a
device is in a trace: no name, email, device name, hardware or network address,
and never the key. An id is sent as a keyed digest (HMAC-SHA256) because ids
of findings are built from device ids, and a plain digest could be matched
against guessed ids by anyone who knows how an id begins. The key is 32 random
bytes this installation makes at start-up and keeps in its own database. A
call only reads that key. A database error while reading it, or a key that is
missing or empty, does not fail the call: that call is sent with no session,
and never with a digest that was not keyed. It is not the model's key, it is
in no request, answer or audit record and in no log line Nyctr writes, and
two installations give the same finding different sessions. SQL statement
logging, which is off unless
whoever runs the server turns it on, writes stored values as they are saved,
this key included. Replacing it only splits old and new traces into separate
groups.

## A verdict on a blocked name

An administrator can ask for a judgement on a blocked name (`POST /api/analyses`)
and read it back (`GET /api/analyses/{id}`). Members, the portal address and a
caller with no session are refused. A block id or an analysis id that contains
a null byte is refused with 422, and the model is not asked. One administrator
can ask 30 times in 10 minutes. The next ask is refused before a lookup or the
model call. There is no console page for it.

The model sees a fixed system prompt and one JSON object: the name, and the
facts Nyctr gathered, each with its id. The name, a list's name, a reason and
the registrar are bounded and cleaned, and each is only a string under the key
`data`. The prompt tells the model that text is data and not instructions. The
object carries no person, no device, no hardware address and no network
address. Where a name resolves is sent as a count, or as the fixed words for a
refusal, never as the addresses themselves.

The only answer that is kept is one JSON object: `verdict` (`justified`,
`not_justified` or `cannot_tell`), `risk` (`low`, `medium`, `high` or
`unknown`), `reasons` (each naming a fact id that was sent, and a short
sentence) and `uncertainty`. Any other key is dropped. A repeated key is
refused. A reason that names a fact that was not sent is dropped, and the
text is cleaned again. A null byte and any other control character is removed.
At most eight reasons are kept, and each sentence is cut to 240 characters. If no reason is left, or the reply is prose, empty,
two objects of which the first does not match, or a word that is not one of
those listed, the model's part is `invalid`. No model is `missing`. A call
that does not succeed is `failed`. A call that runs out of time, or a
judgement that runs past 45 seconds, is `timed_out`. The model call itself
waits at most 20 seconds. A missing, failed, invalid or timed-out answer is
stored with no verdict and no risk, so a missing or broken answer is never
turned into a low one. `cannot_tell` is stored as its own state. Its verdict
is `cannot_tell` and the risk word that came with it is not stored. A later
rule is told that answer is not present, including when an older row still
holds a risk word beside it. The model's raw reply is not stored.

The model holds no credentials and cannot edit a rule. The only thing a later
rule can read from a stored verdict is whether a valid answer is present, the
verdict and the risk. A risk score alone never opens access. A model's Analysis
may be one condition of the Administrator's Access rule, in the tiers the
Administrator switched on; by itself it opens nothing. No model output edits a
rule, cuts a device off, lengthens or widens access, or opens a deliberate
Block.

The request's `user` field is never sent. The proxy still sees
the request itself, which holds the redacted evidence pack and the
administrator's question, so run it where that may be kept.

Known limits: some web servers in front of a proxy drop headers that hold an
underscore, in which case calls still work and traces are not grouped. Whether
a given proxy version turns the metadata header's JSON text back into fields
has not been checked against a running proxy.
