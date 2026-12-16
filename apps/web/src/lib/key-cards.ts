/**
 * The saved-keys card and the model and notice cards stay mounted together, and a save on one
 * has to be seen by the others. These signals stay in the page: they carry no key and no count.
 */

type Listener = () => void | Promise<void>;

const changed = new Set<Listener>();
const forgotten = new Set<Listener>();

/** The latest forget's credential refresh. A save waits on this before it sends a revision. */
let pending: Promise<void> = Promise.resolve();

function listen(set: Set<Listener>, listener: Listener): () => void {
  set.add(listener);
  return () => set.delete(listener);
}

function call(listener: Listener): Promise<void> {
  return Promise.resolve()
    .then(listener)
    .then(
      () => undefined,
      () => undefined,
    );
}

/** The saved-keys card reads the count again when a model or notice save may have changed it. */
export const watchSavedKeys = (listener: Listener) => listen(changed, listener);

/** Tells the saved-keys card to read the count again. */
export function savedKeysChanged(): void {
  for (const listener of changed) void call(listener);
}

/** The model and notice cards read their credential again after every saved key is removed. */
export const watchForgottenKeys = (listener: Listener) => listen(forgotten, listener);

/** Tells those cards that forget succeeded, and remembers their refresh so a save can wait. */
export function savedKeysForgotten(): void {
  const waits: Promise<void>[] = [];
  for (const listener of forgotten) waits.push(call(listener));
  pending = Promise.all(waits).then(() => undefined);
}

/** Resolves when the credential refresh started by the latest forget has settled. */
export const whenForgottenSettled = () => pending;
