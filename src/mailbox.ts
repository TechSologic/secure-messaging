import { commitments, resolve, targetOf } from './address.js'
import { reopen } from './attachments.js'
import { compose, composeCommand, portable } from './compose.js'
import { callAdapter, check, current, run, unwrap } from './internal.js'
import { readFile, receive } from './read.js'
import type { Replies } from './read.js'
import type { SavedAttachment, MailboxOptions, WorkerBridge } from './platform-types.js'
import type { Mailbox, Task } from './types.js'

const mailboxes = new WeakMap<Mailbox, MailboxOptions>()

export function createMailbox(config: MailboxOptions): Mailbox {
  const lifetime = new AbortController()
  const closed = AbortSignal.any([config.closed, lifetime.signal])
  const options = Object.freeze({ ...config, closed })
  const routes: Replies = new WeakMap()
  const mailbox: Mailbox = {
    seal(draft, signal) {
      return run(closed, signal, active => compose(options, draft.from, targetOf(draft.to), draft, active))
    },
    reply(original, draft, signal) {
      return run(closed, signal, async active => {
        const route = routes.get(original)
        check(route && !('from' in draft) && !('to' in draft) &&
          (draft.kind === undefined || draft.kind === 'message' || draft.kind === 'checklist'), 'route-changed')
        const { addressHash, validationFingerprint } = await commitments(route.to)
        current(active)
        const key = unwrap(await callAdapter(() => options.directory.encryptionKey(
          { addressHash, validationFingerprint }, active), 'key-unavailable'))
        return compose(options, route.from, await resolve(route.to, key), draft, active)
      })
    },
    sealCommand(draft, signal) {
      return run(closed, signal, active => composeCommand(options, draft, active))
    },
    open(input, signal) {
      return run(closed, signal, active => receive(options, input, routes, active))
    },
    sealFile(draft, signal) {
      return run(closed, signal, active => portable(options, draft.from, targetOf(draft.to), draft, active))
    },
    openFile(bytes, signal) {
      return run(closed, signal, active => readFile(options, bytes, active))
    },
    close() { lifetime.abort() }
  }
  mailboxes.set(mailbox, options)
  return Object.freeze(mailbox)
}

export function reopenAttachment(mailbox: Mailbox, binding: SavedAttachment, worker: WorkerBridge,
                                 signal?: AbortSignal): Task<void> {
  const options = mailboxes.get(mailbox)
  return run(options?.closed, signal, active => {
    check(options, 'closed')
    return reopen(options, binding, worker, active)
  }, 'attachment-error')
}
