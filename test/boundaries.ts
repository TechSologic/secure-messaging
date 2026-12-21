import type { SafeSession } from '@techsologic/consent-key-management/client';
import { contactMessages } from '@techsologic/secure-messaging';

declare const session: SafeSession;
declare const contact: Awaited<ReturnType<typeof contactMessages>>;
// @ts-expect-error An established contact address is required.
contactMessages(session);
// @ts-expect-error The envelope must be encoded bytes.
contact.open('text');

// @ts-expect-error Delivery receives bytes, never a decoded string.
contact.send(new Uint8Array(), { deliver: async (_address: string, _text: string) => {} });
