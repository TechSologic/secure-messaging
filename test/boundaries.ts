import type { ConsentSession } from '@techsologic/consent-key-management/client';
import { contactMessages } from '@techsologic/secure-messaging';

declare const session: ConsentSession;
declare const contact: Awaited<ReturnType<typeof contactMessages>>;
// @ts-expect-error An established contact address is required.
contactMessages(session);
// @ts-expect-error The envelope must be encoded bytes.
contact.open('text');

declare const sealed: import('@techsologic/secure-messaging').SealedMessage;
// @ts-expect-error Delivery receives bytes, never a decoded string.
sealed.deliver({ deliver: async (_address: string, _text: string) => {} });
// @ts-expect-error The recipient cannot be replaced at delivery time.
sealed.deliver('another-contact');
// @ts-expect-error No public reference to the retained ciphertext buffer.
sealed.bytes.fill(0);
