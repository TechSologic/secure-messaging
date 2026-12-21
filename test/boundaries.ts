import type { SafeSession } from '@techsologic/consent-key-management/client';
import { contactMessages } from '@techsologic/secure-messaging';
declare const session: SafeSession;
// @ts-expect-error An established contact address is required.
contactMessages(session);
// @ts-expect-error The envelope must be encoded bytes.
contactMessages(session, 'example').open('text');
