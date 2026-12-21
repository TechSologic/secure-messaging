import type { SafeSession } from '@techsologic/consent-key-management/client';
import { contactMessages } from '@techsologic/secure-messaging';

export async function prepareMessage(session: SafeSession, address: string, text: string) {
  const contact = await contactMessages(session, address);
  return contact.seal(new TextEncoder().encode(text));
}
