import type { SafeSession } from '@techsologic/consent-key-management/client';
import { contactMessages } from '@techsologic/secure-messaging';
import type { MessageDelivery } from '@techsologic/secure-messaging';

export async function prepareMessage(session: SafeSession, address: string, text: string) {
  const contact = await contactMessages(session, address);
  return contact.seal(new TextEncoder().encode(text));
}

export async function sendMessage(session: SafeSession, address: string, delivery: MessageDelivery, text: string) {
  const contact = await contactMessages(session, address);
  return contact.send(new TextEncoder().encode(text), delivery);
}
