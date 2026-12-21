import type { ConsentSession } from '@techsologic/consent-key-management/client';
import { contactMessages } from '@techsologic/secure-messaging';
import type { MessageDelivery } from '@techsologic/secure-messaging';

export async function prepareMessage(session: ConsentSession, address: string, text: string) {
  const contact = await contactMessages(session, address);
  return contact.seal(new TextEncoder().encode(text));
}

export async function sendMessage(session: ConsentSession, address: string, delivery: MessageDelivery, text: string) {
  const sealed = await prepareMessage(session, address, text);
  await sealed.deliver(delivery);
}
