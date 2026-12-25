// The service owns the mailbox. These fixtures supply only synthetic storage and directory responses.
export function safeHost(Service, owner, peer, encode) {
  const directory = new Map([owner, peer].map(k => [k.hash, k]))
  const api = {
    safeSessionChanges$: { subscribe: () => ({ unsubscribe() {} }) },
    getSafeSessionGeneration: () => 1, isAuthorized: () => true,
    getValutXLinks: async () => [{
      vaultxAddressHash: owner.hash, publicKey: encode(owner.publicKey),
      ciphertext: JSON.stringify({ code: owner.address, privateKey: encode(owner.decryptionKey),
        validationKey: encode(owner.validationKey) })
    }],
    decryptString: async value => value,
    isCurrentSafeInboxAddress: async hash => hash === owner.hash,
    getEyesPrivateKeys: async () => ({
      signingKey: { key: encode(owner.signingKey), id: 0 }, privateKeys: [{ key: encode(owner.decryptionKey) }]
    }),
    getEyesPublicKey: async hash => {
      const key = directory.get(hash)
      if (key) return encode(key.publicKey)
    },
    getEyesValidationKeys: async (hash, id) => {
      const key = directory.get(hash)
      return key ? [{ id, validationKey: encode(key.validationKey) }] : []
    }
  }
  const lookup = async () => ({
    recipientAddress: peer.hash, publicKey: peer.publicKey, displayAddress: peer.address
  })
  const addresses = {
    resolveVaultxRecipient: lookup, resolveSafeIdentityRecipient: lookup, resolveDirectSafeIdentityRecipient: lookup,
    getSafeIdentityAddress: async () => owner.address,
    getReceiveAddressSigningKey: async address => {
      if (address !== owner.address) throw new Error('Address does not belong to this fixture')
      return { key: owner.signingKey.slice(), id: 0, publicKey: encode(owner.publicKey),
        senderValidationKey: encode(owner.validationKey), replyAddressHash: owner.replyOnly ? owner.hash : undefined }
    }
  }
  return { api, addresses, messaging: new Service(api, addresses) }
}

// Capture the actual bytes sent by Drop's multipart transport without contacting storage.
export async function dropUpload(Service, to, note, files) {
  const original = globalThis.XMLHttpRequest
  const uploaded = []
  let publication
  const api = {
    async initVaultXAttachmentUpload(address, { key, iv, uploadCapability }) {
      if (address !== to.address) throw new Error('Unexpected upload destination')
      return { uploadId: 'upload', signedUrl: '/part', uploadCapability,
        archive: { t: 'Msg', arr: { key, iv: standardBase64(iv), v: 2, addr: to.recipient.addressHash } } }
    },
    getVaultXAttachmentUploadUrl: async () => ({ signedUrl: '/part' }),
    completeVaultXAttachmentUpload: async (_, archive) => ({ archive }),
    async publishVaultXMessage(address, _, sealedHeader, descriptors) {
      if (address !== to.address) throw new Error('Unexpected message destination')
      publication = { recipientHash: to.recipient.addressHash, sealedHeader, descriptors }
      return { messageID: 1 }
    }
  }
  globalThis.XMLHttpRequest = class {
    upload = {}
    status = 200
    open(method, url) {
      if (method !== 'PUT' || url !== '/part') throw new Error('Unexpected storage request')
    }
    setRequestHeader() {}
    getResponseHeader(name) { return name === 'ETag' ? 'etag' : null }
    send(chunk) {
      uploaded.push(new Uint8Array(chunk))
      this.onload()
    }
  }
  try {
    await new Service(api).send({ ...note, files, to: { ...to, allowAttachments: true } },
      () => {}, new AbortController().signal)
    return { publication, uploaded }
  } finally {
    if (original === undefined) delete globalThis.XMLHttpRequest
    else globalThis.XMLHttpRequest = original
  }
}

function standardBase64(iv) {
  return btoa(atob(iv.replaceAll('-', '+').replaceAll('_', '/')))
}
