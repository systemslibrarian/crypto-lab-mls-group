import { randomBytes, utf8 } from '../crypto/ciphersuite';
import { expandWithLabel } from '../crypto/hkdf';

interface SenderData {
  epoch: number;
  generation: number;
  senderLeaf: number;
  reuseGuard: Uint8Array;
}

interface ApplicationMessage {
  senderData: SenderData;
  ciphertext: Uint8Array;
}

export function guardedNonce(baseNonce: Uint8Array, guard: Uint8Array): Uint8Array {
  if (baseNonce.length !== 12 || guard.length !== 4) {
    throw new Error('Expected a 12-byte nonce and a four-byte reuse guard.');
  }
  const nonce = baseNonce.slice();
  for (let i = 0; i < guard.length; i++) nonce[i] ^= guard[i];
  return nonce;
}

async function generationInputs(secret: Uint8Array, sender: SenderData, usage: KeyUsage) {
  const keyBytes = expandWithLabel(secret, 'key', new Uint8Array(), 16);
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, [usage]);
  const nonce = expandWithLabel(secret, 'nonce', new Uint8Array(), 12);
  const { epoch, generation, senderLeaf } = sender;
  // This teaching model uses local JSON framing for its associated data.
  const aad = utf8(JSON.stringify({ epoch, generation, senderLeaf, content_type: 'application' }));
  return { key, params: { name: 'AES-GCM', iv: guardedNonce(nonce, sender.reuseGuard), additionalData: aad } };
}

export async function sealApplication(secret: Uint8Array, metadata: Omit<SenderData, 'reuseGuard'>, plaintext: Uint8Array): Promise<ApplicationMessage> {
  const senderData = { ...metadata, reuseGuard: randomBytes(4) };
  const { key, params } = await generationInputs(secret, senderData, 'encrypt');
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(params, key, plaintext));
  return { senderData, ciphertext };
}

export async function openApplication(secret: Uint8Array, message: ApplicationMessage): Promise<Uint8Array> {
  const { key, params } = await generationInputs(secret, message.senderData, 'decrypt');
  return new Uint8Array(await crypto.subtle.decrypt(params, key, message.ciphertext));
}
