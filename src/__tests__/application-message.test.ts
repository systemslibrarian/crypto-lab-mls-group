import { expect, it } from 'vitest';
import { guardedNonce, openApplication, sealApplication } from '../group/application-message';
import { createInitialGroupState } from '../group/group-state';

it('applies the guard to the first four bytes and preserves the base nonce', () => {
  const base = Uint8Array.from({ length: 12 }, (_, i) => i);
  expect([...guardedNonce(base, Uint8Array.of(8, 8, 8, 8))]).toEqual([8, 9, 10, 11, 4, 5, 6, 7, 8, 9, 10, 11]);
  expect([...base]).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
});

it('opens a UTF-8 message with the transmitted four-byte sender guard', async () => {
  const key = new Uint8Array(32).fill(42);
  const text = new TextEncoder().encode('Hello, 世界');
  const packet = await sealApplication(key, { epoch: 4, generation: 2, senderLeaf: 0 }, text);
  expect(packet.senderData.reuseGuard.length).toBe(4);
  expect(await openApplication(key.slice(), packet)).toEqual(text);
});

it('records distinct application generations for overlapping sends', async () => {
  const group = createInitialGroupState();
  await Promise.all([group.sendApplication(0, 'one'), group.sendApplication(0, 'two')]);
  const sent = group.transcript.filter(entry => entry.kind === 'application');
  expect(sent.map(e => e.generation).sort()).toEqual([1, 2]);
  expect(sent.map(e => e.detail).sort()).toEqual(['one', 'two']);
  expect(sent.every(e => /^[0-9a-f]{8}$/.test(e.reuseGuard ?? ''))).toBe(true);
});
