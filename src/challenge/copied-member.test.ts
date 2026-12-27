import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/histories.json';
import { COMMITS, LEAST, MESSAGES, createCopiedMemberGame, drawHistory, readHistory, replay, type Step } from './copied-member';

/** Histories with answers worked out by hand. The Python kit reproduces the same file. */
const histories = fixture.histories as { why: string; history: Step[]; readable: boolean[] }[];

interface Info { members: string[]; messages: string[]; history: { event: string; by?: string; member?: string; message?: string }[] }

/** A student's program, written again here from the rules of the game: ask who made the commit. */
function follow(info: Info, everyCommitHelps = false): boolean[] {
  let copied = '';
  let inside = false;
  const readable = new Set<string>();
  for (const step of info.history) {
    if (step.event === 'copy_member') { copied = step.member!; inside = true; }
    else if (step.event === 'commit') { if (everyCommitHelps || step.by === copied || step.member === copied) inside = false; }
    else if (inside) readable.add(step.message!);
  }
  return info.messages.map((name) => readable.has(name));
}

describe('Copied member Challenge', () => {
  it('reproduces every history that was worked out by hand, with the real group', async () => {
    expect(histories).toHaveLength(5);
    for (const { why, history, readable } of histories) {
      expect((await replay(history)).map((one) => one.answer), why).toEqual(readable);
      expect(readHistory(history).map((one) => one.readable), why).toEqual(readable);
    }
  });

  it('gives the program the whole history and nothing about the outcome', async () => {
    const { history } = histories[0]!;
    expect(await createCopiedMemberGame(history).oracles.info!(null)).toEqual({ members: ['Alice', 'Bob', 'Charlie'], messages: [...MESSAGES], history });
  });

  it('is won in fresh games by asking who made the commit, and never by trusting every commit', async () => {
    for (let trial = 0; trial < 12; trial += 1) {
      const history = drawHistory();
      const game = createCopiedMemberGame(history);
      const info = await game.oracles.info!(null) as unknown as Info;
      expect(await game.finish(game.parseResult(follow(info)))).toMatchObject({ won: true, title: 'All 8 predictions are right' });
      const careless = createCopiedMemberGame(history);
      const lost = await careless.finish(careless.parseResult(follow(info, true)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that the attacker cannot read it\. The attacker opened every commit since the copy/);
    }
  }, 30_000);

  it('draws histories in which many lists of answers occur and all four careless rules fail', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 1500; draw += 1) {
      const history = drawHistory();
      const reading = readHistory(history);
      const answers = reading.map((one) => one.readable);
      const yes = answers.filter(Boolean).length;
      expect(yes >= LEAST && MESSAGES.length - yes >= LEAST).toBe(true);
      expect(history.filter((step) => step.event === 'copy_member')).toHaveLength(1);
      expect(history.filter((step) => step.event === 'commit')).toHaveLength(COMMITS);
      for (const rule of ['everyCommitHelps', 'wholeCopiedEpoch', 'insideForEver', 'onlyCopiedMember'] as const) {
        expect(reading.some((one) => one.careless[rule] !== one.readable), rule).toBe(true);
      }
      lists.add(answers.join());
    }
    // 238 lists are equally likely. 1,500 draws miss one of them about once in two runs, and 20 never.
    expect(lists.size).toBeGreaterThan(218);
  });

  it('says how each message opened or why it did not', async () => {
    const own = (await replay(histories[0]!.history)).map((one) => one.why).join(' ');
    expect(own).toContain('The message was sent before the copy, and its key was already used and deleted.');
    expect(own).toContain('The attacker opened every commit since the copy with the copied private key of Bob, so it holds the keys of epoch');
    expect(own).toMatch(/Bob made the commit in step \d+\. Its fresh secret was not sealed to the copied key/);
    const removed = (await replay(histories[2]!.history)).map((one) => one.why).join(' ');
    expect(removed).toMatch(/Charlie was removed in step \d+\. The fresh secret was sealed only to the members who stayed/);
  });
});
