/**
 * Challenge game: predict what an attacker can read after it copied one member of a group.
 *
 * Every game is a new history of a small group: eight messages and five commits. An attacker records
 * everything and copies the secrets of one member at one moment. The student receives the history and
 * predicts, for every message, whether the attacker can read it. Then the lab plays the history with
 * its own TreeKEM, key schedule and message code, and lets the attacker follow every later commit.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { u16be, utf8 } from '../crypto/ciphersuite';
import { deriveSecret, expandWithLabel } from '../crypto/hkdf';
import { openApplication, sealApplication } from '../group/application-message';
import { GroupStateModel } from '../group/group-state';
import { deriveEpochSecrets } from '../group/key-schedule';
import { memberName } from '../group/members';
import { commitWithProposals } from '../proposals/commit';
import { RatchetTree } from '../tree/ratchet-tree';
import { applyUpdatePath, generateUpdatePath } from '../tree/treekem';
import {
  createScenarioGame,
  drawAnswers,
  pick,
  randomBelow,
  shuffled,
  yesOrNo,
  type Outcome,
  type ScenarioRound,
} from './scenario-game';

export const MESSAGES = ['red', 'blue', 'green', 'gold', 'grey', 'pink', 'teal', 'brown'] as const;
/** At least this many messages can be read, and at least this many cannot. */
export const LEAST = 2;
export const COMMITS = 5;
const START = ['Alice', 'Bob', 'Charlie'] as const;
const NEWCOMER = 'Dave';

export type Step =
  | { readonly event: 'send'; readonly by: string; readonly message: string }
  | { readonly event: 'commit'; readonly by: string; readonly change: 'update' | 'add' | 'remove'; readonly member?: string }
  /** The attacker copies all the secrets that this member holds at this moment. */
  | { readonly event: 'copy_member'; readonly member: string };

type Change = 'update' | 'add' | 'remove';

export const rules = yesOrNo({
  exercise: 'copied-member',
  noun: 'message',
  shape: 'True if the attacker can read the message, False if not.',
  yes: 'that the attacker can read it',
  no: 'that the attacker cannot read it',
});

export interface Reading {
  readonly readable: boolean;
  readonly careless: {
    /** Every new epoch shuts the attacker out, whoever made the commit. */
    readonly everyCommitHelps: boolean;
    readonly wholeCopiedEpoch: boolean;
    readonly insideForEver: boolean;
    readonly onlyCopiedMember: boolean;
  };
}

/** Follow the epochs on paper. For each message: the right answer, and four careless ones. */
export function readHistory(history: readonly Step[]): Reading[] {
  let epoch = 0;
  let inside = false;
  let copied: { member: string; epoch: number } | undefined;
  const seen = new Map<string, { epoch: number; inside: boolean; after: boolean; by: string }>();
  for (const step of history) {
    if (step.event === 'copy_member') {
      copied = { member: step.member, epoch };
      inside = true;
    } else if (step.event === 'commit') {
      epoch += 1;
      if (copied && (step.by === copied.member || step.member === copied.member)) inside = false;
    } else {
      seen.set(step.message, { epoch, inside, after: copied !== undefined, by: step.by });
    }
  }
  return MESSAGES.map((name) => {
    const at = seen.get(name)!;
    return {
      readable: at.inside,
      careless: {
        everyCommitHelps: at.inside && at.epoch === copied!.epoch,
        wholeCopiedEpoch: at.inside || at.epoch === copied!.epoch,
        insideForEver: at.after,
        onlyCopiedMember: at.inside && at.by === copied!.member,
      },
    };
  });
}

type Ending = 'update' | 'add or remove' | 'removed';
const fill = <T>(count: number, value: T): T[] => Array.from({ length: count }, () => value);

/** One random history, or undefined when the chosen steps do not fit together. */
function randomHistory(readable: number, ending: Ending): Step[] | undefined {
  // Three parts: before the copy, while the attacker can follow, and after that.
  const before = 1 + randomBelow(MESSAGES.length - readable - 1);
  const others = 1 + randomBelow(2);
  const early = randomBelow(COMMITS - others);
  const kinds = (sends: number, commits: number) => shuffled([...fill(sends, 'send' as const), ...fill(commits, 'commit' as const)]);
  const first = [...kinds(before - 1, early), 'send' as const];
  const second = kinds(readable, others);
  const third = kinds(MESSAGES.length - readable - before, COMMITS - 1 - others - early);

  const victim = pick(START) as string;
  let group: string[] = [...START];
  const names: string[] = [...MESSAGES];
  const history: Step[] = [];
  const changed = new Set<Change>();

  // An Add and a Remove happen at most once, and nobody joins after somebody was removed.
  const commit = (by: string, changes: readonly Change[], safe?: string): boolean => {
    const change = pick(changes);
    if (change === 'update') {
      history.push({ event: 'commit', by, change });
      return true;
    }
    if (changed.has(change) || changed.has('remove') || (change === 'remove' && group.length < 3)) return false;
    changed.add(change);
    const member = change === 'add' ? NEWCOMER : pick(group.filter((name) => name !== by && name !== safe));
    group = change === 'add' ? [...group, member] : group.filter((name) => name !== member);
    history.push({ event: 'commit', by, change, member });
    return true;
  };
  const play = (part: readonly ('send' | 'commit')[], mayCommit: (name: string) => boolean, safe?: string): boolean =>
    part.every((event) => {
      if (event === 'commit') return commit(pick(group.filter(mayCommit)), ['update', 'update', 'add', 'remove'], safe);
      history.push({ event, by: pick(group), message: names.shift()! });
      return true;
    });

  if (!play(first, () => true, victim)) return undefined;
  history.push({ event: 'copy_member', member: victim });
  if (!play(second, (name) => name !== victim, victim)) return undefined;
  if (ending === 'removed') {
    if (changed.has('remove') || group.length < 3) return undefined;
    group = group.filter((name) => name !== victim);
    changed.add('remove');
    history.push({ event: 'commit', by: pick(group), change: 'remove', member: victim });
  } else if (!commit(victim, ending === 'update' ? ['update'] : ['add', 'remove'])) {
    return undefined;
  }
  return play(third, () => true) ? history : undefined;
}

/** Draw the answers and the kind of ending first, then a history that has them and in which every careless rule is wrong. */
export function drawHistory(): Step[] {
  const answers = drawAnswers(MESSAGES.length, LEAST);
  const wanted = answers.filter(Boolean).length;
  const ending = pick(['update', 'add or remove', 'removed'] as const);
  for (;;) {
    const history = randomHistory(wanted, ending);
    if (!history) continue;
    const reading = readHistory(history);
    if (reading.filter((one) => one.readable).length !== wanted) continue;
    const names = Object.keys(reading[0]!.careless) as (keyof Reading['careless'])[];
    if (!names.every((name) => reading.some((one) => one.careless[name] !== one.readable))) continue;
    // Give the messages new names, so that the readable ones stand where the answers say.
    const yes = shuffled(MESSAGES.filter((_, place) => answers[place]));
    const no = shuffled(MESSAGES.filter((_, place) => !answers[place]));
    const name = new Map(MESSAGES.map((message, place) => [message as string, (reading[place]!.readable ? yes : no).pop()!]));
    return history.map((step) => (step.event === 'send' ? { ...step, message: name.get(step.message)! } : step));
  }
}

/* ---------- Running it ---------- */

type Sealed = Awaited<ReturnType<typeof sealApplication>>;
/** What the attacker holds in one epoch: the secret that leads to the next one, and one chain for each sender. */
interface Held {
  readonly epoch: number;
  readonly init: Uint8Array;
  readonly chains: ReadonlyMap<number, { readonly generation: number; readonly secret: Uint8Array }>;
}

/** Play the history with real keys. The attacker records everything and holds one copy. */
export async function replay(history: readonly Step[]): Promise<Outcome<boolean>[]> {
  // A group of its own, never the one on the page.
  const state = new GroupStateModel(new RatchetTree(START.length));
  const leafOf = (name: string): number => state.tree.leaves.find((leaf) => memberName(leaf) === name)!;
  const wire = new Map<string, { readonly by: string; readonly after: boolean; readonly sealed: Sealed }>();
  const held: Held[] = [];
  let copy: { readonly member: string; readonly leaf: number; readonly tree: RatchetTree } | undefined;
  let lostAt: string | undefined;

  for (const [place, step] of history.entries()) {
    if (step.event === 'send') {
      const leaf = leafOf(step.by);
      const ratchet = state.ratchets.get(leaf)!;
      const secret = ratchet.appSecret;
      ratchet.appGeneration += 1;
      ratchet.appSecret = deriveSecret(secret, 'app');
      const sealed = await sealApplication(secret, { epoch: state.epoch, generation: ratchet.appGeneration, senderLeaf: leaf }, utf8(`text of ${step.message}`));
      wire.set(step.message, { by: step.by, after: copy !== undefined, sealed });
    } else if (step.event === 'copy_member') {
      const leaf = leafOf(step.member);
      const tree = state.tree.clone();
      // The copy holds one private key only: the one of the copied member.
      for (const node of tree.nodes.values()) {
        if (node.leafNode && node.index !== leaf) node.leafNode.hpkePrivateKey = new Uint8Array(32);
      }
      copy = { member: step.member, leaf, tree };
      held.push({
        epoch: state.epoch,
        init: state.initSecret.slice(),
        chains: new Map([...state.ratchets].map(([sender, one]) => [sender, { generation: one.appGeneration, secret: one.appSecret.slice() }])),
      });
    } else {
      const proposal = step.change === 'add'
        ? { type: 'add' as const }
        : { type: step.change, leafIndex: leafOf(step.member ?? step.by) };
      await commitWithProposals(state, [proposal], leafOf(step.by));
      if (!copy) continue;
      if (lostAt === undefined && (step.by === copy.member || step.member === copy.member)) {
        lostAt = step.by === copy.member
          ? `${copy.member} made the commit in step ${place + 1}. Its fresh secret was not sealed to the copied key, so the attacker lost the group there.`
          : `${copy.member} was removed in step ${place + 1}. The fresh secret was sealed only to the members who stayed, so the attacker lost the group there.`;
      }
      // The attacker sees the public part of the commit: the path with its ciphertexts. The secret
      // of the commit is not public, so it is taken out before the attacker works on the path.
      const { treeBefore, committerLeaf, pathSecret } = state.lastPathCommit!;
      const path = { ...(await generateUpdatePath(treeBefore, committerLeaf, pathSecret)), commitSecret: new Uint8Array(32) };
      const commitSecret = await applyUpdatePath(copy.tree, path, copy.leaf).catch(() => new Uint8Array(32));
      const secrets = deriveEpochSecrets(held.at(-1)!.init, commitSecret);
      held.push({
        epoch: state.epoch,
        init: secrets.init,
        chains: new Map(state.activeMembers().map((leaf) => [leaf, { generation: 0, secret: expandWithLabel(secrets.encryption, 'secret', u16be(leaf), 32) }])),
      });
    }
  }

  const outcomes: Outcome<boolean>[] = [];
  for (const name of MESSAGES) {
    const { by, after, sealed } = wire.get(name)!;
    const { senderLeaf, generation, epoch } = sealed.senderData;
    let openedIn: Held | undefined;
    for (const one of held) {
      const chain = one.chains.get(senderLeaf);
      if (!chain || openedIn) continue;
      let { secret } = chain;
      for (let step = chain.generation + 1; step < generation; step += 1) secret = deriveSecret(secret, 'app');
      try {
        if (new TextDecoder().decode(await openApplication(secret, sealed)) === `text of ${name}`) openedIn = one;
      } catch {
        // AES-GCM refused this key.
      }
    }
    outcomes.push({
      answer: openedIn !== undefined,
      why: openedIn
        ? openedIn === held[0]
          ? `The message was sent after the copy in the same epoch, and the copied chain of ${by} leads forward to its key.`
          : `The attacker opened every commit since the copy with the copied private key of ${copy!.member}, so it holds the keys of epoch ${epoch}.`
        : after
          ? lostAt ?? 'The attacker has no key for this message.'
          : 'The message was sent before the copy, and its key was already used and deleted.',
      evidence: { epoch, sender: by, generation, epochs_tried: held.length },
    });
  }
  return outcomes;
}

export function roundOf(history: readonly Step[]): ScenarioRound<boolean> {
  return {
    info: { members: [...START], messages: [...MESSAGES], history: history.map((step) => ({ ...step })) },
    names: MESSAGES.map((message) => `message ${message}`),
    run: () => replay(history),
  };
}

/** One fresh game for the browser Challenge. */
export function createCopiedMemberGame(history: readonly Step[] = drawHistory()): StudentGame<boolean[]> {
  return createScenarioGame(rules, roundOf(history));
}
