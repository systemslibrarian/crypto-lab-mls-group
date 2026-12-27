/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/copied-member.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every history that was worked out by hand, with the real group";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: 'is won only when every prediction is right', file: frame,
    before: 'prediction === answer,',
    after: 'prediction !== answer,' },
  // The lab's own outcome.
  { name: "the copy does not hold the private key of its own member", owner: byHand,
    before: "if (node.leafNode && node.index !== leaf) node",
    after: "if (node.leafNode && node.index >= 0) node" },
  { name: "the attacker is given the fresh secret of every commit", owner: byHand,
    before: "catch(() => new Uint8Array(32));",
    after: "then(() => state.commitSecret, () => state.commitSecret);" },
  { name: "the attacker does not carry the secret of the epoch before", owner: byHand,
    before: "held.at(-1)!.init",
    after: "held[0]!.init" },
];
