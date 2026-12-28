import starter from '../python/starters/copied_member.py?raw';
import solution from '../python/solutions/copied_member.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createCopiedMemberGame } from './challenge/copied-member';

export function mountMlsGroupChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'mls-group',
    level: 'Advanced',
    goal: 'Predict which group messages an attacker can read after it copied the secrets of one member.',
    intro:
      'In the PCS Recovery walkthrough, one member was compromised and then made an Update. Real groups are busier: other members make Updates too, people join and people leave. You write the rule that says when the attacker is inside the group and when it is not. Then the lab plays the history with real keys and lets the attacker follow every commit as far as it can.',
    rules:
      'Every game is a new history with 8 messages. At least 2 of them can be read by the attacker and at least 2 cannot. There are 238 possible lists of answers and all are equally likely, so guessing wins about 1 game in 238. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'copied-member',
      label: 'Find the commit that shuts the attacker out',
      description:
        'A group sends eight messages and changes its keys five times. The attacker records everything on the network. At one moment it also copies all the secrets of one member, and after that it only listens. Your program must decide for each message whether the attacker can read it.',
      inputHint:
        'Return a list of 8 answers, in the order of "messages": True if the attacker can read the message, False if not.',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "members", the members at the start, with "messages", the list of message names, and with "history", a list of steps in the order in which they happened. Each step is a dictionary with "event". A "send" step has "by" and "message". A "commit" step has "by" and "change", which is "update", "add" or "remove", and with "add" and "remove" also "member". A "copy_member" step has "member". The names of the messages are colors and say nothing about the order.',
      explanation:
        'The success rate is the percentage of fresh histories for which all your predictions were right. The result is about an attacker that copies one member once and then only listens. This lab leaves out the signatures of MLS, and an attacker who still controls the device or the signing key can do more.',
      card: {
        construction:
          'Every commit starts a new epoch. Its author makes a fresh secret and seals it to the public key of each other member who stays, so that only the matching private key opens it. The keys of the new epoch come from this fresh secret together with a secret of the epoch before. In each epoch, every sender has a chain that gives one key for each message and only runs forward.',
        game: 'The copy holds the member’s private key, the secret that leads to the next epoch, and the current chains of all senders. Used keys and older epochs are already deleted, so they are not in the copy. The attacker opens every later commit that it can open. It never sends or changes anything.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that Bob’s secrets were copied and Alice makes an Update. Before you run anything, decide whether the attacker can read the next message.',
        notes: [
          'All messages arrive at once, so every key from before the copy is already used.',
          'In this lab every commit brings a fresh secret, also one that adds or removes a member.',
          'Dave can join, and he can then send messages and make commits like the others.',
        ],
        links: [
          { href: 'https://doi.org/10.17487/RFC9420', label: 'RFC 9420, sections 7.4, 8 and 9.2: commits, epochs and deleted secrets' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Ask who made the commit.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program keeps one fact: whether the attacker can follow the group at this moment. The copy lets it in. A commit by another member does not shut it out, because the copied private key also opens the fresh secret. A commit by the copied member does, because an author does not seal the secret to itself. The removal of the copied member does so too. After that the attacker lacks one secret in the row, so later commits do not bring it back. Messages from before the copy stay safe, because their keys were deleted. A program that thinks that any new epoch helps is wrong in every game here.',
      createGame: () => createCopiedMemberGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 answers, for example <code>return [False, True, True, False, False, True, False, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one history and draw a line for every new epoch.',
        'Write for each commit after the copy to whom the fresh secret was sealed. Then write down your eight answers.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that every commit shuts the attacker out. Find a message that it gets wrong and say how the attacker got the key.',
        'You run a group and think that one member’s secrets were copied, but you do not know whose. Say what the group should do.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  });
}
