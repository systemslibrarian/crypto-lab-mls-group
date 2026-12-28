# MLS Group Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-mls-group/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/copied_member.py` and read it. It prints the history and counts the epochs.
2. Run it. It says that nothing can be read, so it wins no games yet.

   ```sh
   python3 run_game.py starters/copied_member.py
   ```

3. Handle the other steps, so that your program names exactly the messages that the attacker can read.

On Windows, type `py` instead of `python3`.

## The exercise

Alice, Bob and Charlie have a group chat and send eight messages. An attacker records everything on the
network. At one moment the attacker also copies all the secrets that one member holds. After that moment
it only listens. Which messages can the attacker read?

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `members` | the three members at the start |
| `messages` | the list of the eight message names. The names are colors and say nothing about the order |
| `history` | a list of steps, in the order in which they happened |

Each step is a dictionary with `event` and more entries:

| Event | Other entries | What happens |
| --- | --- | --- |
| `send` | `by`, `message` | this member sends the message, and all others receive it at once |
| `commit` | `by`, `change` | this member changes the group and starts a new epoch |
| `copy_member` | `member` | the attacker copies all the secrets that this member holds now |

The `change` of a commit is `update`, `add` or `remove`. With `add` and `remove`, the entry `member`
names the person who joins or leaves. A member never removes itself.

What a commit does: its author makes a fresh secret and seals it to the public key of each other member
who stays, so that only the matching private key opens it. The keys of the new epoch come from this fresh
secret and from a secret of the epoch before.

What a member holds: its private key, the secret that leads to the next epoch, and one chain for each
sender in this epoch. A chain gives one key for each message and only runs forward. Used keys and the
secrets of older epochs are deleted.

`predict(scenario)` must return a list of eight answers, in the same order as `messages`: `True` if
the attacker can read the message, `False` if not.

You win a game when all eight answers are right. At least two messages can be read and at least two
cannot. Guessing wins about 1 game in 238. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The keys stay in the other process, and the attacker's attempt runs only after your answer is in. Your
program may use 4 seconds for each game. An error, a broken rule or more time than that ends the whole
run, and the stopped game is not a win and not a loss.

## Two differences from the page

The page sends the fresh secret up a tree, so that members can share parts of the work. This kit seals it
directly to each other member. On both, each other member opens it with its own private key, so the right
answers are the same. The page seals with AES-128-GCM. Python has no AES of its own, so this kit seals
with HMAC-SHA-256: one part makes a keystream and another part makes a tag.

Like the page, this kit leaves out the signatures of the real protocol. The attacker here only listens.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the histories, the group and the attacker.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, X25519, the separate process and small helper functions. You do
  not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real messages. Real
systems should use a maintained and reviewed library.
