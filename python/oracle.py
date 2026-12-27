"""The MLS Group game: a group chat, one copied member, and eight messages.

Your job is to predict which messages the attacker can read.

This file is a separate Python version of the game on the page. As on the page, every commit seals a
fresh secret to the other members with X25519, and the next epoch needs that secret and the init
secret of the epoch before. Two parts are simpler here. The page sends the fresh secret up a tree,
and this kit seals it directly to each member. And Python has no AES, so this kit seals with
HMAC-SHA-256 instead of AES-128-GCM: one part makes a keystream, another part makes a tag.
"""

import copy
import hmac
import secrets

from labkit.scenario import Game, Outcome, Round, draw_answers, shuffled, yes_or_no
from labkit.x25519 import new_key_pair, x25519

EXERCISES = ("copied-member",)
START = ["Alice", "Bob", "Charlie"]
NEWCOMER = "Dave"
MESSAGES = ["red", "blue", "green", "gold", "grey", "pink", "teal", "brown"]
COMMITS = 5
LEAST = 2  # at least this many messages can be read, and at least this many cannot

RULES = yes_or_no("message", "True if the attacker can read the message, False if not.",
                  "that the attacker can read it", "that the attacker cannot read it")


# ---------- Keys and sealing ----------

def derive(secret, label):
    """A new 32-byte secret from an old one. Nobody can go back from the new one to the old one."""
    return hmac.digest(secret, b"MLS game " + label.encode(), "sha256")


def _parts(key, text):
    stream = b"".join(hmac.digest(key, b"stream" + bytes([block]), "sha256") for block in range(len(text) // 32 + 1))
    return bytes(a ^ b for a, b in zip(text, stream))


def seal(key, text):
    """Seal bytes under a key that is used only once."""
    body = _parts(key, text)
    return body, hmac.digest(key, b"tag" + body, "sha256")


def unseal(key, sealed):
    """Return the bytes, or None when the tag does not fit this key."""
    body, tag = sealed
    return _parts(key, body) if hmac.compare_digest(tag, hmac.digest(key, b"tag" + body, "sha256")) else None


def seal_to(public_key, text):
    """Seal bytes to the owner of a public key."""
    private, public = new_key_pair()
    return public, seal(derive(x25519(private, public_key), "to a member"), text)


# ---------- One member ----------

class Member:
    """The secrets that one member keeps. Used message keys and read texts are not kept."""

    def __init__(self, name):
        self.name = name
        self.private, self.public = new_key_pair()
        self.init = self.chains = None

    def enter_epoch(self, epoch_secret, members):
        """Keep one chain for each sender and the init secret for the next epoch. Drop the rest."""
        self.init = derive(epoch_secret, "init")
        self.chains = {name: (0, derive(epoch_secret, f"sender {name}")) for name in members}

    def follow(self, commit):
        """Join the next epoch. Without the right secrets this gives wrong keys, not an error."""
        public, sealed = commit["sealed"].get(self.name, (None, None))
        fresh = public and unseal(derive(x25519(self.private, public), "to a member"), sealed)
        self.enter_epoch(hmac.digest(self.init, fresh or bytes(32), "sha256"), commit["members"])

    def key_of(self, sender, number):
        """The key of one message. The chain of a sender only runs forward."""
        place, secret = self.chains.get(sender, (0, bytes(32)))
        while place < number:
            place, secret = place + 1, derive(secret, "next")
        key = derive(secret, "key")
        self.chains[sender] = (place + 1, derive(secret, "next"))
        return key


class Group:
    def __init__(self, names):
        self.members = {name: Member(name) for name in names}
        self.epoch, self.sent = 0, {}
        first = secrets.token_bytes(32)
        for member in self.members.values():
            member.enter_epoch(first, names)

    def send(self, sender, text):
        number = self.sent.get(sender, 0)
        self.sent[sender] = number + 1
        sealed = seal(self.members[sender].key_of(sender, number), text)
        for name, member in self.members.items():
            if name != sender and unseal(member.key_of(sender, number), sealed) != text:
                raise RuntimeError(f"{name} could not read a message. Run again.")
        return {"epoch": self.epoch, "sender": sender, "number": number, "sealed": sealed}

    def commit(self, author, change, name=None):
        """Change the group, then start a new epoch with a fresh secret from the author."""
        if change == "remove":
            del self.members[name]
        joining = Member(name) if change == "add" else None
        members = [*self.members, *([name] if joining else [])]
        fresh = secrets.token_bytes(32)
        old = self.members[author]
        epoch_secret = hmac.digest(old.init, fresh, "sha256")
        commit = {"members": members,
                  "sealed": {other: seal_to(self.members[other].public, fresh) for other in self.members if other != author}}
        for other, member in self.members.items():
            if other != author:
                member.follow(commit)
        old.private, old.public = new_key_pair()
        old.enter_epoch(epoch_secret, members)
        if joining:  # the newcomer gets the secret of this epoch in a Welcome message
            self.members[name] = joining
            joining.enter_epoch(epoch_secret, members)
        self.epoch, self.sent = self.epoch + 1, {}
        return commit


# ---------- Drawing a history ----------

def read_history(history):
    """Follow the epochs on paper. For each message: the right answer, and four careless ones.

    The careless ones: "every new epoch shuts the attacker out", "every message of the copied epoch
    can be read", "the attacker stays in the group for ever" and "only messages of the copied member".
    """
    epoch, victim, inside, copied_in, result, epoch_of = 0, None, False, None, {}, {}
    for step in history:
        event = step["event"]
        if event == "copy_member":
            victim, inside, copied_in = step["member"], True, epoch
        elif event == "commit":
            epoch += 1
            if victim in (step["by"], step.get("member")):
                inside = False
        else:
            epoch_of[step["message"]] = epoch
            result[step["message"]] = [inside, inside and epoch == copied_in, inside, victim is not None,
                                       inside and step["by"] == victim]
    for name, place in epoch_of.items():
        result[name][2] = result[name][2] or place == copied_in
    return [result[name] for name in MESSAGES]


def _random_plan(readable):
    """The kinds of steps in three parts: before the copy, while the attacker can follow, and after that."""
    before = 1 + secrets.randbelow(len(MESSAGES) - readable - 1)
    others = 1 + secrets.randbelow(2)  # commits that do not shut the attacker out
    early = secrets.randbelow(COMMITS - others)
    first = shuffled(["send"] * (before - 1) + ["commit"] * early) + ["send"]  # this one is in the copied epoch
    second = shuffled(["send"] * readable + ["commit"] * others)
    third = shuffled(["send"] * (len(MESSAGES) - readable - before) + ["commit"] * (COMMITS - 1 - others - early))
    return first, second, third


def _random_history(readable, ending):
    """One random history, or None when the chosen steps do not fit together."""
    first, second, third = _random_plan(readable)
    victim, group, names, history = secrets.choice(START), list(START), list(MESSAGES), []
    changed = set()  # "add" and "remove" happen at most once, and nobody joins after a member was removed

    def commit(by, changes, safe=None):
        change = secrets.choice(changes)
        step = {"event": "commit", "by": by, "change": change}
        if change != "update":
            if change in changed or "remove" in changed or (change == "remove" and len(group) < 3):
                return False
            changed.add(change)
            step["member"] = NEWCOMER if change == "add" else secrets.choice([name for name in group if name not in (by, safe)])
            (group.append if change == "add" else group.remove)(step["member"])
        history.append(step)
        return True

    def play(part, authors, safe):
        for event in part:
            if event == "send":
                history.append({"event": event, "by": secrets.choice(group), "message": names.pop(0)})
            elif not commit(secrets.choice([name for name in group if authors(name)]), ["update", "update", "add", "remove"], safe):
                return False
        return True

    if not play(first, lambda name: True, victim):
        return None
    history.append({"event": "copy_member", "member": victim})
    if not play(second, lambda name: name != victim, victim):
        return None
    # Three kinds of commits shut the attacker out, and all three are equally likely.
    if ending == "removed":
        if "remove" in changed or len(group) < 3:
            return None
        group.remove(victim)
        changed.add("remove")
        history.append({"event": "commit", "by": secrets.choice(group), "change": "remove", "member": victim})
    elif not commit(victim, ["update"] if ending == "update" else ["add", "remove"]):
        return None
    return history if play(third, lambda name: True, None) else None


def draw_history():
    """Draw the answers and the ending first, then a history that has them and that catches all four
    careless answers."""
    answers, ending = draw_answers(len(MESSAGES), LEAST), secrets.choice(["update", "add or remove", "removed"])
    while True:
        history = _random_history(sum(answers), ending)
        if history is None:
            continue
        right, *careless = zip(*read_history(history))
        if sum(right) != sum(answers) or right in careless:
            continue
        yes = shuffled([name for name, answer in zip(MESSAGES, answers) if answer])
        no = shuffled([name for name, answer in zip(MESSAGES, answers) if not answer])
        new = {name: (yes if can_read else no).pop() for name, can_read in zip(MESSAGES, right)}
        return [{**step, "message": new[step["message"]]} if "message" in step else step for step in history]


# ---------- Running it ----------

def replay(history):
    """Play the group chat with real keys, then let the attacker try every recorded message."""
    group, wire, victim, held, ended = Group(START), {}, None, [], None
    for number, step in enumerate(history, 1):
        event = step["event"]
        if event == "send":
            wire[step["message"]] = (victim is not None, group.send(step["by"], f"text of {step['message']}".encode()))
        elif event == "commit":
            commit = group.commit(step["by"], step["change"], step.get("member"))
            if victim:
                # The attacker does what the copied member would do with every commit it recorded.
                attacker = copy.deepcopy(held[-1][1])
                attacker.follow(commit)
                held.append((group.epoch, attacker))
                if victim in (step["by"], step.get("member")) and ended is None:
                    ended = number, step["by"] == victim
        else:
            victim = step["member"]
            held.append((group.epoch, copy.deepcopy(group.members[victim])))

    def opens(message):
        return any(unseal(copy.deepcopy(member).key_of(message["sender"], message["number"]), message["sealed"]) is not None
                   for _, member in held)

    outcomes = []
    for name in MESSAGES:
        after, message = wire[name]
        readable = opens(message)
        if readable and message["epoch"] == held[0][0]:
            why = f"The message was sent after the copy in the same epoch, and the copied chain of {message['sender']} leads forward to its key."
        elif readable:
            why = f"The attacker opened every commit since the copy with the copied private key of {victim}, so it holds the keys of epoch {message['epoch']}."
        elif not after:
            why = "The message was sent before the copy, and its key was already used and deleted."
        elif ended[1]:
            why = f"{victim} made the commit in step {ended[0]}. Its fresh secret was not sealed to the copied key, so the attacker lost the group there."
        else:
            why = f"{victim} was removed in step {ended[0]}. The fresh secret was sealed only to the members who stayed, so the attacker lost the group there."
        outcomes.append(Outcome(readable, why))
    return outcomes


def create_game(exercise, history=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    history = history or draw_history()
    info = {"members": list(START), "messages": list(MESSAGES), "history": history}
    return Game(RULES, Round(info, [f"message {name}" for name in MESSAGES], lambda: replay(history)))
