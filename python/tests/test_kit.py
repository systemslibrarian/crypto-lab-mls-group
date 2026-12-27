"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game
from labkit.x25519 import public_key, x25519

FIXTURE = json.loads((ROOT / "fixtures" / "histories.json").read_text(encoding="utf-8"))


class MlsGroupTests(FrameChecks, unittest.TestCase):
    EXERCISE = "copied-member"
    SOLUTION = STARTER = "copied_member.py"
    # This program thinks that every new epoch shuts the attacker out, whoever makes the commit.
    CONTROL = ('if step["by"] == copied:', 'if step["by"]:')
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_histories_worked_out_by_hand_are_reproduced(self):
        self.assertEqual((FIXTURE["members"], FIXTURE["messages"]), (oracle.START, oracle.MESSAGES))
        for one in FIXTURE["histories"]:
            with self.subTest(one["why"]):
                self.assertEqual([outcome.answer for outcome in oracle.replay(one["history"])], one["readable"])
                self.assertEqual([reading[0] for reading in oracle.read_history(one["history"])], one["readable"])
                game = oracle.create_game(self.EXERCISE, one["history"])
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["readable"])

    def test_every_history_makes_sense_and_all_answers_are_equally_likely(self):
        answers, endings = Counter(), Counter()
        for _ in range(3000):
            history = oracle.draw_history()
            group, sent, victim, ending, commits = set(oracle.START), set(), None, None, 0
            for step in history:
                if step["event"] == "copy_member":
                    self.assertIsNone(victim)
                    victim = step["member"]
                    self.assertIn(victim, group)
                    continue
                self.assertIn(step["by"], group)
                if step["event"] == "send":
                    self.assertNotIn(step["message"], sent)
                    sent.add(step["message"])
                    continue
                commits += 1
                if victim and not ending and victim in (step["by"], step.get("member")):
                    ending = "removed" if step["by"] != victim else step["change"]
                if step["change"] == "add":
                    self.assertTrue(step["member"] == "Dave" and group == set(oracle.START))
                    group.add("Dave")
                elif step["change"] == "remove":
                    self.assertTrue(step["member"] in group and step["member"] != step["by"])
                    group.remove(step["member"])
                else:
                    self.assertEqual((step["change"], set(step)), ("update", {"event", "by", "change"}))
                self.assertGreaterEqual(len(group), 2)
            self.assertEqual((sent, commits), (set(oracle.MESSAGES), oracle.COMMITS))
            right, *careless = zip(*oracle.read_history(history))
            self.assertNotIn(right, careless)
            answers[right] += 1
            endings[ending if ending in ("update", "removed") else "add or remove"] += 1
        # 2^8 - 2 * (1 + 8) = 238 lists, 12.6 games each on average. 3.5 is about one deviation.
        self.assertGreater(len(answers), 234)
        self.assertLess(max(answers.values()), 40)
        self.assertTrue(all(850 < endings[kind] < 1150 for kind in ("update", "add or remove", "removed")), endings)

    def test_the_paper_answer_and_the_real_attack_agree(self):
        for _ in range(40):
            history = oracle.draw_history()
            self.assertEqual([one.answer for one in oracle.replay(history)], [one[0] for one in oracle.read_history(history)])

    def test_x25519_gives_the_values_in_rfc_7748(self):
        # Sections 5.2 and 6.1.
        self.assertEqual(x25519(bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                                bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")).hex(),
                         "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        alice = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        bob = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        self.assertEqual((x25519(alice, public_key(bob)).hex(), x25519(bob, public_key(alice)).hex()), (shared, shared))

    def test_a_sealed_text_opens_only_with_its_key(self):
        sealed = oracle.seal(bytes(32), b"a text that is longer than one block of thirty-two bytes")
        self.assertEqual(oracle.unseal(bytes(32), sealed), b"a text that is longer than one block of thirty-two bytes")
        self.assertIsNone(oracle.unseal(bytes(31) + b"\x01", sealed))


if __name__ == "__main__":
    unittest.main()
