"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "rollback-forgery.json").read_text(encoding="utf-8"))
TC2, GAME = FIXTURE["rfc8554_tc2"], FIXTURE["game"]
SOLUTION = (ROOT / "solutions" / "rollback.py").read_text(encoding="utf-8")
ONE_SIGNATURE = 'for count in range(info["signature_limit"]):'


def fixture_key():
    I, seed = bytes.fromhex(GAME["I"]), bytes.fromhex(GAME["seed"])
    return oracle.Key(I, GAME["q"], seed, bytes.fromhex(GAME["public_key"]), GAME["target"].encode())


def fixture_leaks(rows=None):
    return [oracle.Leak(row["q"], bytes.fromhex(row["message"]), bytes.fromhex(row["signature"])) for row in rows or GAME["leaks"]]


def title(signature, leaks=None, key=None):
    return oracle.judge(bytes.fromhex(signature) if isinstance(signature, str) else signature,
                        key or fixture_key(), fixture_leaks() if leaks is None else leaks).title


def program(source):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "control.py"
        path.write_text(source, encoding="utf-8")
        return run_game.load_program(path)


class FixtureTests(unittest.TestCase):
    def test_rfc8554_test_case_2_is_reproduced(self):
        I, seed, q = bytes.fromhex(TC2["I"]), bytes.fromhex(TC2["seed"]), TC2["q"]
        key = oracle.public_key(I, q, seed)
        self.assertEqual(key.hex(), TC2["public_key"])
        message, signature = bytes.fromhex(TC2["message"]), bytes.fromhex(TC2["lmots_signature"])
        self.assertTrue(oracle.verify(I, q, key, message, signature))
        self.assertFalse(oracle.verify(I, q, key, message + b"x", signature))
        self.assertEqual(oracle.sign(I, q, seed, message, signature[4:36]), signature)
        # RFC 8554 section 5: the leaf of q holds H(I || u32(2^h + q) || 8282 || K); the path climbs to T[1].
        node = 2 ** 5 + q
        value = hashlib.sha256(I + oracle.u32(node) + b"\x82\x82" + key).digest()
        path = bytes.fromhex(TC2["path"])
        for level in range(5):
            sibling = path[32 * level:32 * level + 32]
            pair = value + sibling if node % 2 == 0 else sibling + value
            node //= 2
            value = hashlib.sha256(I + oracle.u32(node) + b"\x83\x83" + pair).digest()
        self.assertEqual(value.hex(), TC2["T1"])

    def test_pyhsslms_signatures_and_depths_are_reproduced(self):
        key = fixture_key()
        self.assertEqual(oracle.public_key(key.I, key.q, key.seed), key.public_key)
        for row in GAME["leaks"]:
            message, signature = bytes.fromhex(row["message"]), bytes.fromhex(row["signature"])
            self.assertEqual(oracle.digits(key.I, key.q, bytes.fromhex(row["C"]), message), row["digits"])
            self.assertEqual(oracle.sign(key.I, key.q, key.seed, message, bytes.fromhex(row["C"])), signature)
        durable = GAME["durable_leak"]
        self.assertEqual(oracle.public_key(key.I, durable["q"], key.seed).hex(), durable["public_key"])
        self.assertTrue(oracle.verify(key.I, durable["q"], bytes.fromhex(durable["public_key"]), bytes.fromhex(durable["message"]), bytes.fromhex(durable["signature"])))
        forged = bytes.fromhex(GAME["forged_signature"])
        self.assertEqual(oracle.digits(key.I, key.q, forged[4:36], key.target), GAME["forged_digits"])

    def test_a_rolled_back_game_signs_the_fixture_values_again(self):
        rows = GAME["leaks"]
        game = oracle.Game("rollback", fixture_key(), [bytes(32)] + [bytes.fromhex(row["C"]) for row in rows[1:]])
        given = [game.next_signature() for _ in rows]
        self.assertEqual([leak["q"] for leak in given], [4] * len(rows))
        for leak, row in zip(given[1:], rows[1:]):
            self.assertEqual((leak["message"].hex(), leak["signature"].hex()), (row["message"], row["signature"]))


class JudgeTests(unittest.TestCase):
    def test_the_fixture_answers_get_the_titles_that_pyhsslms_predicts(self):
        self.assertEqual(title(GAME["forged_signature"]), "Forged signature accepted")
        self.assertEqual(title(GAME["out_of_reach_signature"]), f"Out of reach at position {GAME['out_of_reach_position']}")
        self.assertEqual(title(GAME["wrong_value_signature"]), f"Wrong value at position {GAME['wrong_value_position']}")
        single = GAME["single_leak_out_of_reach_position"]
        self.assertEqual(title(GAME["wrong_value_signature"], fixture_leaks()[:1]), f"Out of reach at position {single}")

    def test_each_win_condition_and_each_explanation(self):
        key, leaks = fixture_key(), fixture_leaks()
        forged = bytes.fromhex(GAME["forged_signature"])
        signed = leaks + [oracle.Leak(4, key.target, forged)]
        self.assertEqual(title(forged, signed), "The signer signed this message itself")
        self.assertEqual(title(forged, key=key._replace(q=5)), "Out of reach at position 0")
        other = key._replace(public_key=bytes.fromhex(GAME["durable_leak"]["public_key"]))
        self.assertEqual(title(forged, key=other), "The verifier refused this signature")
        self.assertNotEqual(title(forged, key=key._replace(target=key.target + b".")), "Forged signature accepted")
        self.assertEqual(title(b"\x00\x00\x00\x03" + forged[4:]), "Wrong type code")
        self.assertEqual(title(b"\x80\x00\x00\x04" + forged[4:]), "Wrong type code")
        self.assertEqual(title(leaks[2].signature), "This is a leaked signature")
        self.assertEqual(title(GAME["wrong_value_signature"], []), "Out of reach at position 0")
        result = oracle.judge(bytes.fromhex(GAME["wrong_value_signature"]), key, leaks[:1] + fixture_leaks([GAME["durable_leak"]]))
        self.assertIn("1 signature came from other leaves", result.detail)
        self.assertIn("You used 8 signatures of the 16 allowed.", oracle.judge(forged, key, leaks).detail)

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        first, second = oracle.create_game("rollback"), oracle.create_game("rollback")
        facts = first.info()
        self.assertEqual(set(facts), {"I", "q", "public_key", "target", "signature_limit"})
        self.assertEqual(facts["signature_limit"], 16)
        other = second.info()
        for name in ("I", "public_key", "target"):
            self.assertNotEqual(facts[name], other[name])
        self.assertRegex(facts["target"].decode(), r"^firmware build [0-9a-f]{8} \(never approved\)$")
        self.assertTrue(0 <= facts["q"] <= 1008)
        self.assertGreater(len({oracle.new_key().q for _ in range(4)}), 1)

    def test_the_durable_counter_moves_to_the_next_leaf(self):
        game = oracle.Game("durable-counter", fixture_key())
        self.assertEqual([game.next_signature()["q"] for _ in range(3)], [4, 5, 6])
        rollback = oracle.Game("rollback", fixture_key())
        leaks = [rollback.next_signature() for _ in range(2)]
        self.assertEqual([leak["q"] for leak in leaks], [4, 4])
        self.assertNotEqual(leaks[0]["signature"][4:36], leaks[1]["signature"][4:36])
        self.assertEqual(leaks[1]["message"], b"firmware build #1 (signed honestly)")


class RuleTests(unittest.TestCase):
    def test_wrong_answers_are_errors(self):
        forged = bytes.fromhex(GAME["forged_signature"])
        for wrong, kind in ((None, TypeError), (7, TypeError), (forged.hex(), TypeError), ((forged[:4], forged), TypeError),
                            ([forged], TypeError), ({"signature": forged}, TypeError), (forged[:-1], ValueError), (forged + b"\x00", ValueError)):
            with self.assertRaises(kind):
                oracle.Game("rollback", fixture_key()).finish(wrong)
        for pair in ((forged[:4], forged), {"message": forged[:4], "tag": forged}):
            with self.assertRaisesRegex(TypeError, "returned two values"):
                oracle.Game("rollback", fixture_key()).finish(pair)
        self.assertTrue(oracle.Game("rollback", fixture_key()).finish(forged).won)

    def test_arguments_and_limits(self):
        game = oracle.Game("rollback", fixture_key())
        for nothing in ((), (None,), ([],)):
            game.info(*nothing)
        with self.assertRaises(TypeError):
            oracle.Game("rollback", fixture_key()).info("please")
        with self.assertRaises(TypeError):
            oracle.Game("rollback", fixture_key()).next_signature(b"my message")
        busy = oracle.Game("rollback", fixture_key())
        for _ in range(oracle.INFO_LIMIT):
            busy.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            busy.info()
        greedy = oracle.Game("durable-counter", fixture_key())
        for _ in range(oracle.SIGNATURE_LIMIT):
            greedy.next_signature()
        with self.assertRaisesRegex(RuntimeError, "allows 16 oracle calls"):
            greedy.next_signature()

    def test_the_oracle_offers_two_methods_and_the_first_broken_rule_ends_the_game(self):
        oracle_view, errors = run_game.open_oracle(oracle.Game("rollback", fixture_key()))
        self.assertEqual(repr(oracle_view), "<oracle: info, next_signature>")
        with self.assertRaises(TypeError):
            oracle_view.info("please")
        with self.assertRaises(TypeError):
            oracle_view.info()
        self.assertEqual(len(errors), 1)


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_after_a_rollback_and_loses_against_a_durable_counter(self):
        start = run_game.load_program(ROOT / "solutions" / "rollback.py")
        for _ in range(2):
            self.assertTrue(run_game.play(start(), "rollback").won)
        result = run_game.play(start(), "durable-counter")
        self.assertFalse(result.won)
        self.assertTrue(result.title.startswith("Out of reach at position"))

    def test_the_starter_and_the_control_never_win(self):
        starter = run_game.load_program(ROOT / "starters" / "rollback.py")
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(run_game.play(starter(), "rollback").title, "This is a leaked signature")
        self.assertIn("target: firmware build", printed.getvalue())
        self.assertIn(ONE_SIGNATURE, SOLUTION)
        control = program(SOLUTION.replace(ONE_SIGNATURE, "for count in range(1):"))
        for _ in range(2):
            result = run_game.play(control(), "rollback")
            self.assertFalse(result.won)
            self.assertTrue(result.title.startswith("Out of reach at position"))

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, extra, line in (
            ("solutions", [], "rollback: 1/1 wins"),
            ("starters", [], "rollback: 0/1 wins"),
            ("solutions", ["--exercise", "durable-counter"], "durable-counter: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "rollback.py"), "--trials", "1", *extra]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
