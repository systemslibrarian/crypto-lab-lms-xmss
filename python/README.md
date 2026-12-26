# LMS and XMSS Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-lms-xmss/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

Run only your own or trusted Python files. The native kit runs them with your local account’s
permissions, including access to files and the network available to that account.

1. Open `starters/rollback.py` and read it. It already has the RFC 8554 helpers: `digits()` gives
   the 34 chain depths for a randomizer C and a message, `chain()` hashes a value forward,
   `parse()` splits a signature and `pack()` joins one.
2. Run it. It prints what the game gives you and returns the signature it received, which signs
   another message, so it wins no games yet.

   ```sh
   python3 run_game.py starters/rollback.py
   ```

3. Change the program until it wins. Try to use as few signatures as you can.
4. Then run the same program against a signer that keeps its counter:

   ```sh
   python3 run_game.py starters/rollback.py --exercise durable-counter
   ```

On Windows, type `py` instead of `python3`.

## The two exercises

| Exercise | Which leaf signs call number n | What your program returns |
| --- | --- | --- |
| `rollback` | always leaf q: every copy was restored from the same old state | a 1124-byte signature on the target |
| `durable-counter` | leaf q + n: the signer stores its counter first | the same, but only the first signature comes from leaf q |

`oracle.info()` returns a dictionary with `I` (16 bytes), `q` (the leaf), `public_key` (the
32-byte one-time public key of leaf q), `target` (the message to forge, as bytes) and
`signature_limit` (16). You may call it up to 8 times per game.

`oracle.next_signature()` returns a dictionary with `q`, `message` and `signature` (1124 bytes).
The signer signs `firmware build #n (signed honestly)` for call number n = 0, 1, 2, and so on,
never the target. You may call it up to 16 times per game. Neither method takes an argument.

Your program returns one bytes value: `00 00 00 04`, then your 32-byte C, then 34 values of 32
bytes. Every game makes a new I, a new secret seed, a new leaf q and a new target. You win when
the LM-OTS verifier accepts your signature on the target under the public key of leaf q, and the
signer never signed the target. A wrong length, a pair of values, text, an argument or too many
calls stops the game as an error.

`run_game.py` plays 10 games. It prints what happened in each game (when you play 20 games or
fewer), then your success rate with a 95% interval. Add `--trials 20` to play more games. A won
game says how many signatures it used. The page also counts the time that it needs to make each signature; the kit counts only the time of your program.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the signer, the LM-OTS verifier and the rules of the game, in plain Python.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`. The fixture holds RFC 8554 Appendix F Test Case 2 and
  signatures made with pyhsslms, a separate implementation of RFC 8554.

The signer here is a small teaching program. A real LMS or XMSS signer must store its new leaf
index before it releases a signature, and it must never be restored from an old copy of its state.
