import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import rollbackSolution from '../python/solutions/rollback.py?raw';
import rollbackStarter from '../python/starters/rollback.py?raw';
import {
  INFO_LIMIT,
  SIGNATURE_BYTES,
  SIGNATURE_LIMIT,
  createRollbackForgeryChallenge,
} from './challenge/rollback-forgery.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(1124); }';

const FORGERY_SUCCESS = 'Success is the share of fresh games you won. A game counts as won when this lab’s LM-OTS verifier accepts your signature on the game’s target message under the one-time public key of leaf q, and the signer never signed that message. The result is about this lab’s classroom signer. It does not say that LMS can be forged when every leaf is used only once.';

const INPUT_HINT = `Return one bytes value of exactly ${SIGNATURE_BYTES} bytes: the type code 00 00 00 04, then your 32-byte C, then 34 values of 32 bytes. Do not return the target: the game already knows it.`;

const API_HINT = `def forge(oracle) -> bytes. oracle.info() returns a dictionary with "I" (16 bytes), "q" (the leaf), "public_key" (32 bytes), "target" (bytes) and "signature_limit". oracle.next_signature() returns a dictionary with "q", "message" and "signature" (${SIGNATURE_BYTES} bytes). Both take nothing between the parentheses.`;

const BUDGET = `oracle.info() is free, up to ${INFO_LIMIT} times per game. You may call oracle.next_signature() up to ${SIGNATURE_LIMIT} times per game. You get one answer per game.`;

const CONSTRUCTION = 'LMOTS_SHA256_N32_W8 from RFC 8554, the one-time signature at every leaf of this lab’s LMS key. The key of one leaf has 34 hash chains. Each chain has 256 values, at depths 0 to 255. A signature shows one value from each chain, at the depth that the message and the randomizer C choose: 32 depths are the bytes of SHA-256 over I, q, a fixed tag, C and the message, and the last 2 depths are the two bytes of a checksum. The checksum goes down when those 32 depths go up. The verifier hashes every value forward to depth 255 and compares the result with the public key of the leaf. A full LMS signature also carries q and the authentication path of leaf q. They are the same for every signature from leaf q, so the game asks only for the LM-OTS part.';

const SIGNING_RULES = { href: 'https://doi.org/10.17487/RFC8554', label: 'RFC 8554, sections 4.4 to 4.6: the checksum, signing and checking an LM-OTS signature' };
const STATE_RULE = { href: 'https://doi.org/10.17487/RFC8554', label: 'RFC 8554, section 4.2: one leaf key signs at most one message, and section 9.3: why one signature cannot be pushed forward' };
const STORED_STATE = { href: 'https://doi.org/10.17487/RFC8554', label: 'RFC 8554, section 9.2: the signer must keep its state so that no leaf key is used twice' };

export const rollbackForgery: StudentExercise<Uint8Array> = {
  id: 'lms-rollback-forgery',
  label: 'Forge after a rollback: every copy signs with leaf q',
  description:
    'The signer’s state was saved once and then restored again and again. Every restored copy thinks that leaf q is still free, so every copy signs with leaf q.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction: CONSTRUCTION,
    game:
      'You receive I, the leaf q, the public key of leaf q and a target message that the signer never signs. Each call to oracle.next_signature() lets one restored copy sign one honest message with leaf q. You choose how many signatures to collect. Then return a signature on the target. You choose its C.',
    budget: BUDGET,
    predict:
      'Before you run anything, decide: can one signature from leaf q ever be enough? About how many signatures do you need before a random C puts every depth of the target within reach?',
    notes: [
      'The starter already has the RFC 8554 helpers: digits() gives the 34 depths for a C and a message, chain() hashes a value forward, parse() splits a signature and pack() joins one.',
      'Count your signatures. The result of each game says how many you used. Fewer signatures means trying more values of C.',
    ],
    links: [SIGNING_RULES, STATE_RULE],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: rollbackStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: rollbackSolution,
    title: 'Keep the lowest depth of every chain, then choose C',
    prediction: 'Every fresh game is won: 100% success, usually with 4 to 7 signatures.',
    explanation:
      'Every signature from leaf q shows one value of each of the same 34 chains. For each position the program keeps the value with the lowest depth, because hashing forward can reach every later depth but no earlier one. After each new signature it tries 1,000 random values of C. It stops when one C makes every depth of the target at or after a depth that it knows, and hashes each value forward to that depth. With one signature no C works: if no message depth goes down and at least one goes up, the checksum goes down, so a checksum position needs an earlier depth. A signer that stores its counter before it signs never uses leaf q twice, so this attack has nothing to combine.',
  },
  createGame: () => createRollbackForgeryChallenge('rollback'),
};

export const durableCounter: StudentExercise<Uint8Array> = {
  id: 'lms-durable-counter',
  label: 'Run the same attack against a durable counter',
  description:
    'The same signer, but it stores its counter before it signs. Every signature uses the next leaf: q, then q + 1, then q + 2.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction: CONSTRUCTION,
    game:
      'You receive the same public values as in the first exercise, and the target must still be signed under the public key of leaf q. Here oracle.next_signature() moves to the next leaf after every signature. Each leaf has its own key and signs only one message. Run your program from the first exercise here without changing it.',
    budget: BUDGET,
    predict: 'Before you run, decide how often your program from the first exercise will win here, and why.',
    notes: ['Look at the "q" of every signature that you receive.'],
    links: [STATE_RULE, STORED_STATE],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: rollbackStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: rollbackSolution,
    title: 'The same program, against a durable counter',
    prediction: 'No fresh game is won: 0% success.',
    explanation:
      'This is the program from the first exercise, unchanged. Only the first signature comes from leaf q. The others come from other leaves, so their values belong to other hash chains, and the depths that the program computes for them with q are wrong. Against leaf q the program holds one signature, and one signature is never enough: the checksum always needs an earlier depth somewhere. The verifier refuses, and the result names that position.',
  },
  createGame: () => createRollbackForgeryChallenge('durable-counter'),
};

/** The shared quick reference describes other return shapes. This lab's forge returns one bytes value. */
const RETURN_SHAPE = `Return shape in this lab: <code>forge</code> returns one bytes value, the ${SIGNATURE_BYTES}-byte signature: <code>return pack(C, values)</code>. Do not return the target message; the game fixes it.`;

export function mountLmsChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [rollbackForgery, durableCounter],
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Forge a signature on a target message from signatures that restored copies of the signer made with the same leaf.',
    intro:
      'Exhibit 5 runs this attack for you on as many leaked signatures as you choose with its slider. Here you write the attack yourself in Python, and your program decides how many signatures to collect. Every copy of the signer was restored from the same old state, so every copy signs with the same leaf. In the second exercise the signer keeps its counter, and the same program should fail.',
    rules:
      `Every game makes a new identifier I, a new secret seed, a new leaf q and a new target message. Each call to oracle.next_signature() gives you one more signature, up to ${SIGNATURE_LIMIT} per game. You win a game when this lab’s LM-OTS verifier accepts your signature on the target under the public key of leaf q, and the signer never signed the target. An exception, a wrong return type, a wrong length, an argument to an oracle method, too many calls or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key and a new target. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean. The page needs time to make each signature, up to a few tenths of a second on a slow computer, and this time counts toward the 4 seconds. So do not ask for more signatures than you need.',
    traceHint:
      'This shows what your program received and what the verifier decided. The seed is never shown to your program. After a lost game, the result names the first position that went wrong.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how many signatures from one leaf you think a forgery needs, and how often each exercise will be won.',
        'Run the starter without changing it. Explain why the verifier refuses a real signature from leaf q for the target.',
        'Explain why one signature is never enough. Use the checksum in your answer.',
        'Write the forgery and make it use as few signatures as you can while it still wins every game. Compare the number with your prediction.',
        'Run the same program against the durable counter. Name the one thing that the durable signer does before it signs.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises, the smallest number of signatures that still won every game, and one sentence that answers the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'lms-xmss-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'lms-xmss-challenge.json',
    onMount: (mounted) => {
      const download = mounted.querySelector('#student-python-kit');
      if (!download) return;
      const notice = document.createElement('p');
      notice.id = 'student-native-kit-notice';
      notice.className = 'field-hint';
      notice.textContent = 'Native Python kit: Run only your own or trusted Python files. The kit runs them with your local account’s permissions.';
      download.before(notice);
      mounted.querySelectorAll('#student-python-kit a, #student-python-fallback a').forEach(link => {
        const descriptions = link.getAttribute('aria-describedby')?.split(/\s+/).filter(Boolean) ?? [];
        link.setAttribute('aria-describedby', [...descriptions, notice.id].join(' '));
      });
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.startsWith('Return shapes:')) item.innerHTML = RETURN_SHAPE;
        else if (text.includes('serialized bytes')) {
          item.innerHTML = 'Follow the starter’s entry point and return annotation: in this lab <code>forge(oracle) -&gt; bytes</code> returns the signature.';
        }
      }
    },
  });
}
