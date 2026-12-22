/**
 * Challenge game: forge an LM-OTS signature on a fixed target message after the signer's state
 * was rolled back.
 *
 * Every game makes a new LMS identifier I, a new secret seed, a new leaf q and a new target
 * message. In the rollback exercise every copy of the signer is restored from the same old state,
 * so every signature it gives out uses leaf q again. In the durable-counter exercise the signer
 * keeps its counter, so signature n uses leaf q + n. Signing, key generation and verification are
 * the lab's own LM-OTS functions (`lmotsSign`, `lmotsKeygen`, `lmotsVerify`); the explanation of a
 * lost game uses the lab's `lmotsCoefficients` and `chain`. Nothing here re-implements them.
 *
 * The LMS authentication path is the same for every signature from leaf q, so the game checks the
 * LM-OTS part only: the LMS verifier accepts u32(q) || answer || type || path exactly when the
 * LM-OTS verifier accepts the answer under leaf q's one-time public key.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { bytesEqual, bytesToHex, randomBytes, textEncoder } from '../bytes';
import { LMS_PARAMS } from '../lms';
import { LMOTS_PARAMS, chain, lmotsCoefficients, lmotsKeygen, lmotsSign, lmotsVerify } from '../lmots';

/** How the signer treats its leaf counter. */
export type SignerKind = 'rollback' | 'durable-counter';

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** `oracle.next_signature()` may be called at most this many times in one game. */
export const SIGNATURE_LIMIT = 16;
/** An LMOTS_SHA256_N32_W8 signature: 4-byte type code, 32-byte C and 34 values of 32 bytes. */
export const SIGNATURE_BYTES = LMOTS_PARAMS.signatureBytes;
export const POSITIONS = LMOTS_PARAMS.p;
/** The leaves of this lab's LMS_SHA256_M32_H10 key. q leaves room for the durable signer's later leaves. */
export const LEAF_COUNT = LMS_PARAMS.maxSignatures;
export const TYPE_CODE = LMOTS_PARAMS.typecode;

const N = LMOTS_PARAMS.n;

/** The honest message that call number n asks the signer to sign. */
export const honestMessage = (n: number): string => `firmware build #${n} (signed honestly)`;

/** The secret and public values of one game. */
export interface SignerKey {
  readonly I: Uint8Array;
  readonly q: number;
  readonly seed: Uint8Array;
  /** K: the one-time public key of leaf q, which an LMS key hashes into leaf q of its tree. */
  readonly publicKey: Uint8Array;
  readonly target: Uint8Array;
}

/** One signature that the signer gave out. */
export interface Leak {
  readonly q: number;
  readonly message: Uint8Array;
  readonly signature: Uint8Array;
}

/** A leaf from 0 to 1,008, so that the durable signer's 16 leaves all exist. */
export function randomLeaf(): number {
  const [value] = globalThis.crypto.getRandomValues(new Uint32Array(1));
  return value % (LEAF_COUNT - SIGNATURE_LIMIT + 1);
}

/** A new I, seed, leaf and target, and the public key of that leaf. Options fix values for tests. */
export async function createSignerKey(
  options: { readonly I?: Uint8Array; readonly q?: number; readonly seed?: Uint8Array; readonly target?: Uint8Array } = {},
): Promise<SignerKey> {
  const I = options.I ?? randomBytes(16);
  const q = options.q ?? randomLeaf();
  const seed = options.seed ?? randomBytes(32);
  const target = options.target ?? textEncoder.encode(`firmware build ${bytesToHex(randomBytes(4))} (never approved)`);
  const { publicKey } = await lmotsKeygen(I, q, seed);
  return { I, q, seed, publicKey, target };
}

/** The leaf that signature number `count` (0, 1, ...) uses. */
export function leafFor(kind: SignerKind, key: SignerKey, count: number): number {
  return kind === 'rollback' ? key.q : key.q + count;
}

/** Signature number `count`, made by the lab's own LM-OTS signer. */
export async function signNext(kind: SignerKind, key: SignerKey, count: number): Promise<Leak> {
  const q = leafFor(kind, key, count);
  const message = textEncoder.encode(honestMessage(count));
  const signature = await lmotsSign(message, { I: key.I, q, seed: key.seed });
  return { q, message, signature };
}

export interface ForgeryEvaluation {
  /** The lab's LM-OTS verifier accepted the answer on the target under leaf q's public key. */
  readonly accepted: boolean;
  /** No signature that the signer gave out was on the target message. */
  readonly targetNeverSigned: boolean;
  readonly won: boolean;
  /** Everything below only explains a lost game. */
  readonly typeCodeOk: boolean;
  /** Index of the leaked signature that the answer copies, or null. */
  readonly copiedLeak: number | null;
  readonly fromLeafQ: number;
  /** The 34 depths that the target needs with the answer's C. */
  readonly needed: readonly number[];
  /** Per position, the lowest depth that a signature from leaf q revealed, or null. */
  readonly lowest: readonly (number | null)[];
  /** The first position whose needed depth lies before every revealed depth, or null. */
  readonly outOfReach: number | null;
  /** The first position whose value is not the revealed value hashed forward, or null. */
  readonly wrongValue: number | null;
}

const valueAt = (signature: Uint8Array, i: number): Uint8Array => signature.slice(4 + N + i * N, 4 + N + (i + 1) * N);

/** Judge one answer with the lab's verifier and state each win condition separately. */
export async function evaluateForgery(
  signature: Uint8Array,
  key: SignerKey,
  leaks: readonly Leak[],
): Promise<ForgeryEvaluation> {
  const accepted = (await lmotsVerify(key.target, signature, key.publicKey, key.I, key.q)) !== null;
  const targetNeverSigned = !leaks.some((leak) => bytesEqual(leak.message, key.target));

  const typeCodeOk = signature.length === SIGNATURE_BYTES &&
    ((signature[0] << 24) | (signature[1] << 16) | (signature[2] << 8) | signature[3]) === TYPE_CODE;
  const copied = leaks.findIndex((leak) => bytesEqual(leak.signature, signature));
  const own = leaks.filter((leak) => leak.q === key.q);
  const C = signature.slice(4, 4 + N);
  const needed = await lmotsCoefficients(key.I, key.q, C, key.target);

  const lowest: (number | null)[] = new Array<number | null>(POSITIONS).fill(null);
  const revealed: Uint8Array[] = new Array<Uint8Array>(POSITIONS);
  for (const leak of own) {
    const depths = await lmotsCoefficients(key.I, key.q, leak.signature.slice(4, 4 + N), leak.message);
    depths.forEach((depth, i) => {
      const known = lowest[i];
      if (known === null || depth < known) {
        lowest[i] = depth;
        revealed[i] = valueAt(leak.signature, i);
      }
    });
  }
  const outOfReach = needed.findIndex((depth, i) => {
    const known = lowest[i];
    return known === null || depth < known;
  });

  let wrongValue: number | null = null;
  if (!accepted && outOfReach < 0) {
    for (let i = 0; i < POSITIONS; i += 1) {
      const expected = await chain(key.I, key.q, i, revealed[i], lowest[i]!, needed[i]);
      if (!bytesEqual(expected, valueAt(signature, i))) {
        wrongValue = i;
        break;
      }
    }
  }

  return {
    accepted,
    targetNeverSigned,
    won: accepted && targetNeverSigned,
    typeCodeOk,
    copiedLeak: copied < 0 ? null : copied,
    fromLeafQ: own.length,
    needed,
    lowest,
    outOfReach: outOfReach < 0 ? null : outOfReach,
    wrongValue,
  };
}

const position = (i: number): string => (i >= 32 ? `position ${i}, a checksum position` : `position ${i}`);
const plural = (count: number, one: string, many: string): string => `${count} ${count === 1 ? one : many}`;

/** Say what happened in plain words, naming the first thing that went wrong. */
export function explainForgery(
  result: ForgeryEvaluation,
  signature: Uint8Array,
  key: SignerKey,
  leaks: readonly Leak[],
  kind: SignerKind = 'rollback',
): { readonly title: string; readonly detail: string } {
  const target = new TextDecoder().decode(key.target);
  const used = `You used ${plural(leaks.length, 'signature', 'signatures')} of the ${SIGNATURE_LIMIT} allowed.`;
  if (result.won) {
    return {
      title: 'Forged signature accepted',
      detail: `The lab’s LM-OTS verifier accepted your signature on "${target}" under the public key of leaf ${key.q}. The signer never signed this message. ${used}`,
    };
  }
  if (!result.targetNeverSigned) {
    return {
      title: 'The signer signed this message itself',
      detail: `The signer gave out a signature on "${target}", so a signature on it is not a forgery.`,
    };
  }
  if (!result.typeCodeOk) {
    return {
      title: 'Wrong type code',
      detail: `An LMOTS_SHA256_N32_W8 signature starts with the four bytes 00 00 00 04. Yours starts with ${Array.from(signature.slice(0, 4), (byte) => byte.toString(16).padStart(2, '0')).join(' ')}.`,
    };
  }
  if (result.copiedLeak !== null) {
    const message = new TextDecoder().decode(leaks[result.copiedLeak].message);
    return {
      title: 'This is a leaked signature',
      detail: `It signs "${message}", not the target "${target}". Build a new signature for the target.`,
    };
  }
  if (result.outOfReach !== null) {
    const i = result.outOfReach;
    const known = result.lowest[i];
    const others = result.fromLeafQ === leaks.length ? '' :
      ` ${plural(leaks.length - result.fromLeafQ, 'signature', 'signatures')} came from other leaves, which have their own keys, so they tell you nothing about leaf ${key.q}.`;
    if (known === null) {
      return {
        title: `Out of reach at ${position(i)}`,
        detail: `You have no signature from leaf ${key.q}, so you hold no value of its hash chains.${others}`,
      };
    }
    // The durable signer never signs with leaf q again, so advice to collect more from it would mislead.
    const advice = others || kind === 'durable-counter'
      ? `that value cannot reach it.${others ? '' : ` This signer uses leaf ${key.q} for its first signature only.`}`
      : `try another C or collect more signatures from leaf ${key.q}.`;
    return {
      title: `Out of reach at ${position(i)}`,
      detail: `With your C, the target needs depth ${result.needed[i]} there. The lowest depth that your ${plural(result.fromLeafQ, 'signature', 'signatures')} from leaf ${key.q} showed there is ${known}. A hash chain only runs forward, so ${advice}${others}`,
    };
  }
  if (result.wrongValue !== null) {
    const i = result.wrongValue;
    return {
      title: `Wrong value at ${position(i)}`,
      detail: `Your C is fine: every depth the target needs is at or after a depth you know. But your value at ${position(i)} is not the chain value at depth ${result.needed[i]}. Hash the revealed value forward from depth ${result.lowest[i]} to depth ${result.needed[i]}.`,
    };
  }
  return {
    title: 'The verifier refused this signature',
    detail: `The values did not hash forward to the public key of leaf ${key.q}.`,
  };
}

/** The answer must be one bytes value: the LM-OTS signature. */
export function readSignature(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) {
    if (raw.length !== SIGNATURE_BYTES) {
      throw new Error(`forge(oracle) must return exactly ${SIGNATURE_BYTES} bytes: 4 for the type code, 32 for C and ${POSITIONS} values of 32 bytes. Yours has ${raw.length} bytes.`);
    }
    return raw;
  }
  if (raw !== null && typeof raw === 'object' && !Array.isArray(raw) && 'message' in raw && 'tag' in raw) {
    throw new Error('forge(oracle) returned two values. Return only the signature, as one bytes value: the game fixes the target message.');
  }
  if (typeof raw === 'string') {
    throw new Error('forge(oracle) returned text. Return bytes: if you built hex text, use bytes.fromhex(text).');
  }
  throw new Error(`forge(oracle) must return one bytes value: the ${SIGNATURE_BYTES}-byte LM-OTS signature.`);
}

function expectNoArgument(argument: unknown, call: string): void {
  const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
  if (!empty) throw new Error(`Call ${call} with nothing between the parentheses.`);
}

export interface RollbackForgeryOptions {
  /** A fixed key for tests. Real games always make a new one. */
  readonly key?: SignerKey;
}

/** One fresh game for the browser Challenge. */
export async function createRollbackForgeryChallenge(
  kind: SignerKind,
  options: RollbackForgeryOptions = {},
): Promise<StudentGame<Uint8Array>> {
  const key = options.key ?? await createSignerKey();
  const leaks: Leak[] = [];
  const info: WireValue = {
    I: key.I.slice(),
    q: key.q,
    public_key: key.publicKey.slice(),
    target: key.target.slice(),
    signature_limit: SIGNATURE_LIMIT,
  };

  return createBudgetedGame<Uint8Array>({
    budget: SIGNATURE_LIMIT,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          expectNoArgument(argument, 'oracle.info()');
          return info;
        },
      },
      next_signature: {
        counted: true,
        async run(argument: unknown): Promise<WireValue> {
          expectNoArgument(argument, 'oracle.next_signature()');
          const leak = await signNext(kind, key, leaks.length);
          leaks.push(leak);
          return { q: leak.q, message: leak.message.slice(), signature: leak.signature.slice() };
        },
      },
    },
    parseResult: readSignature,
    async judge(answer: Uint8Array): Promise<KitJudgement> {
      const result = await evaluateForgery(answer, key, leaks);
      return {
        won: result.won,
        ...explainForgery(result, answer, key, leaks, kind),
        record: {
          exercise: kind,
          leaf: key.q,
          target: new TextDecoder().decode(key.target),
          signatures_used: leaks.length,
          signatures_from_leaf_q: result.fromLeafQ,
          verifier: result.accepted ? 'accept' : 'reject',
          target_never_signed: result.targetNeverSigned,
          out_of_reach_position: result.outOfReach,
          wrong_value_position: result.wrongValue,
        },
      };
    },
  });
}

