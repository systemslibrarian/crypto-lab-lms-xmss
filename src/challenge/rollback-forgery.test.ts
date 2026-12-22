import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { bytesToHex, concatBytes, hexToBytes, randomBytes, textEncoder, u32 } from '../bytes';
import { forgeSignature, gatherKnowledge } from '../forge';
import { lmsVerify } from '../lms';
import { chain, lmotsCoefficients, lmotsKeygen, lmotsVerify } from '../lmots';
import fixtureText from '../../python/fixtures/rollback-forgery.json?raw';
import {
  INFO_LIMIT,
  LEAF_COUNT,
  POSITIONS,
  SIGNATURE_BYTES,
  SIGNATURE_LIMIT,
  TYPE_CODE,
  createRollbackForgeryChallenge,
  createSignerKey,
  evaluateForgery,
  explainForgery,
  honestMessage,
  leafFor,
  randomLeaf,
  readSignature,
  signNext,
  type Leak,
  type SignerKey,
  type SignerKind,
} from './rollback-forgery.ts';

/** RFC 8554 Appendix F Test Case 2, and game values made with pyhsslms 2.0.1 and hashlib. */
interface FixtureLeak { q: number; message: string; C: string; signature: string; digits: number[] }
const fixture = JSON.parse(fixtureText) as {
  rfc8554_tc2: { I: string; seed: string; q: number; message: string; lmots_signature: string; lms_type: number; path: string; T1: string; public_key: string };
  game: {
    I: string; seed: string; q: number; public_key: string; target: string; leaks: FixtureLeak[];
    lowest_depths: number[]; forged_digits: number[]; forged_signature: string;
    out_of_reach_signature: string; out_of_reach_position: number; out_of_reach_needed: number;
    wrong_value_signature: string; wrong_value_position: number; single_leak_out_of_reach_position: number;
    durable_leak: FixtureLeak & { public_key: string };
  };
};
const G = fixture.game;

const fixtureKey: SignerKey = {
  I: hexToBytes(G.I),
  q: G.q,
  seed: hexToBytes(G.seed),
  publicKey: hexToBytes(G.public_key),
  target: textEncoder.encode(G.target),
};
const toLeak = (leak: FixtureLeak): Leak => ({ q: leak.q, message: hexToBytes(leak.message), signature: hexToBytes(leak.signature) });
const fixtureLeaks: Leak[] = G.leaks.map(toLeak);
const forged = hexToBytes(G.forged_signature);

type Info = { I: Uint8Array; q: number; public_key: Uint8Array; target: Uint8Array; signature_limit: number };
const info = async (game: StudentGame<Uint8Array>): Promise<Info> => await game.oracles.info(null) as unknown as Info;
const next = async (game: StudentGame<Uint8Array>): Promise<Leak> => await game.oracles.next_signature(null) as unknown as Leak;

/**
 * The lab's own attack from src/forge.ts, played through the oracle. It collects `count`
 * signatures and grinds C. When no C is in reach, it still answers: each known value hashed
 * forward where it can be, as the control program on the page does.
 */
async function attack(game: StudentGame<Uint8Array>, count: number): Promise<Uint8Array> {
  const given = await info(game);
  const leaks: Leak[] = [];
  for (let n = 0; n < count; n += 1) leaks.push(await next(game));
  // forge.ts reads LMS-shaped signatures: u32(q) || LM-OTS signature || u32(LMS type) || path.
  const knowledge = await gatherKnowledge(given.I, leaks.map((leak) => ({
    message: leak.message,
    signature: concatBytes(u32(given.q), leak.signature, u32(6)),
  })));
  const result = await forgeSignature(given.I, knowledge, given.target, 6, { maxAttempts: count === 1 ? 200 : 200_000 });
  if (result) return result.signature.slice(4, 4 + SIGNATURE_BYTES);
  const C = randomBytes(32);
  const needed = await lmotsCoefficients(given.I, given.q, C, given.target);
  const values = await Promise.all(needed.map((depth, i) =>
    chain(given.I, given.q, i, knowledge.revealedValue[i], knowledge.minDepth[i], Math.max(depth, knowledge.minDepth[i]))));
  return concatBytes(u32(TYPE_CODE), C, ...values);
}

describe('Rollback forgery Challenge', () => {
  it('pins the limits, the parameter set and the values that info() discloses', { timeout: 60_000 }, async () => {
    expect([INFO_LIMIT, SIGNATURE_LIMIT, SIGNATURE_BYTES, POSITIONS, TYPE_CODE, LEAF_COUNT]).toEqual([8, 16, 1124, 34, 4, 1024]);
    expect(honestMessage(3)).toBe('firmware build #3 (signed honestly)');
    const game = await createRollbackForgeryChallenge('rollback', { key: fixtureKey });
    const given = await info(game);
    expect(Object.keys(given).sort()).toEqual(['I', 'public_key', 'q', 'signature_limit', 'target']);
    expect(bytesToHex(given.I)).toBe(G.I);
    expect(given.q).toBe(G.q);
    expect(bytesToHex(given.public_key)).toBe(G.public_key);
    expect(new TextDecoder().decode(given.target)).toBe(G.target);
    expect(given.signature_limit).toBe(16);
    expect(Object.values(given).some((value) => value instanceof Uint8Array && bytesToHex(value) === G.seed)).toBe(false);
  });

  it('reproduces RFC 8554 Test Case 2 and the pyhsslms signatures with the lab’s own code', { timeout: 60_000 }, async () => {
    const tc = fixture.rfc8554_tc2;
    const I = hexToBytes(tc.I);
    const { publicKey } = await lmotsKeygen(I, tc.q, hexToBytes(tc.seed));
    expect(bytesToHex(publicKey)).toBe(tc.public_key);
    const message = hexToBytes(tc.message);
    expect(await lmotsVerify(message, hexToBytes(tc.lmots_signature), publicKey, I, tc.q)).not.toBeNull();
    // The published LMS signature climbs from leaf 4 to the published T[1].
    const lms = concatBytes(u32(tc.q), hexToBytes(tc.lmots_signature), u32(tc.lms_type), hexToBytes(tc.path));
    const T1 = { typecode: tc.lms_type, otsTypecode: TYPE_CODE, I, T1: hexToBytes(tc.T1) };
    expect(await lmsVerify(message, lms, T1)).toBe(true);
    expect(await lmsVerify(textEncoder.encode('another message'), lms, T1)).toBe(false);

    expect(G.leaks[0].signature).toBe(tc.lmots_signature);
    for (const leak of G.leaks) {
      const C = hexToBytes(leak.signature).slice(4, 36);
      expect(bytesToHex(C)).toBe(leak.C);
      expect(await lmotsCoefficients(I, G.q, C, hexToBytes(leak.message))).toEqual(leak.digits);
      expect(await lmotsVerify(hexToBytes(leak.message), hexToBytes(leak.signature), publicKey, I, G.q)).not.toBeNull();
    }
    expect(await lmotsCoefficients(I, G.q, forged.slice(4, 36), fixtureKey.target)).toEqual(G.forged_digits);
    const durable = G.durable_leak;
    const { publicKey: K5 } = await lmotsKeygen(I, durable.q, hexToBytes(G.seed));
    expect(bytesToHex(K5)).toBe(durable.public_key);
    expect(await lmotsVerify(hexToBytes(durable.message), hexToBytes(durable.signature), K5, I, durable.q)).not.toBeNull();
    expect(await lmotsVerify(hexToBytes(durable.message), hexToBytes(durable.signature), publicKey, I, G.q)).toBeNull();
  });

  it('judges the fixture forgeries as pyhsslms decided', { timeout: 60_000 }, async () => {
    const won = await evaluateForgery(forged, fixtureKey, fixtureLeaks);
    expect(won).toMatchObject({ accepted: true, targetNeverSigned: true, won: true, fromLeafQ: 8 });
    expect(won.lowest).toEqual(G.lowest_depths);

    const far = await evaluateForgery(hexToBytes(G.out_of_reach_signature), fixtureKey, fixtureLeaks);
    expect(far).toMatchObject({ accepted: false, won: false, outOfReach: G.out_of_reach_position, wrongValue: null });
    expect(far.needed[G.out_of_reach_position]).toBe(G.out_of_reach_needed);

    const wrong = await evaluateForgery(hexToBytes(G.wrong_value_signature), fixtureKey, fixtureLeaks);
    expect(wrong).toMatchObject({ accepted: false, won: false, outOfReach: null, wrongValue: G.wrong_value_position });

    // One signature is never enough: the same forgery is out of reach of the published signature alone.
    const single = await evaluateForgery(forged, fixtureKey, fixtureLeaks.slice(0, 1));
    expect(single).toMatchObject({ accepted: true, outOfReach: G.single_leak_out_of_reach_position });

    const copy = await evaluateForgery(fixtureLeaks[3].signature, fixtureKey, fixtureLeaks);
    expect(copy).toMatchObject({ accepted: false, won: false, copiedLeak: 3 });
  });

  it('is won by the lab’s attack after a rollback, and never with one signature or a durable counter', { timeout: 120_000 }, async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      const game = await createRollbackForgeryChallenge('rollback');
      const outcome = await game.finish(game.parseResult(await attack(game, 8)));
      expect(outcome).toMatchObject({ won: true, title: 'Forged signature accepted' });
      expect(outcome.detail).toContain('You used 8 signatures of the 16 allowed.');
    }
    const control = await createRollbackForgeryChallenge('rollback');
    const lost = await control.finish(control.parseResult(await attack(control, 1)));
    expect(lost.won).toBe(false);
    expect(lost.title).toMatch(/^Out of reach at position \d+/);

    const durable = await createRollbackForgeryChallenge('durable-counter');
    const refused = await durable.finish(durable.parseResult(await attack(durable, 8)));
    expect(refused.won).toBe(false);
    expect(refused.title).toMatch(/^Out of reach at position \d+/);
    expect(refused.detail).toContain('7 signatures came from other leaves');
  });

  it('signs with leaf q again after a rollback, and with the next leaf under a durable counter', { timeout: 60_000 }, async () => {
    for (const kind of ['rollback', 'durable-counter'] as const satisfies readonly SignerKind[]) {
      const leaks = [await signNext(kind, fixtureKey, 0), await signNext(kind, fixtureKey, 1), await signNext(kind, fixtureKey, 2)];
      expect(leaks.map((leak) => leak.q)).toEqual(kind === 'rollback' ? [4, 4, 4] : [4, 5, 6]);
      expect(leaks.map((leak) => leak.q)).toEqual([0, 1, 2].map((n) => leafFor(kind, fixtureKey, n)));
      expect(leaks.map((leak) => new TextDecoder().decode(leak.message))).toEqual([0, 1, 2].map(honestMessage));
      expect(new Set(leaks.map((leak) => bytesToHex(leak.signature.slice(4, 36)))).size).toBe(3);
      const first = await lmotsVerify(leaks[0].message, leaks[0].signature, fixtureKey.publicKey, fixtureKey.I, 4);
      expect(first).not.toBeNull();
      const second = await lmotsVerify(leaks[1].message, leaks[1].signature, fixtureKey.publicKey, fixtureKey.I, 4);
      expect(second !== null).toBe(kind === 'rollback');

      // The oracle hands out exactly these leaves and messages.
      const game = await createRollbackForgeryChallenge(kind, { key: fixtureKey });
      const given = [await next(game), await next(game)];
      expect(given.map((leak) => leak.q)).toEqual(kind === 'rollback' ? [4, 4] : [4, 5]);
      expect(given.map((leak) => new TextDecoder().decode(leak.message))).toEqual([honestMessage(0), honestMessage(1)]);
      expect(await lmotsVerify(given[1].message, given[1].signature, fixtureKey.publicKey, fixtureKey.I, 4) !== null).toBe(kind === 'rollback');
      expect(given[1].signature.length).toBe(SIGNATURE_BYTES);
    }
  });

  it('makes a new I, seed, leaf and target for every game', { timeout: 60_000 }, async () => {
    const keys = [await createSignerKey(), await createSignerKey(), await createSignerKey()];
    for (const field of ['I', 'seed', 'publicKey', 'target'] as const) {
      expect(new Set(keys.map((key) => bytesToHex(key[field]))).size).toBe(3);
    }
    // Three leaves drawn from 1,009 values are all equal with chance below 1 in a million.
    expect(new Set(keys.map((key) => key.q)).size).toBeGreaterThan(1);
    // 20,000 draws reach the top of the range (missing all of 1,000 to 1,008 has chance below 2^-250)
    // and never pass leaf 1,008, the last one that leaves room for 16 leaves.
    const draws = Array.from({ length: 20_000 }, randomLeaf);
    expect(Math.min(...draws)).toBeGreaterThanOrEqual(0);
    expect(Math.max(...draws)).toBeLessThanOrEqual(LEAF_COUNT - SIGNATURE_LIMIT);
    expect(Math.max(...draws)).toBeGreaterThanOrEqual(1000);
    expect(new Set(draws).size).toBeGreaterThan(900);
    for (const key of keys) {
      expect(Number.isInteger(key.q) && key.q >= 0 && key.q + SIGNATURE_LIMIT - 1 < LEAF_COUNT).toBe(true);
      expect(new TextDecoder().decode(key.target)).toMatch(/^firmware build [0-9a-f]{8} \(never approved\)$/);
      expect(bytesToHex((await lmotsKeygen(key.I, key.q, key.seed)).publicKey)).toBe(bytesToHex(key.publicKey));
      expect([key.I.length, key.seed.length]).toEqual([16, 32]);
    }
  });

  it('needs the verifier to accept and the target never to be signed, each on its own', { timeout: 60_000 }, async () => {
    const conditions = async (signature: Uint8Array, leaks: readonly Leak[], key = fixtureKey): Promise<unknown> => {
      const { accepted, targetNeverSigned, won } = await evaluateForgery(signature, key, leaks);
      return { accepted, targetNeverSigned, won };
    };
    const all = { accepted: true, targetNeverSigned: true, won: true };
    expect(await conditions(forged, fixtureLeaks)).toEqual(all);
    const signedTarget = [...fixtureLeaks, { q: G.q, message: fixtureKey.target, signature: forged }];
    expect(await conditions(forged, signedTarget)).toEqual({ ...all, targetNeverSigned: false, won: false });
    expect(await conditions(hexToBytes(G.wrong_value_signature), fixtureLeaks)).toEqual({ ...all, accepted: false, won: false });
    // The verifier must use the target, leaf q and the key of leaf q.
    expect(await conditions(forged, fixtureLeaks, { ...fixtureKey, target: textEncoder.encode(`${G.target}.`) })).toEqual({ ...all, accepted: false, won: false });
    expect(await conditions(forged, fixtureLeaks, { ...fixtureKey, q: G.q + 1 })).toEqual({ ...all, accepted: false, won: false });
    expect(await conditions(forged, fixtureLeaks, { ...fixtureKey, publicKey: hexToBytes(G.durable_leak.public_key) })).toEqual({ ...all, accepted: false, won: false });
  });

  it('names the first thing that went wrong in plain words', { timeout: 60_000 }, async () => {
    const explain = async (signature: Uint8Array, leaks: readonly Leak[] = fixtureLeaks, key = fixtureKey, kind?: SignerKind): Promise<string> => {
      const { title, detail } = explainForgery(await evaluateForgery(signature, key, leaks), signature, key, leaks, kind);
      return `${title}: ${detail}`;
    };
    expect(await explain(forged)).toBe(`Forged signature accepted: The lab’s LM-OTS verifier accepted your signature on "${G.target}" under the public key of leaf 4. The signer never signed this message. You used 8 signatures of the 16 allowed.`);
    expect(await explain(forged, fixtureLeaks.slice(0, 1))).toContain('You used 1 signature of the 16 allowed.');
    expect(await explain(forged, [...fixtureLeaks, { q: 4, message: fixtureKey.target, signature: forged }]))
      .toBe(`The signer signed this message itself: The signer gave out a signature on "${G.target}", so a signature on it is not a forgery.`);
    const badType = forged.slice();
    badType[3] = 3;
    expect(await explain(badType)).toBe('Wrong type code: An LMOTS_SHA256_N32_W8 signature starts with the four bytes 00 00 00 04. Yours starts with 00 00 00 03.');
    // The first byte counts too, also when it sets the top bit of the 32-bit type code.
    const highType = forged.slice();
    highType[0] = 0x80;
    expect(await explain(highType)).toBe('Wrong type code: An LMOTS_SHA256_N32_W8 signature starts with the four bytes 00 00 00 04. Yours starts with 80 00 00 04.');
    expect(await explain(fixtureLeaks[1].signature)).toBe(`This is a leaked signature: It signs "firmware build #1 (signed honestly)", not the target "${G.target}". Build a new signature for the target.`);

    const p = G.out_of_reach_position;
    expect(await explain(hexToBytes(G.out_of_reach_signature))).toBe(
      `Out of reach at position ${p}: With your C, the target needs depth ${G.out_of_reach_needed} there. The lowest depth that your 8 signatures from leaf 4 showed there is ${G.lowest_depths[p]}. A hash chain only runs forward, so try another C or collect more signatures from leaf 4.`,
    );
    const s = G.single_leak_out_of_reach_position;
    expect(await explain(hexToBytes(G.wrong_value_signature), [fixtureLeaks[0], toLeak(G.durable_leak)])).toBe(
      `Out of reach at ${s >= 32 ? `position ${s}, a checksum position` : `position ${s}`}: With your C, the target needs depth ${G.forged_digits[s]} there. The lowest depth that your 1 signature from leaf 4 showed there is ${G.leaks[0].digits[s]}. A hash chain only runs forward, so that value cannot reach it. 1 signature came from other leaves, which have their own keys, so they tell you nothing about leaf 4.`,
    );
    expect(await explain(hexToBytes(G.wrong_value_signature), [])).toBe('Out of reach at position 0: You have no signature from leaf 4, so you hold no value of its hash chains.');
    // One signature from leaf q: only the rollback signer can give more of them.
    const single = `Out of reach at ${s >= 32 ? `position ${s}, a checksum position` : `position ${s}`}: With your C, the target needs depth ${G.forged_digits[s]} there. The lowest depth that your 1 signature from leaf 4 showed there is ${G.leaks[0].digits[s]}. A hash chain only runs forward, so `;
    expect(await explain(hexToBytes(G.wrong_value_signature), fixtureLeaks.slice(0, 1))).toBe(`${single}try another C or collect more signatures from leaf 4.`);
    expect(await explain(hexToBytes(G.wrong_value_signature), fixtureLeaks.slice(0, 1), fixtureKey, 'durable-counter'))
      .toBe(`${single}that value cannot reach it. This signer uses leaf 4 for its first signature only.`);
    // The game tells its judge which signer it has.
    const durable = await createRollbackForgeryChallenge('durable-counter', { key: fixtureKey });
    await next(durable);
    // The forged C is out of reach of any one signature (the checksum argument), so this answer loses.
    const lost = await durable.finish(durable.parseResult(hexToBytes(G.wrong_value_signature)));
    expect(lost.title).toMatch(/^Out of reach at position \d+/);
    expect(lost.detail).toContain('This signer uses leaf 4 for its first signature only.');
    const w = G.wrong_value_position;
    expect(await explain(hexToBytes(G.wrong_value_signature))).toBe(
      `Wrong value at position ${w}: Your C is fine: every depth the target needs is at or after a depth you know. But your value at position ${w} is not the chain value at depth ${G.forged_digits[w]}. Hash the revealed value forward from depth ${G.lowest_depths[w]} to depth ${G.forged_digits[w]}.`,
    );
    const otherKey = { ...fixtureKey, publicKey: hexToBytes(G.durable_leak.public_key) };
    expect(await explain(forged, fixtureLeaks, otherKey)).toBe('The verifier refused this signature: The values did not hash forward to the public key of leaf 4.');
  });

  it('names positions 32 and 33 as checksum positions', { timeout: 60_000 }, async () => {
    const evaluation = await evaluateForgery(hexToBytes(G.out_of_reach_signature), fixtureKey, fixtureLeaks);
    for (const i of [31, 32, 33]) {
      const { title } = explainForgery({ ...evaluation, outOfReach: i }, forged, fixtureKey, fixtureLeaks);
      expect(title).toBe(i === 31 ? 'Out of reach at position 31' : `Out of reach at position ${i}, a checksum position`);
      const wrong = explainForgery({ ...evaluation, outOfReach: null, wrongValue: i }, forged, fixtureKey, fixtureLeaks);
      expect(wrong.title).toBe(i === 31 ? 'Wrong value at position 31' : `Wrong value at position ${i}, a checksum position`);
    }
  });

  it('stops the game on a wrong return type, an argument or too many calls', { timeout: 120_000 }, async () => {
    const game = await createRollbackForgeryChallenge('rollback', { key: fixtureKey });
    expect(game.parseResult(forged)).toBe(forged);
    expect(() => readSignature(forged.slice(0, 1123))).toThrow(/exactly 1124 bytes.*Yours has 1123 bytes/);
    expect(() => readSignature(new Uint8Array(1125))).toThrow(/Yours has 1125 bytes/);
    expect(() => readSignature({ message: fixtureKey.target, tag: forged })).toThrow(/returned two values\. Return only the signature/);
    expect(() => readSignature(bytesToHex(forged))).toThrow(/returned text.*bytes\.fromhex/);
    for (const wrong of [null, 7, [forged], { signature: forged }, true]) {
      expect(() => readSignature(wrong)).toThrow(/must return one bytes value: the 1124-byte LM-OTS signature/);
    }
    await expect(game.oracles.info('please')).rejects.toThrow(/Call oracle\.info\(\) with nothing between the parentheses/);
    await expect(game.oracles.info(null)).rejects.toThrow(/ended/);

    const asks = await createRollbackForgeryChallenge('rollback', { key: fixtureKey });
    expect(await asks.oracles.info([])).toBeTruthy();
    await expect(asks.oracles.next_signature(fixtureKey.target)).rejects.toThrow(/Call oracle\.next_signature\(\) with nothing between the parentheses/);

    const busy = await createRollbackForgeryChallenge('rollback', { key: fixtureKey });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info(null);
    await expect(busy.oracles.info(null)).rejects.toThrow(/at most 8 calls/);

    const greedy = await createRollbackForgeryChallenge('durable-counter', { key: fixtureKey });
    for (let call = 0; call < SIGNATURE_LIMIT; call += 1) await greedy.oracles.next_signature(undefined);
    await expect(greedy.oracles.next_signature(undefined)).rejects.toThrow(/allows 16 oracle calls.*call number 17/);
  });

  it('records the result of the game', { timeout: 60_000 }, async () => {
    const game = await createRollbackForgeryChallenge('durable-counter', { key: fixtureKey });
    await next(game);
    await next(game);
    const outcome = await game.finish(game.parseResult(hexToBytes(G.out_of_reach_signature)));
    expect(outcome.won).toBe(false);
    expect(outcome.record).toMatchObject({
      exercise: 'durable-counter',
      leaf: 4,
      target: G.target,
      signatures_used: 2,
      signatures_from_leaf_q: 1,
      verifier: 'reject',
      target_never_signed: true,
      wrong_value_position: null,
    });
    expect(typeof (outcome.record as { out_of_reach_position: unknown }).out_of_reach_position).toBe('number');
    expect(outcome.queries.map((query) => query.method)).toEqual(['next_signature', 'next_signature']);

    const won = await createRollbackForgeryChallenge('rollback', { key: fixtureKey });
    const accepted = await won.finish(won.parseResult(forged));
    expect(accepted.record).toMatchObject({ exercise: 'rollback', signatures_used: 0, verifier: 'accept', out_of_reach_position: 0 });
  });
});
