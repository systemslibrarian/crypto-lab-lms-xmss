# crypto-lab-lms-xmss

## What It Is

Browser-based educational demo of Leighton-Micali Signatures (LMS) and the Hierarchical Signature System (HSS), using the RFC 8554 algorithms and SHA-256. XMSS is included for comparison only. The browser signer keeps its counter in memory and does not claim NIST SP 800-208 signing-module conformance.

This project demonstrates stateful hash-based signatures in the browser:

- LM-OTS (Winternitz one-time signatures), parameter set `LMOTS_SHA256_N32_W8`
- LMS Merkle signatures, parameter set `LMS_SHA256_M32_H10` (1,024 one-time signing slots per tree)
- Two-level HSS hierarchy (root `H=5`, leaf `H=10`) with up to 32,768 successful message signatures

All hashing uses Web Crypto `subtle.digest('SHA-256', ...)`.

The seven exhibits explain why stateful LMS signing requires a fresh index for each signature. Exhibit 5 reports the outcome of a configured classroom trial with multiple signatures from one index. The outcome is specific to its sample count and search budget. A trial with no accepted result gives no assurance that reuse is safe.

The Challenge after the exhibits lets students write that attack themselves in Python, in the page: they collect signatures from copies of a signer restored from one old state, forge a signature on a fixed target message, and measure how often it works. A second exercise runs the same program against a signer that keeps its counter.

The exhibits build the picture bottom-up so the forgery lands as understanding, not spectacle:

1. **Merkle Tree of OTS Keys** — generate `LMS_SHA256_M32_H10` (1024 leaves) and inspect each leaf's state. Use the arrow keys to move between leaf indexes, Home or End to jump to an endpoint, and Enter to inspect the focused leaf.
2. **Signing Consumes State** — sign a message and watch the in-memory signer reserve a leaf before signing. The meter tracks the next index, which can advance even when signing fails. The browser records used indexes for the lesson. A production signer needs durable, atomic allocation state. The result gives the full length and a 110-byte hex preview. Open **Inspect the LMS signature fields** to see the actual index and typecodes with byte offsets. The supported LMS signature is 1,452 bytes: 4 for the index, 1,124 for the LM-OTS signature, 4 for the LMS typecode and 320 for the authentication path ([RFC 8554 §5.4.1](https://www.rfc-editor.org/rfc/rfc8554.html#section-5.4.1)).
3. **Inside One OTS — the Winternitz Chain** — compare randomized digest and checksum depths for two UTF-8 messages, including line breaks represented as LF, without producing signatures or consuming a signing index. Each run samples a fresh C for each input, so identical text can give different depths. Open the exact comparison inputs to recompute the SHA-256 digests and the two-byte checksums. A shallower depth cannot be reached by hashing forward from a deeper one.
4. **Authentication Path Walk** — a stored-hash slice of the Merkle tree and ten ordered sibling steps that show how verification climbs from the signed leaf to the root `T[1]`.
5. **Index Reuse → Live Forgery** — observe a classroom trial with a chosen number of signatures from one reused index and interpret the verifier verdict within its search budget.
6. **HSS Hierarchy** — up to 32 certified child trees, each with 1,024 message-signing slots. The root certifies each child once. Later signatures under that child carry the saved certificate and each use a fresh child leaf. [NIST SP 800-208 §8.1, note 9](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf#page=37) distinguishes storing a certificate from signing the child again. Predict the 2,804-byte signature from four encoded fields in [RFC 8554 §6.2](https://www.rfc-editor.org/rfc/rfc8554.html#section-6.2). The four-byte signed-key count, 1,292-byte root signature, 56-byte child public key and 1,452-byte message signature appear in that order. The result gives the full length and a 110-byte hex preview.
7. **When Stateful Signatures Win** — where LMS/XMSS is the right tool and where it is not.
8. **Challenge** — write the Exhibit 5 attack yourself in Python, decide how many rolled-back signatures to collect, and measure your success rate over fresh games. See [Challenge: forge after a rollback](#challenge-forge-after-a-rollback).

Every symbol (`I`, `q`, `T[1]`, LM-OTS, depth) is glossed inline at the top of the page so a newcomer to RFC 8554 notation can follow along, while the real per-position depth vectors and honest reach caveats keep it worthwhile for a professional.

## When to Use It

Use this demo when you need to:

- Teach the difference between stateful hash-based signatures (LMS/XMSS) and stateless schemes (SLH-DSA)
- Show why LMS can have tighter signature sizes than stateless hash-based alternatives
- Demonstrate Merkle-authentication-path verification step by step
- Explain why production LMS deployments require strict state governance (HSM counters, ceremonies, locks)
- Do NOT use this code as production signing infrastructure — it is intentionally educational and browser-first.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-lms-xmss](https://systemslibrarian.github.io/crypto-lab-lms-xmss/)**

Key generation for the LMS and HSS exhibits may take several minutes. Wait for the key status to read **Ready** before using the new key.

Walk the seven exhibits: generate LM-OTS and LMS keys, see the one-way Winternitz chains inside a single leaf, step through Merkle-authentication-path verification, build the two-level HSS hierarchy, and examine a configured index-reuse observation in Exhibit 5.

## What Can Go Wrong

- Reserve a fresh LMS/LM-OTS index for every signing operation, including when the message is unchanged. Reusing an index violates the single-use requirement and can enable forgery.
- Key exhaustion is real: `H=10` gives exactly 1,024 one-time slots. Failed signing attempts can consume slots, reducing the number of successful signatures.
- HSS delays exhaustion, it does not remove it: eventually root-tree slots run out too.
- The classroom's unsafe private-state export is intentionally outside NIST SP 800-208. Section 8.1 prohibits conforming signing modules from exporting private keying material, including encrypted exports.
- LMS reserves the selected leaf in memory before signing and records used indexes in localStorage after the signing attempt. HSS holds its selection and allocation state in browser memory. Its remaining capacity counts the active child’s unused message leaves plus the message capacity of children the root can still certify. A failed message-signing attempt can consume one reserved leaf. A failed child certification that consumes a root leaf can cost the capacity of a whole child, which is 1,024 message slots in this exhibit. Neither implements durable signing state. The unsafe manual override deliberately violates the single-use rule. [NIST SP 800-208 §8.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf#page=37) requires conforming signing modules to store the incremented index in nonvolatile storage before exporting a signature or accepting another signing request. Keep a reserved leaf unavailable if the signing request subsequently fails.
- **Physical faults are a separate implementation risk.** For exposed hardware,
  verify freshly generated signatures before release and retain durable, atomic
  leaf reservation. Secure-boot verifiers need protection inside the chain
  calculations and result handling as well as at the final decision. See
  [Wagner et al., §§5–6](https://opencryptology.org/2023/1572). The browser has
  no evidence of resistance to physical faults.
- **LM-OTS randomizer C.** RFC 8554 §§4.5 and 7.1 require unpredictable
  generation. The browser uses Web Crypto during ordinary signing. The
  signature carries C so the verifier can recompute the message hash. In
  production the approved random source belongs inside the protected signer.
- Key generation cost is non-trivial in pure TypeScript/Web Crypto for large trees.

## Real-World Usage

NIST SP 800-208 approves parameter sets for LMS and XMSS. The Cisco examples below document shipped LMS firmware verification. The TCG entries identify algorithms in a registry.

- **Cisco firmware signing**: The [Cisco Trustworthy Systems Guide](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/sec-crypto/tws/trustworthy-systems-guide/post-quantum-cryptography.html) lists LMS-signed ROMMON for Catalyst C9610 with IOS XE 26.1.1a and for C9350 and C9550 with IOS XE 26.2.1. Its example reports `LMS_SHA256_M24_H20` and `LMOTS_SHA256_N24_W4`. Cisco also describes LMS-signed ROMMON on its [8000 Series Secure Routers](https://blogs.cisco.com/networking/safeguard-your-wan-from-quantum-threats-part-2-the-cnsa-2-0-blueprint) in a November 2026 product note.
- **TCG Algorithm Registry**: identifiers `TPM_ALG_LMS` (0x0070) and `TPM_ALG_XMSS` (0x0071), referencing SP 800-208, were added in Revision 1.33 (March 2023) and are retained in Version 2.0 (July 2025) ([TCG Algorithm Registry](https://trustedcomputinggroup.org/resource/tcg-algorithm-registry/)). The TPM 2.0 Library Part 2 (Version 185, March 2026) lists only algorithms the Library currently supports, and LMS/XMSS are not yet among them ([TPM 2.0 Library Specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/)).
- **CNSA 2.0** (NSA, updated May 2025): LMS and XMSS (NIST SP 800-208) are approved for digitally signing firmware and software, with LMS SHA-256/192 recommended ([CSA: Announcing CNSA 2.0](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF)). They are not the only approved choice. NSA's [CNSA 2.0 and Quantum Computing FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) (Ver. 2.2, October 2026) lists ML-DSA under general-purpose algorithms, for "digital signatures in any use case, including signing firmware and software", and puts LMS/XMSS under "Algorithms Allowed in Specific Applications"; asked "Can I use ML-DSA for firmware or software signing?" it answers "Yes", and says "Validated ML-DSA is approved for all signing use cases". LMS and XMSS are what NSA wants used now because they "have been commercially available longer", so the firmware transition "can begin now (using LMS and XMSS) whenever possible". [NIST SP 800-208](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf) (October 2020) names firmware updates for long-lived constrained devices as the motivating application; [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554.html) specifies LMS/HSS.
- HSM and long-term-signature ecosystems where auditable state is feasible

*CNSA 2.0 bullet reviewed 17 November 2026* against NSA's CNSA 2.0 and Quantum Computing FAQ (U/OO/6072712-26 | PP-26-3194 | October 2026 Ver. 2.2): the bullet previously presented the SP 800-208 schemes as *the* CNSA 2.0 software- and firmware-signing algorithms with no mention of ML-DSA, which the FAQ's own algorithm table contradicts. Sibling labs crypto-lab-lms-ledger and crypto-lab-harvest-timeline quote the same document.

*Deployment claims reviewed 15 November 2026.* An earlier unsourced item, "AWS Nitro-related signing and attestation paths", was removed: AWS documents Nitro Enclaves attestation documents as COSE_Sign1 objects signed with ECDSA P-384 under the AWS Nitro Attestation PKI ([Verifying the root of trust](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html)), and no AWS source describes an LMS/HSS or XMSS signing or attestation path.

Why teams still pick LMS in those niches:

- Security is hash-based, with construction-specific assumptions and aggregate-use limits (see the research note below)
- Signature sizes are practical for many firmware and boot-chain contexts
- Operational model matches bounded-signature workflows with strong process controls

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-lms-xmss
cd crypto-lab-lms-xmss
npm install
npm run dev
```

## How the Forgery Works

Winternitz hash chains are one-way: a chain value at depth `d` can be advanced to any depth `≥ d`, but never reversed. A single LM-OTS signature reveals, for each of the 34 positions, the chain value at the depth that message required. Reuse the same index across `k` messages and the attacker learns each position's value at the *lowest* depth seen across all of them. The checksum that normally blocks single-signature forgery is overcome by grinding the signature randomizer `C` until a chosen message's required depths all sit at or above the known depths — then each position is rebuilt by chaining forward. The result reconstructs the real public key and verifies. See `src/forge.ts`; the attack is exercised end-to-end in `src/gates/phase4.ts`.

## Challenge: forge after a rollback

The Challenge panel stands after the seven exhibits. Students write `def forge(oracle) -> bytes:` in
Python. It runs in the page, in a separate worker, and every game starts it again.

- **What the program receives.** `oracle.info()` (free, up to 8 calls) returns `I` (16 bytes),
  the leaf `q`, `public_key` (the 32-byte LM-OTS public key of leaf q), `target` (the message to
  forge) and `signature_limit` (16). `oracle.next_signature()` (up to 16 calls) returns `q`,
  `message` and a 1124-byte LMOTS_SHA256_N32_W8 `signature`. The signer signs only
  `firmware build #n (signed honestly)`, never the target.
- **The two exercises.** *Rollback*: every copy of the signer is restored from the same old state,
  so every signature uses leaf q. *Durable counter*: the signer stores its counter first, so
  signature n uses leaf q + n.
- **What it returns.** One bytes value of exactly 1124 bytes: `00 00 00 04`, a 32-byte C chosen by
  the student, and 34 values of 32 bytes.
- **How a game is won.** This lab's `lmotsVerify` accepts the answer on the target under the public
  key of leaf q, and the signer never signed the target. Every game makes a new I, seed, leaf and
  target with the lab's own `lmotsKeygen`, and the signer is the lab's own `lmotsSign`. The LMS
  authentication path is the same for every signature from leaf q, so the game checks the LM-OTS
  part, where reuse breaks the scheme. A lost game names the first position that is out of reach
  or holds a wrong value.
- **Predicted results.** The worked solution keeps the lowest depth of each of the 34 chains and
  tries 1,000 random C after each new signature. It wins every rollback game, usually with 4 to 7
  signatures. The starter, which returns a leaked signature, wins none. The control, the solution
  limited to one signature, wins none: by RFC 8554 section 9.3, if no message depth goes down and
  one goes up, the checksum goes down, so one signature never reaches every position. Against the durable counter
  the same solution wins none, because only one signature comes from leaf q.
- **The Python kit.** Use your own or trusted Python files. The native kit runs them with
  your local account’s permissions. The page offers `lms-xmss-python-kit.zip`, built from [`python/`](python/):
  a starter, the worked solution, `oracle.py` (a separate standard-library version of LM-OTS and
  of the game), `run_game.py`, and tests that reproduce RFC 8554 Appendix F Test Case 2 and a
  fixture made with pyhsslms 2.0.1. Run `python3 run_game.py starters/rollback.py` in that folder.

## Tests

The first three phases check ordinary signing and verification against RFC 8554 vectors and exercise the signer's allocation rules. Phase 4 checks the result of a specific classroom reuse trial with multiple signatures at one index and a finite search budget. The standard Pages workflow runs the type-check and the full gate suite.

```bash
npm test          # type-check is separate; this runs the Python kit tests, all four gates and the Challenge tests
npm run typecheck
```

Individual phase gates:

```bash
npm run gate:phase1   # LM-OTS primitives + RFC 8554 Appendix F vector
npm run gate:phase2   # LMS Merkle sign/verify + index-reuse refusal
npm run gate:phase3   # HSS hierarchy, rollover, tamper rejection
npm run gate:phase4   # live index-reuse forgery is accepted by the real key
```

## Build & Verify

```bash
npm ci
npm run typecheck
npm test                          # 20 Python kit tests, gates 1–4, then 11 Vitest Challenge tests
npm run build                     # reading-list check, type-check, production build with the Python kit
npm run test:a11y                 # 36 Playwright tests in 9 files, 16 of them in e2e/challenge.spec.ts
npm run test:challenge-mutations  # 57 deliberate mistakes in the Challenge rules, each caught by a named test
```

The Pages workflow runs the type-check, `npm test`, the build and `npm run test:a11y` before it
publishes. Vitest is a development dependency used only for the Challenge tests in
`src/challenge/`; the four gates still run with `tsx`.

## Hash construction and aggregate-use research

Reliable state is necessary but not sufficient. Deployment choices must identify the exact hash variant and parameter set, message length and accepted format, aggregate signature counts across keys, and the resulting hash-block/hash-call budgets, alongside randomizer generation, domain separation and implementation quality.

- Guo, Cheng, Preneel and Wang, *Provable Security of SHA-256-Based LMS Revisited in the Ideal-Cipher Model*, [ePrint 2026/2624](https://eprint.iacr.org/2026/2624), sections 1.1–1.2: classical ideal-cipher-model bounds depend on aggregate internal-block and hash-call work.
- Strenzke, *A Kelsey–Kohno Attack Variant against SHA-2 Message Digests in HSS/LMS and XMSS*, [ePrint 2026/2635](https://eprint.iacr.org/2026/2635), sections 1.5 and 4: multi-key pooling, message length/format and extremely large resource budgets matter. These attacks exclude SHAKE256 parameter sets; that exclusion is not a general security proof.

These October 2026 preprints are theoretical and attack-model-conditional. They do not establish a practical break, a quantum security bound, or standards withdrawal. They are distinct from this lab's demonstrated leaf-reuse forgery.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **LMS and HSS.** D. McGrew, M. Curcio, S. Fluhrer. Leighton-Micali Hash-Based Signatures. RFC 8554, 2019. [doi:10.17487/RFC8554](https://doi.org/10.17487/RFC8554). The algorithm and encoding reference for the lab’s LMS and HSS signer.
- **Merkle’s tree signature paper.** R. C. Merkle. A Certified Digital Signature. Advances in Cryptology — CRYPTO ’89 Proceedings, pp. 218-238, Springer, 1990. [doi:10.1007/0-387-34805-0_21](https://doi.org/10.1007/0-387-34805-0_21). Merkle’s signature system, in which a tree of hashes authenticates the public keys of many one-time signatures under one public key: the idea behind the LMS tree of Exhibit 1 and the authentication path of Exhibit 4.
- **Security after one-time key reuse.** L. Groot Bruinderink, A. Hülsing. “Oops, I Did It Again” – Security of One-Time Signatures Under Two-Message Attacks. Selected Areas in Cryptography – SAC 2017, pp. 299-322, Springer, 2017. [doi:10.1007/978-3-319-72565-9_15](https://doi.org/10.1007/978-3-319-72565-9_15). Studies how much security a one-time signature keeps when one key signs two messages: the reuse that Exhibit 5 turns into a forgery and that the Challenge asks you to exploit.
- **Managing signer state.** D. A. McGrew, P. Kampanakis, S. R. Fluhrer, S.-L. Gazdag, D. Butin, J. Buchmann. State Management for Hash-Based Signatures. Security Standardisation Research – SSR 2016, pp. 244-260, Springer, 2016. [doi:10.1007/978-3-319-49100-4_11](https://doi.org/10.1007/978-3-319-49100-4_11). Examines how a stateful hash-based signer keeps track of the one-time keys it has used: the state that Exhibit 2 reserves, that the Challenge’s rolled-back signer loses and that its durable counter keeps.
- **Fault attack on Winternitz signatures.** A. Wagner, V. Wesselkamp, F. Oberhansl, M. Schink, E. Strieder. Faulting Winternitz One-Time Signatures to Forge LMS, XMSS, or SPHINCS+ Signatures. Post-Quantum Cryptography – PQCrypto 2023, pp. 658-687, Springer, 2023. [doi:10.1007/978-3-031-40003-2_24](https://doi.org/10.1007/978-3-031-40003-2_24). Shows how faults injected into Winternitz one-time signature computations can be used to forge LMS, XMSS and SPHINCS+ signatures: the physical-fault risk named in Exhibit 7’s note on exposed devices.
- **XMSS comparison.** A. Huelsing, D. Butin, S. Gazdag, J. Rijneveld, A. Mohaisen. XMSS: eXtended Merkle Signature Scheme. RFC 8391, 2018. [doi:10.17487/RFC8391](https://doi.org/10.17487/RFC8391). The defining XMSS specification for the comparison; the browser signer implements LMS and HSS.
- **SHA-256 function specification.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The SHA-256 function specification underlying the implemented LM-OTS, LMS and HSS operations. RFC 8554 separately specifies the signature formats, prefixes and tree rules.
- **Stateful-signature deployment profile.** David A. Cooper, Daniel C. Apon, Quynh H. Dang, Michael S. Davidson, Morris J. Dworkin, Carl A. Miller. Recommendation for Stateful Hash-Based Signature Schemes. NIST SP 800-208, 2020. [doi:10.6028/NIST.SP.800-208](https://doi.org/10.6028/NIST.SP.800-208). The normative NIST deployment profile for the stateful signature families compared here. It explains why signing-state protection is an operational requirement; the demo’s in-memory counter does not establish module conformance.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [LMS Ledger](https://systemslibrarian.github.io/crypto-lab-lms-ledger/)
- [SPHINCS+ Ledger](https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/)
- [Merkle Vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)
- [Falcon Seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/)
- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
