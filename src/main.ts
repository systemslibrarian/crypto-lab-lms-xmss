import './style.css';
import { bytesToHex, concatBytes, randomBytes, textEncoder, u32 } from './bytes';
import {
  LMS_PARAMS,
  computeAuthPath,
  lmsKeygen,
  lmsSign,
  lmsVerify,
  signaturesRemaining,
} from './lms';
import type { LMSPrivateKey, LMSPublicKey } from './lms';
import { lmotsSign, lmotsCoefficients, LMOTS_PARAMS } from './lmots';
import {
  countPositionsReachableAtDepth,
  forgeSignature,
  gatherKnowledge,
  stageReusedSignatures,
} from './forge';
import { parseLeafIndex } from './input';
import { hssKeygen, hssSign, hssSignaturesRemaining, hssVerify } from './hss';
import type { HSSPrivateKey, HSSPublicKey } from './hss';
import { mountLmsChallenge } from './student-challenge';


const APP = document.querySelector<HTMLDivElement>('#app');
if (!APP) {
  throw new Error('Missing #app container');
}

const LEAF_COUNT = 1 << LMS_PARAMS.h;

let lmsPrivateKey: LMSPrivateKey | null = null;
let lmsPublicKey: LMSPublicKey | null = null;
let lmsStorageKey: string | null = null;
let lastLmsSignature: Uint8Array | null = null;
let lastLmsQ: number | null = null;
let lmsEvidenceRevision = 0;
let lmsKeyGenerating = false;
let lmsSigning: { messageEdited: boolean } | null = null;
let forgeEvidenceRevision = 0;
let forgeRunning = false;

let hssPrivateKey: HSSPrivateKey | null = null;
let hssEvidenceRevision = 0;
let hssPublicKey: HSSPublicKey | null = null;
let hssKeyGenerating = false;
let hssSigning: { messageEdited: boolean } | null = null;

function shortHex(data: Uint8Array, chars = 16): string {
  const hex = bytesToHex(data);
  return `${hex.slice(0, chars)}...`;
}

function keyId(pub: LMSPublicKey): string {
  return `${bytesToHex(pub.I)}:${bytesToHex(pub.T1).slice(0, 24)}`;
}

function usedKeyStorageName(id: string): string {
  return `lms-used-${id}`;
}

function readStoredUsedIndexes(): Set<number> {
  if (!lmsStorageKey) {
    return new Set<number>();
  }
  try {
    const raw = localStorage.getItem(usedKeyStorageName(lmsStorageKey));
    if (!raw) return new Set<number>();
    const parsed = JSON.parse(raw) as number[];
    return new Set<number>(parsed.filter((n) => Number.isInteger(n) && n >= 0 && n < LEAF_COUNT));
  } catch {
    return new Set<number>();
  }
}

function persistUsedIndexes(): void {
  if (!lmsPrivateKey || !lmsStorageKey) {
    return;
  }
  const status = document.querySelector<HTMLElement>('#lms-index-log');
  const used = [...lmsPrivateKey.usedIndexes].sort((a, b) => a - b);
  try {
    localStorage.setItem(usedKeyStorageName(lmsStorageKey), JSON.stringify(used));
    if (status) status.textContent = `Classroom index log saved in this browser (${used.length} used).`;
  } catch (err) {
    if (status) status.textContent = 'The classroom index log could not be saved. The active signer still tracks used leaves in memory.';
    console.warn('The classroom index log could not be saved.', err);
  }
}

function setButtonBusy(btn: HTMLButtonElement | null, busy: boolean, label?: string): void {
  if (!btn) return;
  btn.disabled = busy;
  if (busy && label) {
    btn.dataset.originalLabel ??= btn.textContent ?? '';
    btn.textContent = label;
  }
  if (!busy && btn.dataset.originalLabel !== undefined) {
    btn.textContent = btn.dataset.originalLabel;
    delete btn.dataset.originalLabel;
  }
}

function setupLayout(): void {
  const app = APP as HTMLDivElement;
  app.innerHTML = `
      <main id="main-content">
      <header class="cl-hero">
        <div class="cl-hero-main">
          <h1 class="cl-hero-title">LMS + HSS Vault</h1>
          <p class="cl-hero-sub">Stateful Hash-Based Signatures · RFC 8554</p>
          <p class="cl-hero-desc">Generate an LMS Merkle key, sign a classroom message, then examine why a signer must use each LM-OTS index only once.</p>
        </div>
        <aside class="cl-hero-why" aria-label="Why it matters">
          <span class="cl-hero-why-label">WHY IT MATTERS</span>
          <p class="cl-hero-why-text">Each LM-OTS key is allocated to a single signing operation. Reusing its index violates that requirement and may allow forgery. Firmware signers must keep allocation state across restarts.</p>
        </aside>
      </header>
      <aside class="challenge-callout" aria-label="Student challenge"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></aside>

      <nav class="exhibit-strip" aria-label="Exhibits">
        <ol role="list">
          <li><a class="exhibit-strip-item" href="#exhibit-1"><span class="exhibit-strip-num" aria-hidden="true">01</span> Merkle Tree of OTS Keys</a></li>
          <li><a class="exhibit-strip-item" href="#exhibit-2"><span class="exhibit-strip-num" aria-hidden="true">02</span> Signing Consumes State</a></li>
          <li><a class="exhibit-strip-item" href="#exhibit-ots"><span class="exhibit-strip-num" aria-hidden="true">03</span> Inside One OTS &mdash; the Winternitz Chain</a></li>
          <li><a class="exhibit-strip-item" href="#exhibit-auth"><span class="exhibit-strip-num" aria-hidden="true">04</span> Authentication Path Walk</a></li>
          <li><a class="exhibit-strip-item" href="#exhibit-forgery"><span class="exhibit-strip-num" aria-hidden="true">05</span> Index Reuse &rarr; Live Forgery</a></li>
          <li><a class="exhibit-strip-item" href="#exhibit-4"><span class="exhibit-strip-num" aria-hidden="true">06</span> HSS Hierarchy</a></li>
          <li><a class="exhibit-strip-item" href="#exhibit-5"><span class="exhibit-strip-num" aria-hidden="true">07</span> When Stateful Signatures Win</a></li>
          <li><a class="exhibit-strip-item" href="#challenge"><span class="exhibit-strip-num" aria-hidden="true">08</span> Challenge</a></li>
        </ol>
      </nav>

      <section class="framing" aria-label="How to read this demo">
        <p class="framing-lead">
          A <strong>one-time signature (OTS)</strong> key can be used for at most one signing operation.
          Signing the same message again also requires a fresh index.
          This scheme packs 1,024 one-time leaves into a Merkle tree, giving one public key up to 1,024 signatures. A failed signing attempt can consume a leaf.
          <strong>Any reuse violates the single-use requirement.</strong>
          Exhibit 5 uses multiple signatures from one reused index. Its outcome applies to the configured sample count and search budget.
        </p>
        <p>The executable schemes here are LMS and HSS. XMSS appears for comparison. This browser illustrates RFC 8554 and does not provide the protected signing hardware or persistent state required by the NIST profile.</p>
        <p class="framing-order">Read top to bottom: build the tree (1), spend a key (2), see the one-way chain each key is made of (3), then examine a configured reuse trial (5).</p>
        <dl class="glossary" aria-label="Notation used in this demo">
          <div><dt>I</dt><dd>this tree's random 16-byte ID (public)</dd></div>
          <div><dt>q</dt><dd>which one-time key (leaf) a signature burns — the leaf index</dd></div>
          <div><dt>T[1]</dt><dd>the Merkle root stored in the LMS public key alongside the LMS and LM-OTS typecodes and the tree identifier I</dd></div>
          <div><dt>LM-OTS</dt><dd>the one-time signature at each leaf (Winternitz hash chains)</dd></div>
          <div><dt>depth</dt><dd>how far down a hash chain a signer reveals for one position</dd></div>
        </dl>
      </section>

      <div class="grid">
        <section class="panel" id="exhibit-1" aria-labelledby="h2-ex1">
          <h2 id="h2-ex1">Exhibit 1: Merkle Tree of OTS Keys</h2>
          <p class="muted">Generate LMS_SHA256_M32_H10 (1,024 signing slots) and inspect each leaf state. Run this first for the LMS exhibits. Key generation may take several minutes. Exhibit 6 generates a separate HSS keypair.</p>
          <div class="controls">
            <button id="btn-lms-keygen">Generate LMS Keypair</button>
            <span id="lms-progress" class="mono" role="status" aria-live="polite" aria-label="LMS keygen progress">Idle</span>
          </div>
          <div id="lms-pk" class="kv" aria-live="polite"></div>
          <div id="lms-meter" class="meter" role="progressbar" aria-valuenow="0" aria-valuemin="0" aria-valuemax="${LEAF_COUNT}" aria-label="Signing index progress"></div>
          <p class="muted">This meter tracks the next index. Failed signing can advance it, and the unsafe override can move it to a previously used leaf.</p>
          <p id="leaf-help" class="muted">Use Left and Right to move through leaf indexes, Home and End to reach the first and last leaf, and Enter to inspect.</p>
          <div id="leaf-info" class="note" role="status" aria-live="polite">Click a leaf square to inspect its status.</div>
          <div id="leaf-grid" class="leaf-grid" role="group" aria-label="LMS leaf key grid" aria-describedby="leaf-help"></div>
        </section>

        <section class="panel" id="exhibit-2" aria-labelledby="h2-ex2">
          <h2 id="h2-ex2">Exhibit 2: Signing Consumes State</h2>
          <p class="muted">The signer reserves the current leaf in memory before signing. The used-index log in localStorage is a classroom aid. For signing modules covered by <a href="https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf#page=37">NIST SP 800-208</a>, the new index must be stored in nonvolatile memory before the module exports a signature or accepts another signing request. Both buttons sign the message currently in the field.</p>
          <div class="controls stacked">
            <label for="lms-message">Message</label>
            <textarea id="lms-message" rows="2" aria-describedby="lms-message-format">Firmware v2.3.1 release</textarea>
            <p id="lms-message-format" class="muted">The signer uses the displayed UTF-8 text, including spaces and line breaks. Each line break is a line feed (LF).</p>
            <div class="row">
              <button id="btn-lms-sign">Sign Message</button>
              <button id="btn-lms-sign-again">Sign Again</button>
            </div>
            <label for="q-override">Unsafe manual q (leaf index) override (intentionally outside NIST SP 800-208)</label>
            <input id="q-override" type="number" min="0" max="1023" value="0" aria-describedby="lms-sign-status" />
            <button id="btn-q-override" class="warn">Set q Unsafely</button>
          </div>
          <p class="muted" id="randomizer-note">In ordinary signing, the signer generates its message randomizer C using Web Crypto. RFC 8554 requires C to be unpredictable when chosen. The signature carries C so the verifier can recompute the message hash. An approved random source inside the protected signer is part of the production boundary.</p>
          <div id="lms-sign-status" class="note" role="status" aria-live="polite"></div>
          <p id="lms-index-log" class="muted" role="status">No classroom index log has been written yet.</p>
          <div id="lms-signature" class="mono sig"></div>
          <details id="lms-signature-fields" hidden>
            <summary>Inspect the LMS signature fields</summary>
            <p><a href="https://www.rfc-editor.org/rfc/rfc8554.html#section-5.4.1">RFC 8554 §5.4.1</a> defines the order below. The offsets start at byte 0. The authentication path in Exhibit 4 contains the hashes from the last field.</p>
            <ol id="lms-signature-layout"></ol>
          </details>
          <div class="danger">
            <h3>Danger Zone</h3>
            <p>Exported state can be cloned or rolled back. Exhibit 5 makes that failure concrete: it burns the live signer&rsquo;s next leaf, then stages stale copies that reuse that same leaf.</p>
            <p id="export-scope">This export is intentionally outside <a href="https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf#page=37">NIST SP 800-208 §8.1</a>. A conforming signing module prohibits export of private keying material, including encrypted exports. The preview shows a snapshot of this classroom key. Starting key generation clears the preview.</p>
            <button id="btn-export-state" class="danger-btn" aria-describedby="export-scope" disabled>Export Secret State (Unsafe)</button>
            <textarea id="export-box" readonly placeholder="Unsafe export appears here" aria-label="Exported private state — unsafe" aria-describedby="export-scope"></textarea>
          </div>
        </section>

        <section class="panel span-2" id="exhibit-ots" aria-labelledby="h2-ots">
          <h2 id="h2-ots">Exhibit 3: Inside One OTS &mdash; the Winternitz Chain</h2>
          <p class="muted">
            Each LM-OTS leaf uses 34 one-way hash chains in this parameter set. The randomized
            digest supplies 32 depths and its checksum supplies two more. The signature carries
            one value per chain, the randomizer C and the LM-OTS type code. Hashing forward can
            extend a chain from a revealed value. If every digest depth stays the same or increases
            and at least one increases, the checksum decreases. At least one checksum chain then
            needs a shallower depth. This panel computes depths for two example inputs without making signatures
            or consuming a signing index. See <a href="https://www.rfc-editor.org/rfc/rfc8554.html#section-4.5">RFC 8554 §4.5</a>.
          </p>
          <p class="muted">The comparison hashes UTF-8 text, including line breaks represented as LF in these fields. Each comparison draws a fresh public randomizer C for A and B. Even identical message text can give different depths. Open the comparison inputs after a run to reproduce that exact result.</p>
          <div class="ots-legend mono" aria-hidden="true">
            <span class="ots-swatch known"></span> example depth A
            <span class="ots-swatch reach"></span> depths reachable by hashing forward from A
            <span class="ots-swatch locked"></span> depths shallower than A
          </div>
          <div class="controls stacked">
            <label for="ots-msg-a">Example message A</label>
            <textarea id="ots-msg-a" rows="2" aria-describedby="ots-note">firmware v2.3.1</textarea>
            <label for="ots-msg-b">Example message B</label>
            <textarea id="ots-msg-b" rows="2" aria-describedby="ots-note">firmware v2.3.2</textarea>
            <button id="btn-ots-demo">Compare chain depths</button>
          </div>
          <div id="ots-note" class="note" role="status" aria-live="polite">Generate the LMS key in Exhibit 1, then run this to see real chain depths for these messages.</div>
          <div id="ots-chains" class="ots-chains" role="group" aria-label="Winternitz depths for selected digest and checksum positions"></div>
        </section>

        <section class="panel" id="exhibit-auth" aria-labelledby="h2-ex3">
          <h2 id="h2-ex3">Exhibit 4: Authentication Path Walk</h2>
          <p class="muted">The leaf at <strong>q</strong> plus 10 sibling hashes rebuild the root <strong>T[1]</strong> &mdash; the same tree from Exhibit 1, climbed one level at a time. Each parent hash includes the tree identifier, parent node number, and interior-node domain tag before the ordered pair of child hashes.</p>
          <div id="auth-tree" class="auth-tree" aria-hidden="true"></div>
          <p id="auth-status" class="muted" role="status" aria-label="Authentication path status"></p>
          <div id="auth-steps" class="tree-climb" role="region" aria-label="Authentication path details"></div>
        </section>

        <section class="panel span-2" id="exhibit-forgery" aria-labelledby="h2-forge">
          <h2 id="h2-forge">Exhibit 5: Index Reuse &rarr; Live Forgery</h2>
          <p class="muted">
            This classroom trial uses multiple signatures from the same LM-OTS index (<strong>q</strong>).
            Its result applies to the selected sample count and the trial&rsquo;s search budget.
            A trial that finds no forgery gives no assurance that reuse is safe.
          </p>
          <p id="forge-prereq" class="note amber" role="status">Prerequisite: run Exhibit 1 first to generate the key this attack targets.</p>
          <div class="controls stacked">
            <label for="forge-reuse">Signatures emitted from one burned index after rollback (more copies &rarr; easier forgery)</label>
            <input
              id="forge-reuse"
              type="range"
              min="6"
              max="32"
              value="16"
              aria-describedby="forge-reuse-val"
            />
            <span id="forge-reuse-val" class="mono">16 leaked signatures</span>
            <label for="forge-target">Attacker's forged message (one the signer never approved)</label>
            <input id="forge-target" value="Approve a different classroom notice" />
            <button id="btn-forge" class="danger-btn">Mount the attack</button>
            <span id="forge-progress" class="mono" role="status" aria-live="polite">Idle</span>
          </div>
          <ol id="forge-steps" class="steps" aria-live="polite"></ol>
          <div id="forge-reach" class="reach" hidden>
            <p class="reach-label">How much of each hash chain the attacker can reach (averaged over all 34 positions)</p>
            <div class="reach-row">
              <span class="reach-name mono">1 signature</span>
              <div class="reach-bar"><div class="reach-fill single" id="reach-single"></div></div>
              <span class="reach-pct mono" id="reach-single-pct"></span>
            </div>
            <div class="reach-row">
              <span class="reach-name mono">after reuse</span>
              <div class="reach-bar"><div class="reach-fill many" id="reach-many"></div></div>
              <span class="reach-pct mono" id="reach-many-pct"></span>
            </div>
            <p id="reach-plain" class="reach-plain"></p>
            <div id="reach-chains" class="ots-chains compact" role="group" aria-label="Attacker reach per position after reuse"></div>
          </div>
          <div id="forge-verdict" class="verdict" role="status" aria-live="assertive"></div>
          <div id="forge-sig" class="mono sig" role="status" aria-live="polite" aria-label="Forged classroom signature preview"></div>
        </section>

        <section class="panel" id="exhibit-4" aria-labelledby="h2-ex4" tabindex="-1">
          <h2 id="h2-ex4">Exhibit 6: HSS Hierarchy</h2>
          <p class="muted">The height-5 root has 32 slots for certifying child public keys. Each height-10 child has 1,024 message-signing slots. Together they allow up to 32,768 successful message signatures. Key generation may take several minutes. This exhibit signs one request at a time per HSS key so a child-tree rollover keeps each signature with its own certificate. It holds its allocation state in browser memory. A production signer needs durable state for both levels.</p>
          <p class="muted">The root signs each child public key once. Later HSS signatures from that child carry the same saved certificate and use a fresh child leaf to sign each message. Carrying an existing certificate uses no additional root leaf. <a href="https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf#page=37">NIST SP 800-208 §8.1, note 9</a> requires signing each tree root only once and permits storing the resulting signature for reuse in the chain.</p>
          <p class="muted">Key generation consumes one root certification slot for the first child. Signing a message with that child advances its message counter. Total remaining counts the unused slots in the active child and the capacity of children the root can still certify. A failed message-signing attempt can make one reserved message slot unavailable. A failed child certification that consumes a root slot can make 1,024 message slots unavailable at once.</p>
          <p class="muted">Predict the signature size before signing. This profile uses 4 bytes for the signed-key count (1), 1,292 for the root signature, 56 for the child public key and 1,452 for the child’s message signature. The result shows the total length and a short hex preview. <a href="https://www.rfc-editor.org/rfc/rfc8554.html#section-6.2">RFC 8554 §6.2</a> defines this order.</p>
          <div class="controls stacked">
            <button id="btn-hss-keygen">Generate HSS Keypair</button>
            <span id="hss-progress" class="mono" role="status" aria-live="polite" aria-label="HSS keygen progress">Idle</span>
            <label for="hss-message">Message</label>
            <textarea id="hss-message" rows="2" aria-describedby="hss-message-format">Signed boot manifest</textarea>
            <p id="hss-message-format" class="muted">The signer uses the displayed UTF-8 text, including spaces and line breaks. Each line break is a line feed (LF).</p>
            <button id="btn-hss-sign">Sign with HSS</button>
          </div>
          <div id="hss-state" class="kv" aria-live="polite"></div>
          <div id="hss-sign-status" class="note" role="status" aria-label="HSS signature result"></div>
          <div id="hss-sig" class="mono sig"></div>
        </section>

        <section class="panel" id="exhibit-5" aria-labelledby="h2-ex5">
          <h2 id="h2-ex5">Exhibit 7: When Stateful Signatures Win</h2>
<aside id="hash-research-note" role="note">
  <h3>Hash construction and aggregate use: research note (26 October 2026)</h3>
  <p>Reliable state is necessary, but does not by itself establish security. Select the exact hash variant and parameter set; account for message length and format, aggregate signature counts across keys, and the resulting hash-block and hash-call budgets. Correct randomizers, domain separation and implementation also matter.</p>
  <p><a href="https://eprint.iacr.org/2026/2624">Guo, Cheng, Preneel and Wang, <em>Provable Security of SHA-256-Based LMS Revisited in the Ideal-Cipher Model</em></a> studies classical ideal-cipher-model bounds. <a href="https://eprint.iacr.org/2026/2635">Strenzke, <em>A Kelsey–Kohno Attack Variant against SHA-2 Message Digests in HSS/LMS and XMSS</em></a> studies attacks pooling signatures across keys, with very large data and computation and attacker-compatible message formats. Its attacks exclude SHAKE256 parameter sets; this is not a blanket security proof for SHAKE256.</p>
  <p>These are theoretical, attack-model-conditional preprints, not a practical break or evidence of standards withdrawal. Their classical analyses do not establish a quantum security bound. Quantum computers already exist. Fault tolerance keeps errors in check during a calculation. Q-Day would require enough capacity and speed to break a deployed public-key system in practice. Hash-based signatures aim to withstand that threat. They are separate from the live leaf-reuse forgery demonstrated here.</p>
</aside>
          <section class="decision" aria-labelledby="deployment-choice">
            <h3 id="deployment-choice">Choosing a post-quantum signature scheme</h3>
            <p>Can the signer reserve each one-time leaf durably and prevent its reuse after a crash or restore?</p>
            <ul class="bullets">
              <li><strong>If yes:</strong> Evaluate LMS or XMSS alongside stateless alternatives. Check the applicable policy, parameter set, signature size, and expected signing volume.</li>
              <li><strong>If no:</strong> Evaluate stateless ML-DSA or SLH-DSA under the applicable policy and implementation requirements.</li>
            </ul>
            <p><a href="https://csrc.nist.gov/pubs/sp/800/208/final">NIST SP 800-208</a>, §8.1, requires a conforming stateful signer to store the advanced leaf index in nonvolatile storage before releasing the signature or accepting another signing request.</p>
            <p><a href="https://systemslibrarian.github.io/crypto-lab-lms-ledger/#ots-size-research">LMS Ledger’s signature size note</a> explains why the December 2026 lower bound for a class of one-time signatures does not set a minimum byte count for a complete LMS, XMSS or SLH-DSA signature.</p>
          </section>
          <ul class="bullets">
            <li>Best fit: firmware, boot chains, root code-signing ceremonies, HSM-bound flows.</li>
            <li>Avoid for general web signatures and distributed unconstrained signers.</li>
            <li>Shipping examples: Cisco lists LMS-signed ROMMON on <a href="https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/sec-crypto/tws/trustworthy-systems-guide/post-quantum-cryptography.html">Catalyst C9610 with IOS XE 26.1.1a and C9350 and C9550 with IOS XE 26.2.1</a>. It also documents LMS-signed ROMMON on its <a href="https://blogs.cisco.com/networking/safeguard-your-wan-from-quantum-threats-part-2-the-cnsa-2-0-blueprint">8000 Series Secure Routers</a>.</li>
            <li>Registry entries: TCG assigns TPM_ALG_LMS and TPM_ALG_XMSS. A registry identifier alone does not establish that a particular TPM implements the algorithm.</li>
            <li>Signing policy: CNSA 2.0 approves LMS/XMSS (SP 800-208) for signing firmware and software, under &ldquo;Algorithms Allowed in Specific Applications&rdquo; — not as the only option: NSA&rsquo;s CNSA 2.0 FAQ (Ver. 2.2, October 2026) lists ML-DSA for &ldquo;digital signatures in any use case, including signing firmware and software&rdquo; and states that &ldquo;Validated ML-DSA is approved for all signing use cases&rdquo;; LMS and XMSS are what is available now, having &ldquo;been commercially available longer&rdquo;.</li>
          </ul>
          <aside id="implementation-protection-note" aria-labelledby="implementation-protection-heading">
            <h3 id="implementation-protection-heading">Protect signing and verification on exposed devices</h3>
            <p>Physical faults can undermine both signing and secure-boot verification. On a fault-exposed signer, verify freshly generated signatures before release and keep durable, atomic leaf reservation. Harden the verifier’s chain calculations and result handling as well as its final decision. Browser checks exercise ordinary software behavior. Physical fault resistance requires evidence from the deployed device.</p>
            <p><a href="https://opencryptology.org/2023/1572">Wagner et al., Faulting Winternitz One-Time Signatures</a>, sections 5–6.</p>
          </aside>
          <p class="muted">Cross-labs: crypto-lab-sphincs-ledger, crypto-lab-dilithium-seal, crypto-lab-falcon-seal, crypto-lab-hybrid-sign.</p>
        </section>
      </div>
      </main>
    <section id="challenge" class="challenge-shell" aria-label="Challenge"></section>
  `;
}

function renderLmsPublic(): void {
  const target = document.querySelector<HTMLDivElement>('#lms-pk');
  if (!target) {
    return;
  }
  if (!lmsPublicKey || !lmsPrivateKey) {
    target.innerHTML = '<p class="muted">No LMS keypair generated yet.</p>';
    return;
  }

  const rem = signaturesRemaining(lmsPrivateKey);
  const q = lmsPrivateKey.q;
  const pct = (q / LEAF_COUNT) * 100;
  const warningClass = rem === 0 ? 'critical' : rem < 103 ? 'amber' : 'ok';

  target.innerHTML = `
    <p><strong>I</strong> <span class="gloss">(tree's random ID)</span> ${shortHex(lmsPublicKey.I, 20)}</p>
    <p><strong>T[1]</strong> <span class="gloss">(Merkle root in the public key)</span> ${shortHex(lmsPublicKey.T1, 24)}</p>
    <p><strong>Public key typecodes</strong> LMS ${lmsPublicKey.typecode} · LM-OTS ${lmsPublicKey.otsTypecode}</p>
    <p><strong>q (leaf index)</strong> <span class="gloss">(next index to try)</span> ${q}</p>
    <p class="${warningClass}"><strong>Slots at or above q</strong> ${rem} / ${LEAF_COUNT}</p>
    <p><strong>Index progress</strong> ${pct.toFixed(2)}%</p>
  `;

  const meter = document.querySelector<HTMLDivElement>('#lms-meter');
  if (meter) {
    meter.setAttribute('aria-valuenow', String(q));
    meter.setAttribute('aria-valuetext', q === LEAF_COUNT ? 'Signing index exhausted' : `Next index ${q} of ${LEAF_COUNT} slots`);
    meter.innerHTML = `<div class="fill" style="width:${pct}%"></div>`;
  }
}

let leafCursor = 0;
let inspectedLeaf: number | null = null;

function renderLeafInfo(): void {
  const info = document.querySelector<HTMLDivElement>('#leaf-info');
  if (!info) return;

  if (!lmsPrivateKey || inspectedLeaf === null) {
    info.textContent = 'Click a leaf square to inspect its status.';
    return;
  }

  const used = lmsPrivateKey.usedIndexes.has(inspectedLeaf);
  const label = used ? 'USED (unsafe to reuse)' : 'available';
  const next = !used && inspectedLeaf === lmsPrivateKey.q ? ' • next signing index' : '';
  info.textContent = `Leaf ${inspectedLeaf}: ${label}${next}`;
}

function renderLeafGrid(): void {
  const grid = document.querySelector<HTMLDivElement>('#leaf-grid');
  if (!grid) {
    return;
  }
  if (!lmsPrivateKey) {
    grid.innerHTML = '';
    return;
  }

  const used = lmsPrivateKey.usedIndexes;
  const current = lmsPrivateKey.q;
  const fragments: string[] = [];
  for (let i = 0; i < LEAF_COUNT; i += 1) {
    const usedClass = used.has(i) ? 'used' : 'fresh';
    const currentClass = i === current ? 'current' : '';
    const stateLabel = used.has(i) ? 'used' : i === current ? 'next signing index' : 'available';
    fragments.push(`<button class="leaf ${usedClass} ${currentClass}" data-leaf="${i}" tabindex="${i === leafCursor ? 0 : -1}" aria-label="${i % 10}: leaf ${i}, ${stateLabel}" title="Leaf ${i}: ${stateLabel}">${i % 10}</button>`);
  }
  const restoreFocus = grid.contains(document.activeElement);
  grid.innerHTML = fragments.join('');
  if (restoreFocus) {
    grid.querySelector<HTMLButtonElement>('[tabindex="0"]')?.focus({ preventScroll: true });
  }
}

/* ── Winternitz chain visualization (Exhibit 3 + reach) ──────────────
 * Each LM-OTS position is a hash chain of length 2^w (256 steps, depths 0..255).
 * To sign, the signer walks a position DOWN to the depth the message picks and
 * reveals that value. Because hashing is one-way, whoever holds the depth-d value
 * can advance ("chain forward") to any deeper depth >= d, but can never climb back
 * to a shallower one. We draw each chain as SEGMENTS coarse cells so the shape is
 * legible; the real 0..255 depth is always printed alongside. No math is faked —
 * `depths` come straight from lmotsCoefficients(), the same function signing,
 * verification, and the forgery all use. */
const CHAIN_MAX = 1 << LMOTS_PARAMS.w; // 256 depths per position (0..255)
const CHAIN_SEGMENTS = 20; // coarse cells drawn per chain; depth value shown exactly

function depthToCell(depth: number): number {
  return Math.min(CHAIN_SEGMENTS - 1, Math.round((depth / (CHAIN_MAX - 1)) * (CHAIN_SEGMENTS - 1)));
}

/**
 * Build one chain row. `knownDepth` is where the attacker/signer holds a value.
 * Cells shallower than that are one-way "locked"; the known cell is highlighted;
 * cells deeper are "reach" (chainable forward). If `needDepth` is given, mark the
 * depth a chosen message requires and whether it is reachable (>= knownDepth).
 */
function chainRowHtml(
  posLabel: string,
  knownDepth: number,
  needDepth?: number,
): string {
  const knownCell = depthToCell(knownDepth);
  const needCell = needDepth === undefined ? -1 : depthToCell(needDepth);
  const cells: string[] = [];
  for (let c = 0; c < CHAIN_SEGMENTS; c += 1) {
    let cls = 'chain-cell ';
    if (c < knownCell) cls += 'locked';
    else if (c === knownCell) cls += 'known';
    else cls += 'reach';
    if (c === needCell) cls += ' need';
    cells.push(`<span class="${cls}" aria-hidden="true"></span>`);
  }
  let tail = `<span class="chain-depth mono">d=${knownDepth}</span>`;
  if (needDepth !== undefined) {
    const reachable = needDepth >= knownDepth;
    tail += reachable
      ? `<span class="chain-verdict reachable mono">need d=${needDepth} &check; reachable</span>`
      : `<span class="chain-verdict blocked mono">need d=${needDepth} &cross; SHALLOWER &mdash; locked</span>`;
  }
  return `<div class="chain-row"><span class="chain-pos mono">${posLabel}</span><span class="chain-track">${cells.join('')}</span>${tail}</div>`;
}

const OTS_DEMO_INDEX = 0; // Only used as input to the depth calculation.
let otsComparisonRevision = 0;
let otsComparing = false;

function retireOtsComparison(): void {
  otsComparisonRevision += 1;
  const note = document.querySelector<HTMLElement>('#ots-note');
  const chains = document.querySelector<HTMLElement>('#ots-chains');
  if (note) {
    note.textContent = otsComparing && !lmsKeyGenerating
      ? 'The earlier comparison is finishing. Its results will stay hidden.'
      : 'Compare the current messages to see their chain depths.';
    note.className = 'note';
  }
  chains?.replaceChildren();
}

async function handleOtsDemo(): Promise<void> {
  const note = document.querySelector<HTMLDivElement>('#ots-note');
  const chains = document.querySelector<HTMLDivElement>('#ots-chains');
  const inputA = document.querySelector<HTMLTextAreaElement>('#ots-msg-a');
  const inputB = document.querySelector<HTMLTextAreaElement>('#ots-msg-b');
  if (!note || !chains || !inputA || !inputB || lmsKeyGenerating || otsComparing) return;

  if (!lmsPrivateKey) {
    note.textContent = 'Generate the LMS keypair in Exhibit 1 first. The comparison uses its public identifier.';
    note.className = 'note amber';
    return;
  }

  retireOtsComparison();
  const revision = otsComparisonRevision;
  const messageA = textEncoder.encode(inputA.value);
  const messageB = textEncoder.encode(inputB.value);
  otsComparing = true;
  updatePrerequisiteGates();
  note.textContent = 'Comparing the displayed messages.';
  try {
    const I = lmsPrivateKey.I;
    const q = OTS_DEMO_INDEX;
    // Real LM-OTS: fresh randomizer C per message, real depths from the shared coefficient function.
    const Ca = randomBytes(LMOTS_PARAMS.n);
    const Cb = randomBytes(LMOTS_PARAMS.n);
    const depthsA = await lmotsCoefficients(I, q, Ca, messageA);
    const depthsB = await lmotsCoefficients(I, q, Cb, messageB);
    if (revision !== otsComparisonRevision) return;

    const shown = 8; // draw the first 8 of 34 positions; the rest behave identically
    const rows: string[] = [];
    let blocked = 0;
    for (let i = 0; i < LMOTS_PARAMS.p; i += 1) {
      if (depthsB[i] < depthsA[i]) blocked += 1;
    }
    for (let i = 0; i < shown; i += 1) {
      rows.push(chainRowHtml(`pos ${i}`, depthsA[i], depthsB[i]));
    }
    for (const i of [LMOTS_PARAMS.p - 2, LMOTS_PARAMS.p - 1]) {
      rows.push(chainRowHtml(`checksum ${i - (LMOTS_PARAMS.p - 2) + 1}`, depthsA[i], depthsB[i]));
    }
    const digestA = Uint8Array.from(depthsA.slice(0, LMOTS_PARAMS.n));
    const digestB = Uint8Array.from(depthsB.slice(0, LMOTS_PARAMS.n));
    const checksumA = Uint8Array.from(depthsA.slice(LMOTS_PARAMS.n));
    const checksumB = Uint8Array.from(depthsB.slice(LMOTS_PARAMS.n));
    chains.innerHTML =
      `<p class="chain-caption mono">Green marks the depth for A. Blue marks the depth for B. A shallower blue marker means hashing forward from the green marker cannot reach that depth.</p>` +
      rows.join('') +
      `<p class="chain-caption mono">Showing digest positions 0&ndash;${shown - 1} and both checksum positions.</p>
      <details class="auth-hashes">
        <summary>Read exact inputs and depths for this comparison</summary>
        <p>Read the hex as bytes. For each message, compute SHA-256 of I, q, the message domain tag, C and the UTF-8 message bytes in that order. The 32 digest bytes are the first 32 depths. Sum 255 minus each digest byte and encode the sum as two big-endian bytes for the two checksum depths.</p>
        <dl>
          <dt>Tree identifier I</dt><dd><code id="ots-identifier">${bytesToHex(I)}</code></dd>
          <dt>Comparison index q</dt><dd><code id="ots-index">${bytesToHex(u32(q))}</code></dd>
          <dt>Message domain tag</dt><dd><code id="ots-domain">8181</code></dd>
          <dt>Randomizer C for A</dt><dd><code id="ots-randomizer-a">${bytesToHex(Ca)}</code></dd>
          <dt>Digest for A</dt><dd><code id="ots-digest-a">${bytesToHex(digestA)}</code></dd>
          <dt>Checksum for A</dt><dd><code id="ots-checksum-a">${bytesToHex(checksumA)}</code></dd>
          <dt>Randomizer C for B</dt><dd><code id="ots-randomizer-b">${bytesToHex(Cb)}</code></dd>
          <dt>Digest for B</dt><dd><code id="ots-digest-b">${bytesToHex(digestB)}</code></dd>
          <dt>Checksum for B</dt><dd><code id="ots-checksum-b">${bytesToHex(checksumB)}</code></dd>
        </dl>
      </details>`;
    note.textContent = `For these randomized inputs, B requires a shallower depth at ${blocked} of ${LMOTS_PARAMS.p} positions. This comparison illustrates the checksum’s role in the chain-forward model. It checks depths only and gives no assurance about implementation faults.`;
    note.className = 'note';
  } catch (err) {
    if (revision !== otsComparisonRevision) return;
    note.textContent = err instanceof Error ? err.message : 'Chain demo failed.';
    note.className = 'note critical';
  } finally {
    otsComparing = false;
    if (revision !== otsComparisonRevision && !lmsKeyGenerating) {
      note.textContent = 'Compare the current messages to see their chain depths.';
    }
    updatePrerequisiteGates();
  }
}

/**
 * Draw a real 3-level slice of the Merkle tree around the signed leaf q: the leaf
 * grid from Exhibit 1 and this root-check are the SAME structure, so learners see
 * the connection. Node hashes are read from the genuine treeNodes — the lit path
 * is the actual authentication path, and the slice's top node is a real ancestor
 * of the root T[1]. */
const AUTH_SLICE_LEVELS = 3; // show leaf level + 3 parent levels (8 leaves)

function renderAuthTree(): void {
  const el = document.querySelector<HTMLDivElement>('#auth-tree');
  if (!el) return;
  if (!lmsPrivateKey || lastLmsQ === null) {
    el.innerHTML = '';
    return;
  }
  const h = lmsPrivateKey.h;
  const q = lastLmsQ;
  const nodes = lmsPrivateKey.treeNodes;

  // Path node numbers from the leaf up to the slice top.
  const leafNode = (1 << h) + q;
  const pathNodes: number[] = [];
  let n = leafNode;
  for (let l = 0; l <= AUTH_SLICE_LEVELS; l += 1) {
    pathNodes.push(n);
    n = Math.floor(n / 2);
  }
  const sliceTop = pathNodes[AUTH_SLICE_LEVELS];
  const sliceTopFirstLeaf = sliceTop << AUTH_SLICE_LEVELS; // leftmost leaf under the slice top

  const short = (node: number): string => {
    const val = nodes[node];
    return val ? bytesToHex(val).slice(0, 6) : '······';
  };

  const rows: string[] = [];
  // Top (slice root) down to the leaf level so it reads like a tree.
  for (let level = AUTH_SLICE_LEVELS; level >= 0; level -= 1) {
    const count = 1 << (AUTH_SLICE_LEVELS - level);
    const firstNode = sliceTopFirstLeaf >> level;
    const onPath = pathNodes[level];
    const sibling = onPath ^ 1;
    const cells: string[] = [];
    for (let k = 0; k < count; k += 1) {
      const node = firstNode + k;
      let cls = 'atn';
      let role = '';
      if (node === onPath) {
        cls += level === 0 ? ' atn-leaf' : ' atn-path';
        role = level === 0 ? 'signed leaf q=' + q : 'verification path position';
      } else if (node === sibling) {
        cls += ' atn-sib';
        role = 'sibling from signature';
      }
      const label = role ? ` title="${role}"` : '';
      cells.push(`<span class="${cls}"${label}>${short(node)}</span>`);
    }
    const levelName =
      level === AUTH_SLICE_LEVELS
        ? '&uarr; to T[1]'
        : level === 0
          ? 'leaves'
          : `L${level}`;
    rows.push(`<div class="atn-row"><span class="atn-lname mono">${levelName}</span><div class="atn-cells">${cells.join('')}</div></div>`);
  }
  el.innerHTML =
    `<p class="atn-caption mono">A 3-level slice showing stored hashes from the tree in Exhibit 1. Green marks the signed leaf q=${q}, gold marks siblings supplied in its signature, and blue marks parent positions on the verification path.</p>` +
    rows.join('') +
    `<p class="atn-caption mono">Above this slice, ${h - AUTH_SLICE_LEVELS} more levels finish the climb to T[1].</p>`;
}

function renderAuthPathDetails(): void {
  const steps = document.querySelector<HTMLDivElement>('#auth-steps');
  const status = document.querySelector<HTMLElement>('#auth-status');
  if (!steps || !status) {
    return;
  }

  renderAuthTree();

  if (!lastLmsSignature || lastLmsQ === null || !lmsPrivateKey || !lmsPublicKey) {
    if (status.textContent && status.textContent !== 'Previous authentication path cleared.') {
      status.textContent = 'Previous authentication path cleared.';
    }
    steps.innerHTML = '<p class="muted">Sign a message in Exhibit 2 to watch its authentication path rebuild the root.</p>';
    return;
  }

  const auth: string[] = [];
  let offset = 4 + LMOTS_PARAMS.signatureBytes + 4;
  for (let i = 0; i < LMS_PARAMS.h; i += 1) {
    auth.push(bytesToHex(lastLmsSignature.slice(offset, offset + LMS_PARAMS.m)));
    offset += LMS_PARAMS.m;
  }

  const h = LMS_PARAMS.h;
  const leafNode = (1 << h) + lastLmsQ;
  let node = leafNode;
  const siblingHashes: string[] = [];
  const rows: string[] = [
    `<div class="climb-start mono">Start: leaf q=${lastLmsQ} &rarr; hash the LM-OTS public key candidate with the tree identifier, node number ${node}, and leaf domain tag.</div>`,
  ];

  for (let level = 0; level < h; level += 1) {
    const isRight = (node & 1) === 1;
    const sib = `${auth[level].slice(0, 16)}&hellip;`;
    // `title`, not `aria-label`: this span has no role, and an accessible name
    // on a generic role is discarded by browsers — axe files it under
    // `aria-prohibited-attr`, so it reached no assistive tech at all. `title`
    // still delivers the tooltip, and it is exactly what the sibling box beside
    // it already uses.
    const cur = `<span class="climb-node cur">node ${node}</span>`;
    const sibBox = `<span class="climb-node sib" title="authentication path sibling">sib ${node ^ 1} · ${sib}</span>`;
    const pair = isRight ? `${sibBox}${cur}` : `${cur}${sibBox}`;
    siblingHashes.push(`<li>Node ${node ^ 1} <code>${auth[level]}</code></li>`);
    rows.push(
      `<div class="climb-row"><span class="climb-level mono">L${level + 1}</span><span class="climb-pair">${pair}</span><span class="climb-arrow">Hash left to right &rarr; parent ${Math.floor(node / 2)}</span></div>`,
    );
    node = Math.floor(node / 2);
  }

  rows.push(
    '<div class="climb-root mono">The verifier matched the computed root to <strong>T[1]</strong> from this LMS public key. A mismatch rejects the signature.</div>',
  );
  const showHashes = steps.querySelector<HTMLDetailsElement>('details.auth-hashes')?.open;
  rows.push(`<details class="auth-hashes"${showHashes ? ' open' : ''}>
    <summary>Read full authentication path hashes</summary>
    <p>Use these public values to check the climb from the stored leaf hash to the public root. Full signature verification also checks the message and the LM-OTS signature to compute the starting leaf hash.</p>
    <dl>
      <dt>Tree identifier I</dt><dd><code id="auth-identifier">${bytesToHex(lmsPublicKey.I)}</code></dd>
      <dt>Stored leaf hash at node ${leafNode}</dt><dd><code id="auth-leaf-hash">${bytesToHex(lmsPrivateKey.treeNodes[leafNode])}</code></dd>
      <dt>Public root T[1]</dt><dd><code id="auth-root-hash">${bytesToHex(lmsPublicKey.T1)}</code></dd>
    </dl>
    <p>Sibling hashes from the signature, in order from the leaf upward</p>
    <ol id="auth-sibling-hashes">${siblingHashes.join('')}</ol>
  </details>`);
  steps.innerHTML = rows.join('');
  const announcement = `Verified authentication path for q=${lastLmsQ}. ${h} sibling hashes rebuild the public root.`;
  if (status.textContent !== announcement) status.textContent = announcement;
}

/** Gate exhibits that depend on Exhibit 1's key: disable and explain until keygen runs. */
function updatePrerequisiteGates(): void {
  const ready = !!lmsPrivateKey;
  const forgeBtn = document.querySelector<HTMLButtonElement>('#btn-forge');
  const otsBtn = document.querySelector<HTMLButtonElement>('#btn-ots-demo');
  const prereq = document.querySelector<HTMLParagraphElement>('#forge-prereq');
  if (forgeBtn) {
    forgeBtn.disabled = !ready || lmsKeyGenerating || forgeRunning;
    forgeBtn.title = ready ? '' : 'Run Exhibit 1 (Generate LMS Keypair) first';
  }
  if (otsBtn) {
    otsBtn.disabled = !ready || lmsKeyGenerating;
    if (otsComparing) otsBtn.setAttribute('aria-disabled', 'true');
    else otsBtn.removeAttribute('aria-disabled');
  }
  if (prereq) {
    prereq.hidden = ready;
  }
}

function updateAllLmsViews(): void {
  renderLmsPublic();
  renderLeafGrid();
  renderLeafInfo();
  renderAuthPathDetails();
  updatePrerequisiteGates();
}

function retireLmsEvidence(): void {
  lmsEvidenceRevision += 1;
  lastLmsSignature = null;
  lastLmsQ = null;
  const status = document.querySelector<HTMLElement>('#lms-sign-status');
  if (status) {
    status.textContent = '';
    status.className = 'note';
  }
  const result = document.querySelector<HTMLElement>('#lms-signature');
  if (result) result.textContent = '';
  renderLmsSignatureLayout(null);
  renderAuthPathDetails();
}

function updateLmsSigningControls(): void {
  for (const button of document.querySelectorAll<HTMLButtonElement>('#btn-lms-keygen, #btn-lms-sign, #btn-lms-sign-again')) {
    if (lmsKeyGenerating || lmsSigning) button.setAttribute('aria-disabled', 'true');
    else button.removeAttribute('aria-disabled');
  }
}

async function handleLmsKeygen(): Promise<void> {
  if (lmsKeyGenerating || lmsSigning) return;
  const progress = document.querySelector<HTMLSpanElement>('#lms-progress');
  const exportButton = document.querySelector<HTMLButtonElement>('#btn-export-state');
  const exportPreview = document.querySelector<HTMLTextAreaElement>('#export-box');
  lmsKeyGenerating = true;
  updateLmsSigningControls();
  retireForgeEvidence();
  updatePrerequisiteGates();
  retireLmsEvidence();
  retireOtsComparison();
  if (exportButton) exportButton.disabled = true;
  if (exportPreview) exportPreview.value = '';
  if (progress) {
    progress.textContent = 'Generating 1,024 leaves. This may take several minutes.';
  }

  try {
    const result = await lmsKeygen((computed, total) => {
      if (progress && (computed === 1 || computed % 64 === 0 || computed === total)) {
        progress.textContent = computed === total
          ? `All ${total.toLocaleString()} leaves ready. Computing the Merkle root.`
          : `Generated ${computed} of ${total.toLocaleString()} leaves.`;
      }
    });

    retireLmsEvidence();
    lmsPrivateKey = result.privateKey;
    lmsPublicKey = result.publicKey;
    lmsStorageKey = keyId(result.publicKey);
    leafCursor = 0;
    inspectedLeaf = null;

    const stored = readStoredUsedIndexes();
    lmsPrivateKey.usedIndexes = stored;
    if (stored.size > 0) {
      lmsPrivateKey.q = Math.max(...stored) + 1;
    }

    persistUsedIndexes();
    if (progress) {
      progress.textContent = 'Ready';
    }
    updateAllLmsViews();
  } catch (err) {
    retireLmsEvidence();
    if (progress) {
      progress.textContent = lmsPrivateKey
        ? 'Key generation failed. Previous LMS keypair is still active.'
        : 'Key generation failed. No LMS keypair is available.';
    }
    console.error(err);
  } finally {
    lmsKeyGenerating = false;
    updateLmsSigningControls();
    updatePrerequisiteGates();
    if (exportButton) exportButton.disabled = !lmsPrivateKey;
  }
}

async function handleLmsSign(): Promise<void> {
  if (lmsSigning) return;
  const status = document.querySelector<HTMLDivElement>('#lms-sign-status');
  const sigBox = document.querySelector<HTMLDivElement>('#lms-signature');
  const input = document.querySelector<HTMLTextAreaElement>('#lms-message');
  if (!status || !sigBox || !input) {
    return;
  }

  retireLmsEvidence();
  if (lmsKeyGenerating) {
    status.textContent = 'Wait for the new LMS keypair.';
    return;
  }
  const revision = lmsEvidenceRevision;
  if (!lmsPrivateKey || !lmsPublicKey) {
    status.textContent = 'Generate LMS keypair first.';
    return;
  }

  if (signaturesRemaining(lmsPrivateKey) === 0) {
    status.textContent = 'ERROR: No unused signing slots remain. Generate a new keypair.';
    status.className = 'note critical';
    return;
  }

  const privateKey = lmsPrivateKey;
  const publicKey = lmsPublicKey;
  const q = privateKey.q;
  const localUsed = readStoredUsedIndexes();
  if (localUsed.has(q)) {
    status.textContent = `ERROR: Index ${q} is already marked used in localStorage. Refusing to sign.`;
    status.className = 'note critical';
    return;
  }

  const startingSlots = signaturesRemaining(privateKey);
  function slotUpdate(): { remaining: number; tally: string } {
    const remaining = signaturesRemaining(privateKey);
    const unavailable = startingSlots - remaining;
    const tally = unavailable === 1
      ? '1 message slot became unavailable.'
      : `${unavailable} message slots became unavailable.`;
    return { remaining, tally };
  }

  const request = { messageEdited: false };
  lmsSigning = request;
  updateLmsSigningControls();
  status.textContent = 'Signing the displayed message.';
  try {
    const msgBytes = textEncoder.encode(input.value);
    const { signature, qUsed, remainingSignatures } = await lmsSign(msgBytes, privateKey);
    const ok = await lmsVerify(msgBytes, signature, publicKey);
    if (revision !== lmsEvidenceRevision) return;
    if (!ok) {
      status.textContent = 'Verification failed. No signature is shown. This leaf is still consumed.';
      status.className = 'note critical';
      return;
    }
    lastLmsSignature = signature;
    lastLmsQ = qUsed;
    sigBox.textContent = signaturePreview(signature);
    renderLmsSignatureLayout(signature);
    status.textContent = `Signed with q=${qUsed}. Verify=valid. Remaining=${remainingSignatures}.`;
    status.className = 'note ok';
  } catch {
    if (revision !== lmsEvidenceRevision) return;
    const { remaining, tally } = slotUpdate();
    const next = remaining > 0
      ? 'Sign again with the next available slot.'
      : 'Generate a new LMS keypair.';
    status.textContent = `Signing stopped. No signature is shown. ${tally} ${next}`;
    status.className = 'note critical';
  } finally {
    lmsSigning = null;
    updateLmsSigningControls();
    if (lmsPrivateKey === privateKey) {
      persistUsedIndexes();
      updateAllLmsViews();
      if (request.messageEdited && !lmsKeyGenerating) {
        const { remaining, tally } = slotUpdate();
        const next = remaining > 0
          ? 'Sign again to check the edited message.'
          : 'Generate a new LMS keypair.';
        status.textContent = `The earlier request finished. ${tally} ${next}`;
      }
    }
  }
}

function handleLeafClick(event: Event): void {
  const leaf = (event.target as Element).closest<HTMLButtonElement>('button.leaf');
  if (!leaf) return;
  inspectedLeaf = Number(leaf.dataset.leaf);
  renderLeafInfo();
}

function handleLeafFocus(event: FocusEvent): void {
  const leaf = (event.target as Element).closest<HTMLButtonElement>('button.leaf');
  if (!leaf || leaf.tabIndex === 0) return;
  leaf.parentElement?.querySelector<HTMLButtonElement>('[tabindex="0"]')?.setAttribute('tabindex', '-1');
  leafCursor = Number(leaf.dataset.leaf);
  leaf.tabIndex = 0;
}

function handleLeafKeyDown(event: KeyboardEvent): void {
  const leaf = (event.target as Element).closest<HTMLButtonElement>('button.leaf');
  if (!leaf || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  let index = Number(leaf.dataset.leaf);
  switch (event.key) {
    case 'ArrowLeft': index = Math.max(0, index - 1); break;
    case 'ArrowRight': index = Math.min(LEAF_COUNT - 1, index + 1); break;
    case 'Home': index = 0; break;
    case 'End': index = LEAF_COUNT - 1; break;
    default: return;
  }
  event.preventDefault();
  leaf.parentElement?.querySelector<HTMLButtonElement>(`[data-leaf="${index}"]`)?.focus();
}

function handleUnsafeQOverride(): void {
  const input = document.querySelector<HTMLInputElement>('#q-override');
  const status = document.querySelector<HTMLDivElement>('#lms-sign-status');
  if (!input || !status || !lmsPrivateKey) {
    return;
  }
  const q = parseLeafIndex(input.value, lmsPrivateKey.maxQ);
  if (q === null) {
    input.setAttribute('aria-invalid', 'true');
    status.textContent = `ERROR: q must be a whole leaf index from 0 to ${lmsPrivateKey.maxQ - 1}. State was not changed.`;
    status.className = 'note critical';
    return;
  }
  input.removeAttribute('aria-invalid');
  lmsPrivateKey.q = q;
  updateAllLmsViews();
  status.textContent = `q manually set to ${lmsPrivateKey.q}. This simulates state corruption risk.`;
  status.className = 'note amber';
}

function handleExportDanger(): void {
  const box = document.querySelector<HTMLTextAreaElement>('#export-box');
  if (lmsKeyGenerating || !box || !lmsPrivateKey || !lmsPublicKey) {
    return;
  }

  const exported = {
    warning: 'Re-importing this state in another signer can cause index reuse and key compromise.',
    private: {
      I: bytesToHex(lmsPrivateKey.I),
      seed: bytesToHex(lmsPrivateKey.seed),
      q: lmsPrivateKey.q,
      usedIndexes: [...lmsPrivateKey.usedIndexes].sort((a, b) => a - b),
    },
    public: {
      I: bytesToHex(lmsPublicKey.I),
      T1: bytesToHex(lmsPublicKey.T1),
      typecode: lmsPublicKey.typecode,
      otsTypecode: lmsPublicKey.otsTypecode,
    },
  };

  box.value = JSON.stringify(exported, null, 2);
}

/** Mean fraction (0-100) of each OTS chain an attacker can reach given these depths. */
function meanReachPercent(depths: number[]): number {
  const maxDepth = 256;
  const total = depths.reduce((sum, d) => sum + (maxDepth - d) / maxDepth, 0);
  return (total / depths.length) * 100;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function appendForgeStep(text: string, tone: 'normal' | 'alarm' = 'normal'): void {
  const steps = document.querySelector<HTMLOListElement>('#forge-steps');
  if (!steps) return;
  const li = document.createElement('li');
  li.innerHTML = text;
  if (tone === 'alarm') li.className = 'critical';
  steps.appendChild(li);
}

function retireForgeEvidence(): void {
  forgeEvidenceRevision += 1;
  document.querySelector('#forge-steps')?.replaceChildren();
  document.querySelector('#forge-sig')?.replaceChildren();
  const verdict = document.querySelector('#forge-verdict');
  if (verdict) {
    verdict.textContent = '';
    verdict.className = 'verdict';
  }
  const reach = document.querySelector<HTMLElement>('#forge-reach');
  if (reach) reach.hidden = true;
  const progress = document.querySelector('#forge-progress');
  if (progress) progress.textContent = forgeRunning ? 'Settings changed. Previous trial evidence cleared.' : 'Idle';
}

async function handleForge(): Promise<void> {
  const btn = document.querySelector<HTMLButtonElement>('#btn-forge');
  const progress = document.querySelector<HTMLSpanElement>('#forge-progress');
  const verdict = document.querySelector<HTMLDivElement>('#forge-verdict');
  const sigBox = document.querySelector<HTMLDivElement>('#forge-sig');
  const reuseInput = document.querySelector<HTMLInputElement>('#forge-reuse');
  const targetInput = document.querySelector<HTMLInputElement>('#forge-target');
  const reach = document.querySelector<HTMLDivElement>('#forge-reach');
  if (forgeRunning || lmsKeyGenerating || !verdict || !sigBox || !reuseInput || !targetInput) {
    return;
  }

  retireForgeEvidence();

  if (!lmsPrivateKey || !lmsPublicKey) {
    verdict.textContent = 'Generate an LMS keypair in Exhibit 1 first.';
    verdict.className = 'verdict warnish';
    return;
  }

  const reuseCount = Number.parseInt(reuseInput.value, 10);
  const target = targetInput.value;
  const targetMessage = textEncoder.encode(target);
  const revision = forgeEvidenceRevision;
  forgeRunning = true;

  setButtonBusy(btn, true, 'Attacking...');
  if (progress) progress.textContent = 'Staging the leak...';

  try {
    const I = lmsPrivateKey.I;
    if (signaturesRemaining(lmsPrivateKey) === 0) {
      throw new Error('The LMS key is exhausted; generate a new key before staging rollback.');
    }
    const q = lmsPrivateKey.q;
    const authPath = concatBytes(...computeAuthPath(lmsPrivateKey.treeNodes, q, lmsPrivateKey.h));
    const seed = lmsPrivateKey.seed;

    // Burn the actual live next index before modeling stale exported copies.
    // This ties the staged incident to the meter and leaf grid.
    lmsPrivateKey.usedIndexes.add(q);
    lmsPrivateKey.q += 1;
    persistUsedIndexes();
    updateAllLmsViews();

    // Stage 1 — the signer's mistake: many messages signed at one index.
    const messages = Array.from({ length: reuseCount }, (_, i) =>
      textEncoder.encode(`firmware build #${i} (signed honestly)`),
    );
    const leaked = await stageReusedSignatures(
      {
        I,
        q,
        lmsTypecode: lmsPrivateKey.typecode,
        authPath,
        signOts: (m) => lmotsSign(m, { I, q, seed }),
      },
      messages,
    );
    if (revision !== forgeEvidenceRevision) return;
    appendForgeStep(
      `The live signer burned <strong>q=${q}</strong>; restored copies then emitted <strong>${reuseCount}</strong> signatures from that same index. Leaf ${q} is now marked used in Exhibit 1.`,
    );

    // Stage 2 — distill what the leak exposes.
    if (progress) progress.textContent = 'Analyzing leaked signatures...';
    const knowledge = await gatherKnowledge(I, leaked);
    if (revision !== forgeEvidenceRevision) return;
    const singleDepths = knowledge.perSignatureDepths[0];
    const reachSingle = meanReachPercent(singleDepths);
    const reachMany = meanReachPercent(knowledge.minDepth);
    // Exact threshold statistic over the measured depth vectors. This does not
    // claim how many positions a sampled message actually reaches.
    const MEDIAN = Math.floor((CHAIN_MAX - 1) / 2);
    const hitSingle = countPositionsReachableAtDepth(singleDepths, MEDIAN);
    const hitMany = countPositionsReachableAtDepth(knowledge.minDepth, MEDIAN);
    if (reach) {
      reach.hidden = false;
      const singleFill = document.querySelector<HTMLDivElement>('#reach-single');
      const manyFill = document.querySelector<HTMLDivElement>('#reach-many');
      const singlePct = document.querySelector<HTMLSpanElement>('#reach-single-pct');
      const manyPct = document.querySelector<HTMLSpanElement>('#reach-many-pct');
      if (singleFill) singleFill.style.width = `${reachSingle.toFixed(1)}%`;
      if (manyFill) manyFill.style.width = `${reachMany.toFixed(1)}%`;
      if (singlePct) singlePct.textContent = `${reachSingle.toFixed(1)}%`;
      if (manyPct) manyPct.textContent = `${reachMany.toFixed(1)}%`;
      const plain = document.querySelector<HTMLParagraphElement>('#reach-plain');
      if (plain) {
        plain.innerHTML = `Positions whose known value is at or before midpoint depth ${MEDIAN}: <strong>${hitSingle} &rarr; ${hitMany} of ${LMOTS_PARAMS.p}</strong>. This is a threshold summary of the measured chain depths, not a sampled message. Each reuse only ever <em>lowers</em> a position's known depth (green marker slides left), never raises it &mdash; so the reachable segment can only grow.`;
      }
      // Chain sparkline: draw the first positions' known depth after reuse so the
      // learner sees individual positions, not just an average.
      const reachChains = document.querySelector<HTMLDivElement>('#reach-chains');
      if (reachChains) {
        const shown = 8;
        const rows: string[] = [];
        for (let i = 0; i < shown; i += 1) {
          rows.push(chainRowHtml(`pos ${i}`, knowledge.minDepth[i]));
        }
        reachChains.innerHTML =
          `<p class="chain-caption mono">Known depth per position after ${reuseCount} reuses (green marker = attacker's lowest revealed depth; everything to its right is reachable). Positions 0&ndash;${shown - 1} of ${LMOTS_PARAMS.p}.</p>` +
          rows.join('');
      }
    }
    appendForgeStep(
      `Reuse widened the attacker's reachable range from <strong>${reachSingle.toFixed(1)}%</strong> (one signature) to <strong>${reachMany.toFixed(1)}%</strong> per position. At midpoint depth ${MEDIAN}, the number of positions already reachable rose from <strong>${hitSingle}</strong> to <strong>${hitMany}</strong> of ${LMOTS_PARAMS.p}.`,
    );

    // Stage 3 — grind a randomizer until the chosen message lands within reach.
    if (progress) progress.textContent = 'Forging...';
    const result = await forgeSignature(I, knowledge, targetMessage, lmsPrivateKey.typecode, {
      onProgress: (attempts) => {
        if (progress && revision === forgeEvidenceRevision) progress.textContent = `Forging... ${attempts} attempts`;
      },
    });

    if (revision !== forgeEvidenceRevision) return;
    if (!result) {
      verdict.textContent = 'No forgery found within this trial’s search budget. Reuse is still unsafe.';
      verdict.className = 'verdict warnish';
      if (progress) progress.textContent = 'No forgery found';
      return;
    }
    appendForgeStep(
      `Forged "<strong>${escapeHtml(target)}</strong>" in <strong>${result.attempts}</strong> randomizer attempt(s) &mdash; using only public data.`,
    );

    // Stage 4 — the genuine public key judges the forgery.
    const accepted = await lmsVerify(targetMessage, result.signature, lmsPublicKey);
    if (revision !== forgeEvidenceRevision) return;
    if (accepted) {
      verdict.innerHTML =
        '&#10003; FORGED SIGNATURE ACCEPTED by the classroom LMS public key in this configured trial.';
      verdict.className = 'verdict bad';
      appendForgeStep('The real public key verified an attacker-chosen message. Trust is gone.', 'alarm');
    } else {
      verdict.textContent = 'Unexpected: forged signature did not verify.';
      verdict.className = 'verdict warnish';
    }
    sigBox.textContent = signaturePreview(result.signature);
    if (progress) progress.textContent = 'Done';
  } catch (err) {
    if (revision !== forgeEvidenceRevision) return;
    verdict.textContent = err instanceof Error ? err.message : 'Unknown forgery error.';
    verdict.className = 'verdict warnish';
    if (progress) progress.textContent = 'Error - see console';
    console.error(err);
  } finally {
    forgeRunning = false;
    if (progress && revision !== forgeEvidenceRevision) progress.textContent = 'Idle';
    setButtonBusy(btn, false);
    updatePrerequisiteGates();
  }
}

function renderHssState(): void {
  const state = document.querySelector<HTMLDivElement>('#hss-state');
  if (!state) {
    return;
  }
  if (hssKeyGenerating) {
    state.textContent = 'Generating HSS keypair. Counters will appear when it is ready.';
    return;
  }
  if (!hssPrivateKey) {
    state.innerHTML = '<p class="muted">No HSS keypair generated yet.</p>';
    return;
  }

  const total = hssPrivateKey.leafTreeCount * hssPrivateKey.activeLeafLMSKey.maxQ;
  const remaining = hssSignaturesRemaining(hssPrivateKey);

  state.innerHTML = `
    <p><strong>Root certification slots consumed</strong> ${hssPrivateKey.rootLMSKey.q} / ${hssPrivateKey.rootLMSKey.maxQ}</p>
    <p><strong>Active child tree index</strong> ${hssPrivateKey.levelUsed}</p>
    <p><strong>Active child message slots consumed</strong> ${hssPrivateKey.activeLeafLMSKey.q} / ${hssPrivateKey.activeLeafLMSKey.maxQ}</p>
    <p><strong>Message slots unavailable</strong> ${total - remaining}</p>
    <p class="${remaining < 3000 ? 'amber' : 'ok'}"><strong>Total remaining</strong> ${remaining}</p>
  `;
}

function retireHssEvidence(): void {
  hssEvidenceRevision += 1;
  const status = document.querySelector<HTMLDivElement>('#hss-sign-status');
  const result = document.querySelector<HTMLDivElement>('#hss-sig');
  if (status) status.textContent = '';
  if (result) result.textContent = '';
}

function renderLmsSignatureLayout(signature: Uint8Array | null): void {
  const details = document.querySelector<HTMLDetailsElement>('#lms-signature-fields');
  const layout = document.querySelector<HTMLOListElement>('#lms-signature-layout');
  if (!details || !layout) return;

  layout.replaceChildren();
  details.hidden = signature === null;
  if (!signature) {
    details.open = false;
    return;
  }

  const typeOffset = 4 + LMOTS_PARAMS.signatureBytes;
  const pathOffset = typeOffset + 4;
  const bytes = new DataView(signature.buffer, signature.byteOffset, signature.byteLength);
  const fields = [
    `Leaf index q: ${bytes.getUint32(0)} (bytes 0–3, 4 bytes)`,
    `LM-OTS signature, typecode ${bytes.getUint32(4)} (bytes 4–${typeOffset - 1}, ${LMOTS_PARAMS.signatureBytes} bytes)`,
    `LMS typecode: ${bytes.getUint32(typeOffset)} (bytes ${typeOffset}–${pathOffset - 1}, 4 bytes)`,
    `Authentication path (bytes ${pathOffset}–${signature.length - 1}, ${signature.length - pathOffset} bytes)`,
  ];
  for (const field of fields) {
    const item = document.createElement('li');
    item.textContent = field;
    layout.append(item);
  }
}

function signaturePreview(signature: Uint8Array): string {
  const preview = signature.subarray(0, 110);
  return `${signature.length} bytes total\nFirst ${preview.length} bytes in hex: ${bytesToHex(preview)}`;
}

async function handleHssKeygen(): Promise<void> {
  if (hssKeyGenerating || hssSigning) return;
  const btn = document.querySelector<HTMLButtonElement>('#btn-hss-keygen');
  const progress = document.querySelector<HTMLSpanElement>('#hss-progress');
  hssKeyGenerating = true;
  retireHssEvidence();
  renderHssState();
  btn?.setAttribute('aria-disabled', 'true');
  if (progress) {
    progress.textContent = 'Generating HSS trees. This may take several minutes.';
  }

  try {
    let previousProgress = '';
    const result = await hssKeygen((stage, percent) => {
      const next = `${stage} ${Math.round(percent)}%`;
      if (progress && next !== previousProgress) {
        progress.textContent = next;
        previousProgress = next;
      }
    });

    hssPrivateKey = result.privateKey;
    hssPublicKey = result.publicKey;
    if (progress) {
      progress.textContent = 'Ready';
    }
  } catch (err) {
    if (progress) {
      progress.textContent = hssPrivateKey
        ? 'Key generation failed. Previous HSS keypair is still active.'
        : 'Key generation failed. No HSS keypair is available.';
    }
    console.error(err);
  } finally {
    hssKeyGenerating = false;
    retireHssEvidence();
    btn?.removeAttribute('aria-disabled');
    renderHssState();
  }
}

async function handleHssSign(): Promise<void> {
  if (hssSigning) return;
  const input = document.querySelector<HTMLTextAreaElement>('#hss-message');
  const box = document.querySelector<HTMLDivElement>('#hss-sig');
  const status = document.querySelector<HTMLDivElement>('#hss-sign-status');
  const btn = document.querySelector<HTMLButtonElement>('#btn-hss-sign');
  const keygen = document.querySelector<HTMLButtonElement>('#btn-hss-keygen');
  if (!input || !box || !status) return;
  if (hssKeyGenerating) {
    status.textContent = 'Wait for the new HSS keypair.';
    return;
  }
  if (!hssPrivateKey || !hssPublicKey) {
    status.textContent = 'Generate HSS keypair first.';
    return;
  }

  retireHssEvidence();
  const revision = hssEvidenceRevision;
  const privateKey = hssPrivateKey;
  const publicKey = hssPublicKey;
  const startingSlots = hssSignaturesRemaining(privateKey);
  const request = { messageEdited: false };
  hssSigning = request;
  const slotUpdate = (): [number, string] => {
    const remaining = hssSignaturesRemaining(privateKey);
    const unavailable = startingSlots - remaining;
    const tally = unavailable === 1
      ? '1 message slot became unavailable.'
      : `${unavailable} message slots became unavailable.`;
    return [remaining, tally];
  };
  btn?.setAttribute('aria-disabled', 'true');
  keygen?.setAttribute('aria-disabled', 'true');
  status.textContent = 'Signing the displayed message.';
  try {
    const msg = textEncoder.encode(input.value);
    const signature = await hssSign(msg, privateKey);
    const ok = await hssVerify(msg, signature, publicKey);

    if (revision !== hssEvidenceRevision) return;
    if (!ok) {
      status.textContent = 'Verification failed. No signature is shown. This leaf is still consumed.';
      return;
    }
    box.textContent = signaturePreview(signature);
    status.textContent = 'Signature generated and verified for the current message.';
  } catch (err) {
    if (revision !== hssEvidenceRevision) return;
    const [remaining, tally] = slotUpdate();
    const next = remaining > 0
      ? 'Sign again with the next available slot.'
      : 'Generate a new HSS keypair.';
    status.textContent = `Signing stopped. No signature is shown. ${tally} ${next}`;
    console.error(err);
  } finally {
    hssSigning = null;
    if (hssPrivateKey === privateKey) {
      renderHssState();
      if (request.messageEdited && !hssKeyGenerating) {
        const [remaining, tally] = slotUpdate();
        const next = remaining > 0
          ? 'Sign again to check the edited message.'
          : 'Generate a new HSS keypair.';
        status.textContent = `The earlier request finished. ${tally} ${next}`;
      }
    }
    btn?.removeAttribute('aria-disabled');
    keygen?.removeAttribute('aria-disabled');
  }
}

function bindEvents(): void {
  const btnLmsKeygen = document.querySelector<HTMLButtonElement>('#btn-lms-keygen');
  const btnLmsSign = document.querySelector<HTMLButtonElement>('#btn-lms-sign');
  const btnLmsSignAgain = document.querySelector<HTMLButtonElement>('#btn-lms-sign-again');
  const btnUnsafeQ = document.querySelector<HTMLButtonElement>('#btn-q-override');
  const btnExport = document.querySelector<HTMLButtonElement>('#btn-export-state');
  const leafGrid = document.querySelector<HTMLDivElement>('#leaf-grid');
  const btnForge = document.querySelector<HTMLButtonElement>('#btn-forge');
  const btnOtsDemo = document.querySelector<HTMLButtonElement>('#btn-ots-demo');
  const forgeReuse = document.querySelector<HTMLInputElement>('#forge-reuse');
  const forgeReuseVal = document.querySelector<HTMLSpanElement>('#forge-reuse-val');
  const btnHssKeygen = document.querySelector<HTMLButtonElement>('#btn-hss-keygen');
  const btnHssSign = document.querySelector<HTMLButtonElement>('#btn-hss-sign');

  btnLmsKeygen?.addEventListener('click', () => {
    void handleLmsKeygen();
  });
  btnLmsSign?.addEventListener('click', () => {
    void handleLmsSign();
  });
  btnLmsSignAgain?.addEventListener('click', () => {
    void handleLmsSign();
  });
  document.querySelector('#lms-message')?.addEventListener('input', () => {
    retireLmsEvidence();
    if (!lmsSigning || lmsKeyGenerating) return;
    lmsSigning.messageEdited = true;
    const status = document.querySelector<HTMLDivElement>('#lms-sign-status');
    if (status) status.textContent = 'The earlier request is still finishing. Its reserved leaf remains used.';
  });
  btnUnsafeQ?.addEventListener('click', handleUnsafeQOverride);
  btnExport?.addEventListener('click', handleExportDanger);
  leafGrid?.addEventListener('click', handleLeafClick);
  leafGrid?.addEventListener('focusin', handleLeafFocus);
  leafGrid?.addEventListener('keydown', handleLeafKeyDown);
  btnForge?.addEventListener('click', () => {
    void handleForge();
  });
  btnOtsDemo?.addEventListener('click', () => {
    void handleOtsDemo();
  });
  document.querySelector('#ots-msg-a')?.addEventListener('input', retireOtsComparison);
  document.querySelector('#ots-msg-b')?.addEventListener('input', retireOtsComparison);
  document.querySelector('#forge-target')?.addEventListener('input', retireForgeEvidence);
  forgeReuse?.addEventListener('input', () => {
    retireForgeEvidence();
    if (forgeReuseVal) forgeReuseVal.textContent = `${forgeReuse.value} leaked signatures`;
  });
  btnHssKeygen?.addEventListener('click', () => {
    void handleHssKeygen();
  });
  document.querySelector('#hss-message')?.addEventListener('input', () => {
    retireHssEvidence();
    if (!hssSigning || hssKeyGenerating) return;
    hssSigning.messageEdited = true;
    const status = document.querySelector<HTMLDivElement>('#hss-sign-status');
    if (status) status.textContent = 'The earlier signing request is still finishing.';
  });
  btnHssSign?.addEventListener('click', () => {
    void handleHssSign();
  });
}

setupLayout();
bindEvents();
updateAllLmsViews();
renderHssState();

const challenge = document.getElementById('challenge');
if (challenge) {
  mountLmsChallenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openOldLinks();
  window.addEventListener('hashchange', openOldLinks);
}

// Exhibit strip: underline the cell of the exhibit being read.
const stripLinks = [...document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item')];
const stripTargets = stripLinks.map((link) => document.getElementById(decodeURIComponent(link.hash.slice(1))));
let stripFrame = 0;
const markCurrentExhibit = (): void => {
  stripFrame = 0;
  // An exhibit is current once its top has passed just under the sticky top bar.
  const line = (document.querySelector('.cl-topbar')?.getBoundingClientRect().bottom ?? 0) + 32;
  // Exhibits 1 and 2 sit side by side on a wide screen, so their tops tie: then the one named in the URL wins,
  // or else the first of the row.
  let current = -1;
  let currentTop = -Infinity;
  stripTargets.forEach((target, i) => {
    if (!target) return;
    const top = target.getBoundingClientRect().top;
    const scrollMargin = parseFloat(getComputedStyle(target).scrollMarginTop) || 0;
    if (top > Math.max(line, scrollMargin + 1)) return;
    const tie = Math.abs(top - currentTop) < 2;
    if ((!tie && top > currentTop) || (tie && stripLinks[i]?.hash === location.hash)) {
      current = i;
      currentTop = top;
    }
  });
  // Past the end of the Challenge (Further reading and below), no cell is current.
  if (current === stripTargets.length - 1 && (stripTargets[current]?.getBoundingClientRect().bottom ?? 0) < line) current = -1;
  stripLinks.forEach((link, i) => {
    if (i === current) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  });
};
window.addEventListener('scroll', () => {
  if (!stripFrame) stripFrame = requestAnimationFrame(markCurrentExhibit);
}, { passive: true });
window.addEventListener('resize', markCurrentExhibit);
window.addEventListener('hashchange', markCurrentExhibit);
markCurrentExhibit();
