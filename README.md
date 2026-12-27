# crypto-lab-mls-group

## What It Is

This project is a browser-first teaching subset of Messaging Layer Security (MLS) and TreeKEM mechanics from RFC 9420. It uses real TreeKEM, X25519, HKDF, and AES-GCM operations, but it is not a complete RFC 9420 implementation: Ed25519 credential signatures, authenticated handshake framing, and confirmation-tag construction/verification are omitted, so commits and application messages in the model are unsigned. The ratchet tree here is also the draft-era left-balanced shape, with exactly one leaf per member and `2n - 1` nodes; RFC 9420 section 4.1.1 defines the tree over `2^d` leaves ("A tree with 2^d leaves has 2^(d+1) - 1 nodes, including parent nodes"), padding the unused leaves and nodes as blank, so a 3-member group has 4 leaves and 7 nodes there against 3 and 5 here. The demo seals once per other active leaf. There are n − 1 path ciphertexts for a full n-member update. The schedule omits GroupContext and PSK binding; Welcome delivery and pre-join history are modeled centrally. The application sender uses a local nonce layout and omits protected sender data.

## When to Use It

- Use it for team chat systems with larger memberships where updates must scale beyond pairwise session fanout.
- Use it for enterprise or community messaging with frequent add, remove, and update operations.
- Use it when asynchronous group delivery is needed and members may be offline during commits.
- Use it when Double Ratchet pairwise meshes become operationally heavy in large channels.
- Do not use MLS for strictly 1:1 conversations where Double Ratchet is lighter and simpler.
- Do not use MLS without a delivery service capable of reliable asynchronous fan-out.
- Do NOT treat this as production code — it is a teaching demo that visualizes the MLS/TreeKEM flow, not a hardened messaging stack.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-mls-group](https://systemslibrarian.github.io/crypto-lab-mls-group/)**

In the live demo, members have names (Alice, Bob, Charlie, …) mapped to their leaf indices, so the ratchet tree stays readable as you add and remove people. Every action is narrated in plain English ("what just happened") alongside the full protocol transcript, and a status banner always shows the current epoch and membership. **Progressive disclosure:** on first load you meet just the tree, the member controls, and the narration — the proof and internals panels stay behind labeled teasers and unlock as the guided tour reaches each concept (or all at once via **Show all panels**). New here? Click **Start guided tour** for a step-by-step walk through the whole group lifecycle. You can:

- Take the **guided tour**: add → send → update → converge → remove → locked-out → heal, each step running real commits and revealing the panel it explains.
- Add/remove members and watch the ratchet tree re-key, with the committer's direct path animating up the tree, small "sealed packet" icons flying to each copath leaf (the encrypt-to-copath step), and the epoch number rolling over.
- **Click any tree node to inspect it**: a member leaf highlights exactly the keys that person can derive (their direct path) and dims the subtrees they are blind to; a parent node shows which members share it ("Derivable by: Alice, Bob") and its HPKE public key.
- See the **TreeKEM Convergence** proof: every member independently derives the *same* root secret (the committer by ratcheting, the rest by HPKE-decrypting one path secret) — and the demo shows that shared secret **is** the live epoch's `commit_secret`, matching the Key Schedule panel's `commit_secret` chip byte-for-byte.
- Send application messages encrypted with real per-message AES-128-GCM keys from each sender's ratchet.
- Read the key schedule as a derivation diagram (init_secret + commit_secret → joiner → epoch → per-epoch secrets) with live byte values, the two secrets this demo actually uses shown up front and the other seven grouped (with one-word purposes) behind a disclosure.
- Step through a **Forward Secrecy** walkthrough: compare the same sender’s first message key across two epochs. The demo displays both values. Forward secrecy in a deployment depends on erasing old key material; a recipient who retains the matching key can still decrypt.
- Step through a **Post-Compromise Security** walkthrough: mark a member compromised, then have them commit an Update and watch the epoch secret change. The walkthrough does not test an attacker who still controls the device or signing key.
- Watch **Access Control** in action: the group sends a real message and a removed member fails to decrypt it while a current member succeeds.
- Run one-click scenario presets (add, remove, PCS recovery, churn drill), each performing real cryptographic commits.
- Take the **[Challenge](#challenge-predict-what-a-copied-member-still-gives-away)**: write a Python program that predicts which messages an attacker can read after it copied the secrets of one member, and measure it over fresh histories.
- Open the optional **Post-Quantum MLS Draft** panel. Select the classical suite modeled here, a proposed ML-KEM-768 + X25519 suite with Ed25519 signatures, or a proposed hybrid suite with ML-DSA-44 signatures. The panel separately labels the intended confidentiality and authentication properties. Its selection is an explanation only: the live group still uses classical X25519, HKDF-SHA256, and AES-128-GCM, and this lab omits even the classical signature layer.

### Post-quantum MLS context

[RFC 9420 §17.1](https://www.rfc-editor.org/rfc/rfc9420#section-17.1) includes the classical `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` ciphersuite. The IETF MLS working group's [*ML-KEM and Hybrid Cipher Suites for Messaging Layer Security*, draft-08 §§3.1, 4](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-08#section-3.1), published **18 November 2026**, proposes additional suites. Table 1 assigns the two hybrid examples shown here the proposed values 0x0010 and 0x0020. Its first eight proposed suites use a post-quantum or hybrid KEM with a classical signature. Their post-quantum confidentiality applies only against passive attackers, such as those collecting traffic to decrypt later. An attacker able to forge the classical signatures or the credentials binding them to identities could inject KeyPackages or group operations and compromise later epochs; authentication is still classical. The final three proposed suites use ML-DSA signatures as well. See the draft's [§4 security considerations](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-08#section-4). It remains an **Internet-Draft, not a final RFC**. The comparison is a reading exercise, not a PQ MLS implementation, interoperability test, performance measurement, or a claim that this unsigned teaching model inherits RFC 9420's complete security properties.

## Challenge: Predict What a Copied Member Still Gives Away

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-mls-group/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives | It must return |
| --- | --- |
| the three members at the start, the names of eight messages and a history of `send`, `commit` and `copy_member` steps | a list of eight answers, in the order of the names: `True` if the attacker can read the message |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then plays the history with the same TreeKEM, key schedule and message code as the exhibits, copies the secrets of one member at the named moment, and lets the attacker open every later commit that it can.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It asks who made each commit. Only a commit by the copied member, or one that removes this member, shuts the attacker out. |
| The starter, which answers `False` for every message | none | In every game at least two messages can be read. |
| A program that trusts every new epoch | none | Every history has a message after a commit by another member, which the attacker can follow. |
| The best guess without the history | 1 in 238 | The answers are drawn first. The 238 lists with at least two `True` and two `False` are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about an attacker that copies one member once and then only listens.

The rules of the game are in `src/challenge/copied-member.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `mls-group-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else, so it seals the messages and the secrets of a commit with HMAC-SHA-256 instead of AES-GCM. Its source is in [`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- Untrusted delivery service: MLS relies on an external delivery service to order and fan out handshake messages; if it drops, reorders, or withholds commits, members can desynchronize epochs and fail to converge on the shared group secret.
- Unauthenticated KeyPackages: adding a member from a forged or stale KeyPackage can let an attacker join or be impersonated — KeyPackages must be signature-verified and checked for freshness.
- Missed commits and state loss: a member that fails to process a commit cannot derive the new epoch secret and is locked out until it replays the commit/welcome chain in order.
- Post-compromise security is not automatic: an Update can restore future confidentiality after an isolated state compromise when fresh secret material is introduced and the attacker has lost access. The walkthrough compares epoch secrets; it does not test an ongoing device or signing-key compromise.
- Metadata exposure: MLS protects message content, but the delivery service still observes group membership, size, and message timing.

## Real-World Usage

- RFC 9420: MLS is the IETF standard for scalable end-to-end encrypted group messaging, defining TreeKEM, the epoch key schedule, and the handshake message formats.
- IETF MIMI working group: MLS is the basis for the More Instant Messaging Interoperability effort aimed at cross-provider encrypted messaging.
- OpenMLS: an open-source Rust implementation of RFC 9420 used in research and product integrations.
- mlspp: Cisco's C++ MLS implementation, developed alongside the standard and used in conferencing/messaging work.
- Messaging platforms: the protocol was designed with large-group E2EE deployment in mind and has been adopted/evaluated by messaging vendors moving beyond pairwise Double Ratchet.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-mls-group
cd crypto-lab-mls-group
npm install
npm run dev
```

## Testing

Run the test suite (TreeKEM convergence, tree arithmetic, key schedule, forward secrecy, and removed-member lockout) with:

```bash
npm test
npm run test:a11y   # browser gate (Playwright): on-screen claims + WCAG A/AA
```

`e2e/claims.spec.ts` drives the real page and checks every headline against the
page's own numbers: each narration's "epoch A → B" against the status banner,
the convergence table against the Key Schedule panel's `commit_secret` chip, the
forward-secrecy verdict against the two message keys it printed, PCS healing
against the exposed and the current epoch secret, and the removed member's
lockout against the plaintext a current member read from that same ciphertext.
The nine-step guided tour is walked end to end, asserting that exactly the four
committing steps advance the epoch.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 16 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

## Research review extension 31 October 2026

R20261031-03: Application histories are retained per recipient. A separate AES-GCM/ECDSA teaching transport contrasts authentic malicious-member poll equivocation with honest edit reconciliation, missing/altered edit sets and malformed ciphertext. Key equality never establishes application consistency. The main unsigned MLS teaching model and its TreeKEM convergence behavior are preserved.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Messaging Layer Security.** R. Barnes, B. Beurdouche, R. Robert, J. Millican, E. Omara, K. Cohn-Gordon. The Messaging Layer Security (MLS) Protocol. RFC 9420, 2023. [doi:10.17487/RFC9420](https://doi.org/10.17487/RFC9420). The complete MLS protocol specification used as the reference for this teaching subset.
- **Origin of tree-based group keys (ART).** Katriel Cohn-Gordon, Cas Cremers, Luke Garratt, Jon Millican, Kevin Milner. On Ends-to-Ends Encryption: Asynchronous Group Messaging with Strong Security Guarantees. ACM Conference on Computer and Communications Security (CCS), 2018, pp. 1802-1819. [doi:10.1145/3243734.3243747](https://doi.org/10.1145/3243734.3243747). Introduces Asynchronous Ratcheting Trees, tree-based Diffie-Hellman that gives a group a shared key even when no two members are online at once and lets it recover after a member is compromised; the tree idea behind this lab's ratchet tree and the property of its PCS walkthrough.
- **Analysis of the MLS key schedule and TreeKEM.** Chris Brzuska, Eric Cornelissen, Konrad Kohbrok. Security Analysis of the MLS Key Derivation. IEEE Symposium on Security and Privacy (S&P), 2022, pp. 2535-2553. [doi:10.1109/sp46214.2022.9833678](https://doi.org/10.1109/sp46214.2022.9833678). Proves uniqueness and key indistinguishability for the MLS key schedule, TreeKEM and their composition in Draft 11, abstracting away signatures and authentication as this unsigned lab does; the derivations behind the Key Schedule and TreeKEM Convergence panels.
- **Attacks on deployed group chats.** Paul Rösler, Christian Mainka, Jörg Schwenk. More is Less: On the End-to-End Security of Group Chats in Signal, WhatsApp, and Threema. IEEE European Symposium on Security and Privacy (EuroS&P), 2018, pp. 415-429. [doi:10.1109/eurosp.2018.00036](https://doi.org/10.1109/eurosp.2018.00036). Defines a security model for group messaging and, applying it to Signal, WhatsApp and Threema, finds that the integrity of group messages and the members' control over who is in the group are not protected end to end, and that Signal's future secrecy does not hold for its groups; compare the lab's membership commits, removed-member lockout and PCS walkthrough.
- **Transcript-consistency attacks on group chats.** Gabriel K. Gegenhuber, Moritz Grefner, Maximilian Günther, Matthäus Wininger, David Schmidt, Aljosha Judmayer. Send and Pretend: Exploiting Transcript Consistency Issues in End-to-End Encrypted Group Chats. 35th USENIX Security Symposium, 2026, pp. 7115-7134 (arXiv version). [doi:10.48550/arxiv.2607.27510](https://doi.org/10.48550/arxiv.2607.27510). Shows that major end-to-end encrypted messengers let a malicious group member omit, reorder or alter what different recipients see, including rigged polls; the attack that the lab's “Same epoch key, different conversations” exhibit adapts.
- **X25519 primitive.** A. Langley, M. Hamburg, S. Turner. Elliptic Curves for Security. RFC 7748, RFC Editor, 2016. [doi:10.17487/RFC7748](https://doi.org/10.17487/RFC7748). The function reference for the key-agreement primitive used in the tree model.
- **HKDF primitive.** Hugo Krawczyk, Pasi Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). The key-derivation function used in the lab’s epoch and tree-key calculations.
- **MLS system architecture.** B. Beurdouche, E. Rescorla, E. Omara, S. Inguva, A. Duric. The Messaging Layer Security (MLS) Architecture. RFC 9750, RFC Editor, 2025. [doi:10.17487/RFC9750](https://doi.org/10.17487/RFC9750). Explains the delivery and authentication services surrounding an MLS group. The lab’s documented omissions remain relevant when comparing its teaching subset with a complete system.
- **GCM application-message encryption.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The authenticated-encryption specification for the lab’s AES-128-GCM messages. MLS key derivation and message framing are specified separately in RFC 9420.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Ratchet Wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/)
- [X3DH Wire](https://systemslibrarian.github.io/crypto-lab-x3dh-wire/)
- [HPKE Envelope](https://systemslibrarian.github.io/crypto-lab-hpke-envelope/)
- [Noise Pipe](https://systemslibrarian.github.io/crypto-lab-noise-pipe/)
- [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)
- [Kerberos v5](https://systemslibrarian.github.io/crypto-lab-kerberos/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
