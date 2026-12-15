# Migration investigation guide

Use this after a scan, to turn textual findings into questions and a plan for
the user. HORIZON-PQ's migration output is investigation guidance, not a
migration plan. It never changes code, and neither should you without separate
approval.

## Candidate paths by purpose

These come from the HORIZON-PQ registry and NIST publications. They are paths to
investigate, never replacements to apply.

| Verified purpose of the current algorithm | Investigation candidates | Why it is not a substitution |
|---|---|---|
| Signature (RSA signatures, ECDSA, Ed25519) | ML-DSA-44/65/87 (FIPS 204); SLH-DSA (FIPS 205, stateless hash-based) | Signature and public-key sizes are much larger; protocols, certificate formats, hardware and verifiers must support them. |
| Key agreement (ECDH, X25519) | ML-KEM (FIPS 203) inside a KEM-based design. Only if TLS 1.3 key exchange is confirmed: the hybrid groups `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | A KEM has no Diffie-Hellman interface; the protocol must change. |
| Key transport (RSA encrypting a chosen key) | ML-KEM in a redesigned key-establishment step | Encapsulation produces the shared secret; this is an architectural change. |
| Direct public-key encryption of data (RSA) | ML-KEM plus authenticated symmetric encryption (KEM-DEM) | A KEM is not a public-key encryption scheme. |
| Symmetric encryption or hashing (AES, SHA-2) | none proposed | Marked `quantum-margin`; review key and output lengths, but do not invent a replacement. |
| ML-KEM, ML-DSA, SLH-DSA already referenced | none; validate the integration | A reference to a post-quantum name does not show a correct, validated or deployed implementation. |

Never map ML-KEM to a signature or ML-DSA to key exchange. Never choose a
parameter set because of its number; the choice depends on the required security
category and the protocol.

## Investigation checklist for each finding

1. Open the cited `path:line`. Is it executed code, a comment, a log string, test
   data, documentation or a variable name?
2. What operation is it: signing, verifying, key agreement, key transport,
   encrypting data, or something else? RSA and ECDSA findings with the same
   file name can serve different purposes.
3. Where do the keys or secrets come from, how long do they live, and what data
   or signatures do they protect? Is that data valuable long-term
   (harvest-now-decrypt-later applies only to confidentiality)?
4. Which library, protocol (TLS, SSH, JWT, certificates, custom) and which peers
   or clients are involved? Can they support the candidate?
5. Are key sizes, curves, modes and parameters set explicitly? HORIZON-PQ cannot
   see them.
6. Is the algorithm referenced indirectly (library defaults, configuration files,
   certificates, other languages) in places the scanner does not read?
7. Who owns the decision, what testing and rollout exist, and can the change be
   made crypto-agile (algorithm chosen by configuration, versioned formats)?

If you cannot answer these from the code, say so and ask the user. Do not fill
gaps with assumptions, and do not use guessed values in `--usage` or HNDL
options.

## Presenting a plan

Order work by evidence, not by finding count:

1. Confirmed key-establishment and encryption use of RSA, ECDH or X25519 for
   long-lived confidential data (harvest-now-decrypt-later).
2. Confirmed signature use with long-lived trust (firmware, roots, archives).
3. Ambiguous matches that need a decision from the owner.
4. Matches judged to be comments, tests or names.

State the assumptions behind any HNDL figures and that they are the user's. Offer
crypto-agility steps that need no algorithm change first (inventory, isolating
crypto calls, making algorithm identifiers configurable). Ask for approval before
editing. Do not claim the migration is complete after a re-scan; a re-scan shows
only that the scanned text changed.

## Manual follow-ups outside the default workflow

`radar probe` (contacts an endpoint) and `lab compare` (local TLS experiments)
exist for validating TLS group negotiation. They are outside the default
workflow; suggest them only if the user wants to validate a confirmed TLS 1.3
deployment, and run them only on explicit request for an endpoint the user
owns or may test.
