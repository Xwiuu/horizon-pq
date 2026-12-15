# Proof bundle produced by horizon-pq 0.1.0

A real signed evidence bundle created and signed with the published v0.1.0
release (`proof create`, then `proof sign`, tag `v0.1.0`, OpenSSL 4.0.4) over a
two-line synthetic Rust file, with a throwaway ML-DSA-65 key whose private half
was discarded. `public.pem` is the matching public key. The manifest declares
`producer-version: 0.1.0`.

`tests/proof.rs` verifies it with the current binary to show that bundles from
an earlier release still verify. Do not regenerate or edit these files: they
are a historical sample, and any change to a byte invalidates the signature.
