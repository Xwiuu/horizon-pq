"""Synthetic fixture A: classical public-key references (no real keys)."""

# Key transport: the session key is wrapped with RSA-OAEP in this design.
def wrap_session_key(session_key, peer_public_key):
    return rsa_oaep_encrypt(peer_public_key, session_key)  # RSA key transport

# Release signing: manifests are signed with ECDSA.
def sign_manifest(manifest, signing_key):
    return ecdsa_sign(signing_key, manifest)  # ECDSA signature
