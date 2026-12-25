<img src="https://raw.githubusercontent.com/oaktree-scm/.github/main/headers/core.svg">

# core

The lowest layer: cryptography and basic types. [Oak](https://github.com/oaktree-scm) is a source control server: source code, reviews, issues, pipelines and releases in one program.

| Crate | What is in it |
|---|---|
| `oaktree-crypto` | Object ids and hashing, signatures, key exchange, key rings, sealed data and TLS settings |
| `oaktree-core` | Changesets, paths, file modes, and the checks on names and text |
| `oaktree-dial` | Tries all addresses of a host and keeps the first that answers |

Signatures are ML-DSA-65 and Ed25519 together, and both must hold. Key exchange is X25519 and ML-KEM-768 together. All cryptography in Oak goes through this repository, so there is one place to review. It has had no outside review yet.

## Work on it

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace
```

The tests use [cargo-nextest](https://nexte.st). The source has no `unsafe` code and no comments; [guard](https://github.com/oaktree-scm/guard) makes the build refuse both.

Oak is version 0.1 and has not been used in production. No license has been chosen yet, so the usual copyright rules apply. Found a security problem? [Report it privately](https://github.com/oaktree-scm/.github/blob/main/SECURITY.md).
