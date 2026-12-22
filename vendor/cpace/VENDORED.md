# Vendored: 1Password CPace

A copy of 1Password's CPace implementation. It is used only through `src/pairing/pake.rs`.

| | |
| --- | --- |
| Source | <https://github.com/1Password/cpace> |
| Commit | `7e2e42c7d359969f4356292c2bd2cf3ff6eeeecc`, 2026-06-04, the only commit; upstream has no tags |
| Copied | 2026-12-22 |
| Licence | MIT or Apache-2.0, see `LICENSE-MIT.txt` and `LICENSE-APACHE.txt`. Copyright (c) 2026 1Password |
| Specification | draft-irtf-cfrg-cpace-06 according to upstream |
| Not copied | `Cargo.lock`, `.gitignore`, `assets/2022-Cure53-Audit.pdf` (so its link in `README.md` is broken here) |

**This is not `pake-cpace` from crates.io.** That is another implementation
(<https://github.com/jedisct1/rust-cpace>) under the same package name. Never replace the path
dependency with a registry version.

## Audit

[Cure53, 2022-12-16](https://github.com/1Password/cpace/blob/7e2e42c7d359969f4356292c2bd2cf3ff6eeeecc/assets/2022-Cure53-Audit.pdf),
SHA-256 `be43580ee44c769feb2ec5aa17a1b054a9076152b1017d96e5da69c9050dabe2`. One informational
finding, a compilation error, fixed. What it does **not** establish:

- It reviewed a private archive, `core-main-forked-dependencies-rust-cpace.zip`. The report names no
  commit or hash, and upstream published one commit in 2026. Whether the published source equals the
  audited source, or what changed, cannot be verified.
- The elliptic curve library was out of scope and is a newer major version now.
- It checked against draft 06, not draft 21, and did not see this project's use of the code.

## Local modifications

The import commit contains the files byte for byte. Since then:

1. `Cargo.toml`: `curve25519-dalek` from `4.0.0` to `5.1`, because of
   [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html), fixed only in 5.1.0.
   The same change is proposed upstream in <https://github.com/1Password/cpace/pull/1>.
2. `Cargo.toml`: `publish = false`.
3. `Cargo.toml`: Clippy lints off, so that new style lints never force edits of this source.
4. `src/lib.rs`: two lines, `#[cfg(test)] mod draft21_tests;`.
5. `src/draft21_tests.rs`: new, tests only.

No line of the implementation is changed.

## Draft 06 and draft 21

The new tests reproduce the ristretto255/SHA-512 vectors of
[draft 21](https://www.ietf.org/archive/id/draft-irtf-cfrg-cpace-21.txt), appendix B.3: generator,
shares, shared point and session key in the initiator-responder setting, and the invalid points.
The parallel setting (B.3.6) and session ID output (B.3.7) are not implemented by this code. The
drafts have no vectors for key confirmation. Known properties which callers must handle:

- `NoAD` and `SessionAD` do not add the length prefixes which draft 21 requires. The caller must
  supply an encoder which does.
- The confirmation key is `H("CPaceMac" || ISK)` as in draft 06. The option described in draft 21,
  section 10.4, also includes the session ID. The session ID is already an input of the ISK.
- Confirmation accepts an echo: if a peer returns the initiator's own message and then its own tag,
  `verify_tag` succeeds. The caller must refuse a peer message equal to its own.
- `UnverifiedNegotiation::isk` is readable before confirmation.
- Secrets are not wiped on drop, and `CPace` implements `Debug`, which prints its secret scalar.
