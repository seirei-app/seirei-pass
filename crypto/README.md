# seirei.crypto

A small BLOOD binding to [AWS-LC](https://github.com/aws/aws-lc) for the primitives that BLOOD's own `crypto.awslc` package does not expose. Nobody has audited this binding. It makes no FIPS claim.

Use `crypto.awslc` for everything it already has, such as AES-256-GCM, Ed25519, HMAC, and Argon2id.

## API

Callers use the `Primitives` service in [`service.blood`](service.blood), which documents every rule and error. The `AwsLc` layer in [`awslc.blood`](awslc.blood) implements it. To change the provider, write another layer.

| Operation | Used by |
| --- | --- |
| `sha256` | Vault format: [Secret Key](../docs/specs/vault-format.md#secret-key), [key package](../docs/specs/vault-format.md#key-package), [manifest](../docs/specs/vault-format.md#type-6-manifest), [head](../docs/specs/vault-format.md#type-7-head), [device keys](../docs/specs/vault-format.md#device-keys), [object names](../docs/specs/vault-format.md#layout). Sync protocol: [operation structure](../docs/specs/sync-protocol.md#operation-structure), [enrollment codes](../docs/specs/sync-protocol.md#device-enrollment), [head codes](../docs/specs/sync-protocol.md#what-clients-cannot-detect). |
| `constant_time_equal` | Vault format: the commitment in a [sealed box](../docs/specs/vault-format.md#sealed-boxes) |
| `hkdf_sha256_extract`, `hkdf_sha256_expand` | Vault format: [unlock key](../docs/specs/vault-format.md#unlock-key), [sealed boxes](../docs/specs/vault-format.md#sealed-boxes), and HPKE in the [key package](../docs/specs/vault-format.md#key-package) |
| `x25519_public_key` | Vault format: [device key](../docs/specs/vault-format.md#type-4-device-key) and HPKE in the [key package](../docs/specs/vault-format.md#key-package) |
| `x25519_shared_secret` | Vault format: HPKE in the [key package](../docs/specs/vault-format.md#key-package). Browser extension: [sessions](../docs/specs/browser-extension.md#session). The vault core offers it through [`Crypto`](../vault/crypto.blood). |
| `xchacha20_poly1305_seal`, `xchacha20_poly1305_open` | Nothing yet. The vault format [chose AES-256-GCM](../docs/specs/vault-format.md#rationale). [Issue #16](https://github.com/seirei-app/seirei-pass/issues/16) asks for this cipher. |

The caller must erase the secrets that it receives: `prk`, `okm`, `shared`, and an opened plaintext.

## Use it in a program

Add the dependency. `allow_ffi` is needed because AWS-LC is native code that runs with the full rights of the process.

```blood
Dep { name: "seirei.crypto", allow_ffi: true }
```

Then provide the layer in `main` or in a test:

```blood
provide { seirei.crypto.Sys, seirei.crypto.AwsLc } {
    let hash = seirei.crypto.Primitives.sha256(b"abc")
}
```

This package is a member of the workspace in [`workspace.blood`](../workspace.blood), which pins the compiler version.

## Where AWS-LC comes from

[`package.blood`](package.blood) pins the prebuilt archives of [`anomalyco/awslc` v5.19.0-1](https://github.com/anomalyco/awslc/tree/v5.19.0-1) by URL and SHA-256. BLOOD downloads the archive for the host and checks its hash before it unpacks it. The archives contain AWS-LC v5.19.0, commit `99ba05918ab9a80159d7404f8aefc2c21fb668ed`. The `metadata.json` file in each archive records the compiler and the build flags.

They are the same archives that `crypto.awslc` pins in BLOOD 0.0.30. An app that uses both packages therefore links one copy of AWS-LC.

The archives also have a GitHub build attestation, which shows that the `anomalyco/awslc` release workflow built them. BLOOD does not check it. To check it yourself:

```sh
gh attestation verify awslc-5.19.0-1-macos-arm64.tar.gz --repo anomalyco/awslc
```

**To update AWS-LC**, wait for a BLOOD release that pins a newer archive, so that both packages stay on one copy. Then:

1. Copy the `linux-x64`, `linux-arm64`, and `macos-arm64` entries from `pkg/crypto/awslc/package.blood` at that BLOOD tag.
2. Run `gh attestation verify` on all three archives.
3. Read the changes in AWS-LC to the functions that `ffi.symbols` lists.
4. Run `scripts/checks/crypto-vectors`.

**To build from source**, check out `anomalyco/awslc` at tag `v5.19.0-1` and run `python3 scripts/build.py --target macos-arm64`. Its README lists the tools it needs. We have not done this, and we have not compared such a build with the pinned archive.

**There is no C shim.** BLOOD can declare every AWS-LC function that this package needs, without `std.Unsafe`. A shim would add C code to review and gain nothing.

## Tests

[`scripts/checks/crypto-vectors`](../scripts/checks/crypto-vectors) downloads the Wycheproof files at a pinned commit, checks their SHA-256, and runs `blood check`, `blood lint`, and `blood test` here. The tests fail if a file is missing, if a case has an unknown flag or result, or if the number of cases changes.

| Primitive | Wycheproof cases | Other tests |
| --- | --- | --- |
| SHA-256 | None. Wycheproof has no SHA-256 file. | 8 known answers from FIPS 180-4 and RFC 6234, and 257 lengths (0 to 256) compared with `std.crypto.sha256` |
| Constant-time comparison | None | 4,290 single-byte differences, unequal lengths, prefixes, and empty input |
| HKDF-SHA-256 | 86: 83 match and 3 are rejected as too long | RFC 5869 A.1 to A.3, and the length limits |
| X25519 | 518: 487 match and 31 all-zero results are rejected | RFC 7748 sections 5.2 (2 vectors, then 1 and 1,000 iterations) and 6.1, 7 points of small order, and wrong lengths |
| XChaCha20-Poly1305 | 315: 246 seal and open, 60 changed tags are rejected, and 9 have a nonce size that the API cannot express | The draft's vector and 2 from libsodium, a change to each byte of every input, every truncation, and wrong key lengths |

These tests do not cover:

- **Timing.** The tests check only the result of `constant_time_equal`, not how long it takes.
- **Linux arm64.** The tests have passed on macOS arm64 with BLOOD 0.0.28, and on Linux x86_64 with BLOOD 0.0.28, 0.0.29, and 0.0.30. They have not run on Linux arm64. Its archive is pinned and contains every symbol.
- **HPKE**, which the app must build from these primitives and AES-256-GCM.
- **The Ed25519 key check** (K1 to K4 in the [sync protocol](../docs/specs/sync-protocol.md#key-check)). This package does not provide it. The vault core does, in [`Crypto`](../vault/crypto.blood), with `std.crypto.ed25519_public_key_valid`.
- **`Error.Backend`.** Valid input cannot cause it, so no test reaches it.
