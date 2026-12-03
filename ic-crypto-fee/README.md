# ic-crypto-fee

[![ic-crypto-fee](https://img.shields.io/maven-central/v/io.github.haven-hvn/ic-crypto-fee)](https://central.sonatype.com/artifact/io.github.haven-hvn/ic-crypto-fee)

`ic-crypto-fee` lets an Android app open files that were encrypted with
[FRC-0120](https://github.com/filecoin-project/FIPs/blob/master/FRCs/frc-0120.md)
(FEE, Filecoin Encryption Envelope) — on-device, with no canister round-trip.

## What it's for

A file encrypted with FRC-0120 is a FEE blob: a COSE envelope followed by
the ciphertext. The 32-byte key that wraps the file's content key never
travels in the clear — it comes from the gate as `encryptedAesKey` and is
unwrapped with vetKD (`ic-crypto-vetkd`). This module is the last step in
that chain: given the unwrapped KEK, it decrypts the blob, or just the byte
range the UI needs right now.

```
encryptedAesKey ──vetKD (ic-crypto-vetkd)──▶ 32-byte KEK
KEK + FEE blob ──ic-crypto-fee─────────────▶ plaintext (or a byte range)
```

Two things it's built for:

- **Opening a whole file** — decrypt a blob to bytes with one call.
- **Reading a slice of a large file** — Scheme 2 (STREAM) chunks are
  independently authenticated, so `decryptRangeWithKek` decrypts only the
  chunks overlapping the requested `[offset, offset + length)` range
  (O(chunk_size) work, not O(file size)). That makes previews and
  incremental reads cheap without re-decrypting the whole blob.

## Quick start

```kotlin
// kek: 32-byte VetKD-unwrapped KEK (see ic-crypto-vetkd); blob: COSE envelope || ciphertext
val plaintext = Fee.decryptBytesWithKek(blob, kek)

// Peek at the envelope without decrypting
val env = Fee.parseEnvelope(blob)
println(env.alg)            // 3 (Scheme 1) or -65793 (Scheme 2 STREAM)
println(env.chunkSize)      // default 260080 for Scheme 2
println(env.plaintextLength)

// Read a byte range without decrypting everything
val slice = Fee.decryptRangeWithKek(BytesFeeRangeSource(blob), 100, 5000, kek)

// Or read from a file, touching only the chunks the range needs
val slice = Fee.decryptRangeWithKek(FileFeeRangeSource(file), 100, 5000, kek)
```

## Installation

Add one line to `app/build.gradle.kts`:

```kotlin
implementation("io.github.haven-hvn:ic-crypto-fee:0.2.0")
```

Or use the BOM for per-module control:

```kotlin
implementation(platform("io.github.haven-hvn:ic-kotlin-bom:0.2.0"))
implementation("io.github.haven-hvn:ic-crypto-fee")
```

Depends on `ic-cbor` (pulled in transitively).

## What it supports

- **Scheme 2** (`-65793`, chunked AES-256-GCM STREAM, 7-byte base nonce):
  full decryption and O(chunk_size) seekable range decryption.
- **Scheme 1** (`3`, single-shot AES-256-GCM, 12-byte IV): full decryption
  and range reads (the whole body is verified before a slice is returned —
  Scheme 1 is not seekable).
- **Recipients**: A256KW (alg `-5`) and ECDH-ES + A256KW over X25519
  (alg `-31`); mixed-recipient envelopes parse, unknown recipient
  algorithms are skipped.
- **Strict envelope validation**: RFC 8949 / FRC-0120 CBOR rules — tag 96
  (`COSE_Encrypt`) or tag 16 (`COSE_Encrypt0`), detached payload only,
  content parameters in the protected header, no partial IVs, bounded
  envelope (1 MiB) and recipient count (16), `chunk_size` bounds
  (4096…16777216).

Wire format: `blob = COSE envelope (CBOR) || detached ciphertext`. The
blob is verified chunk-by-chunk (Scheme 2) or as a whole (Scheme 1);
authentication failure is an `IllegalStateException`, malformed input is
an `IllegalArgumentException`.

## API

| Entry point | What it does |
|-------------|--------------|
| `Fee.decryptBytesWithKek(blob, kek)` | Full decryption with a 32-byte KEK; unwraps the CEK with A256KW first |
| `Fee.decryptBlobWithCek(blob, cek)` | Full decryption with a known 32-byte CEK |
| `Fee.decryptBlobWithX25519(blob, privateKey, kid?)` | Full decryption via an X25519 recipient key (alg `-31`) |
| `Fee.decryptRangeWithKek(source, offset, length, kek)` | Byte-range decryption with a KEK |
| `Fee.decryptRangeWithCek(source, offset, length, cek)` | Byte-range decryption with a CEK |
| `Fee.parseEnvelope(prefix)` | Parse and validate a COSE envelope, returns `FeeEnvelope` |
| `Fee.isFeeBlob(prefix)` | `true` if the prefix parses as a FEE envelope |

`FeeRangeSource` abstracts random access for range decryption:
`BytesFeeRangeSource(ByteArray)` for in-memory blobs, `FileFeeRangeSource(File)`
for on-disk blobs.

`FeeEnvelope` exposes the parsed fields (`envelopeLength`, `chunkSize`,
`baseNonce`, `plaintextLength`, `aad`, `recipients`, `ecdhRecipients`,
`appMetadata`) and `unwrapCek(kek)` / `unwrapCekX25519(privateKey)` helpers.

Constants: `Fee.ALG_A256GCM` (`3`), `Fee.ALG_STREAM` (`-65793`),
`Fee.ALG_A256KW` (`-5`), `Fee.ALG_ECDH_ES_A256KW` (`-31`), `Fee.TYP_FEE`,
`Fee.DEFAULT_CHUNK_SIZE` (`260080`), `Fee.MIN_CHUNK_SIZE` (`4096`),
`Fee.MAX_CHUNK_SIZE` (`16777216`).

## What it deliberately does not do

Key management stays with the caller. This module never talks to canisters,
never caches VetKeys, and never touches gate metadata — obtaining the KEK
(e.g. by decrypting the gate's `encryptedAesKey` with `ic-crypto-vetkd` IBE)
is the caller's job before calling in here.

## Tests

```bash
./gradlew :ic-crypto-fee:test
```

Test vectors under `src/test/resources/fee-vectors/` cover multi-chunk,
empty-file, exact-multiple, multi-recipient, and kidless-recipient blobs
produced by the Go and TypeScript FEE implementations.

## Requirements

- **minSdk**: 24 (Android 7.0+)
- **Kotlin**: 2.4+
- **Java**: 8 bytecode (runs on JDK 21+ for development)

## License

Apache-2.0
