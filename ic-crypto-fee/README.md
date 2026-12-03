# ic-crypto-fee

[![ic-crypto-fee](https://img.shields.io/maven-central/v/io.github.haven-hvn/ic-crypto-fee)](https://central.sonatype.com/artifact/io.github.haven-hvn/ic-crypto-fee)

FEE (Filecoin Encryption Envelope, FRC-0120) decryption for the JVM and
Android. An independent Kotlin implementation of
[FRC-0120](https://github.com/filecoin-project/FIPs/blob/master/FRCs/frc-0120.md).
Wire format: `blob = COSE envelope (CBOR, tag 96 COSE_Encrypt or tag 16
COSE_Encrypt0) || detached ciphertext`.

Supports Scheme 2 (chunked AES-256-GCM STREAM, 7-byte base nonce) and
Scheme 1 (single-shot AES-256-GCM, 12-byte IV), plus COSE recipients
A256KW (alg `-5`) and ECDH-ES + A256KW over X25519 (alg `-31`).
Envelopes are validated with strict RFC 8949 / FRC-0120 CBOR rules.

## Quick start

```kotlin
// kek: 32-byte VetKD-unwrapped KEK (see ic-crypto-vetkd); blob: COSE envelope || ciphertext
val plaintext = Fee.decryptBytesWithKek(blob, kek)

// Peek at the envelope without decrypting
val env = Fee.parseEnvelope(blob)
println(env.alg)            // 3 (Scheme 1) or -65793 (Scheme 2 STREAM)
println(env.chunkSize)      // default 260080 for Scheme 2
println(env.plaintextLength)

// Read a byte range without decrypting everything (O(chunk_size) for Scheme 2)
val slice = Fee.decryptRangeWithKek(BytesFeeRangeSource(blob), 100, 5000, kek)

// Or decrypt from a file, reading only the chunks the range touches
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
for on-disk blobs. For Scheme 2, only the chunks overlapping the requested
range are read and decrypted; for Scheme 1, the whole body is verified before
the slice is returned.

`FeeEnvelope` exposes the parsed fields (`envelopeLength`, `chunkSize`,
`baseNonce`, `plaintextLength`, `aad`, `recipients`, `ecdhRecipients`,
`appMetadata`) and `unwrapCek(kek)` / `unwrapCekX25519(privateKey)` helpers.

Constants: `Fee.ALG_A256GCM` (`3`), `Fee.ALG_STREAM` (`-65793`),
`Fee.ALG_A256KW` (`-5`), `Fee.ALG_ECDH_ES_A256KW` (`-31`), `Fee.TYP_FEE`,
`Fee.DEFAULT_CHUNK_SIZE` (`260080`), `Fee.MIN_CHUNK_SIZE` (`4096`),
`Fee.MAX_CHUNK_SIZE` (`16777216`).

## Scope

Key management stays with the caller: obtain the KEK that wraps each file's
per-file CEK (for example by decrypting the gate's `encryptedAesKey` with the
`ic-crypto-vetkd` IBE path), then pass it in. This module never talks to
canisters, never caches VetKeys, and never touches gate metadata.

## Requirements

- **minSdk**: 24 (Android 7.0+)
- **Kotlin**: 2.4+
- **Java**: 8 bytecode (runs on JDK 21+ for development)

## Tests

```bash
./gradlew :ic-crypto-fee:test
```

Test vectors under `src/test/resources/fee-vectors/` cover multi-chunk,
empty-file, exact-multiple, multi-recipient, and kidless-recipient blobs
produced by the Go and TypeScript FEE implementations.

## License

Apache-2.0
