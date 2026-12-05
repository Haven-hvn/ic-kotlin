# ic-kotlin

[![ic-kotlin](https://img.shields.io/maven-central/v/io.github.haven-hvn/ic-agent)](https://central.sonatype.com/artifact/io.github.haven-hvn/ic-agent)

A Kotlin/Android library for building on the Internet Computer.
Client-side scope: talk to canisters, verify replies, and decrypt
vetKeys-encrypted content on-device.

## Quick start — five lines

```kotlin
val agent = IcAgent(OkHttpTransport("https://ic0.app", OkHttpClient()))
val canisterId = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")
val arg = CandidEncoder.encode(listOf(CandidText("World")))
val reply = agent.call(canisterId, "greet", arg) as Reply.Replied
println(CandidDecoder.decode(reply.arg))
```

## vetKD decrypt example

```kotlin
// 1. Obtain keys from the canister
val tsk = TransportSecretKey.fromSeed(secureRandomBytes(32))
val dpkBytes: ByteArray = /* vetkd_public_key response */
val ekBytes: ByteArray = /* vetkd_derive_key response (encrypted) */

// 2. Parse and decrypt
val dpk = DerivedPublicKey.deserialize(dpkBytes)
val ek = EncryptedVetKey.deserialize(ekBytes)
val vetKey = ek.decryptAndVerify(tsk, dpk, derivationInput)

// 3. Derive a symmetric key or decrypt IBE ciphertext
val aesKey = vetKey.deriveSymmetricKey("my-app-encryption", 32)

// IBE decryption
val ciphertext = IbeCiphertext.deserialize(encryptedBytes)
val plaintext = ciphertext.decrypt(vetKey)
```

## FEE (FRC-0120) decrypt example

`ic-crypto-fee` is an independent Kotlin implementation of
[FRC-0120](https://github.com/filecoin-project/FIPs/blob/master/FRCs/frc-0120.md).
Unwrap the gate's `encryptedAesKey` to a 32-byte KEK with vetKD (above), then
decrypt the FEE blob. Works for Scheme 2 (STREAM) and Scheme 1, A256KW and
X25519 ECDH-ES recipients, plus O(chunk_size) byte-range decryption.

```kotlin
// kek: 32-byte VetKD-unwrapped KEK; blob: COSE envelope || ciphertext
val plaintext = Fee.decryptBytesWithKek(blob, kek)

// Peek without decrypting, or read a byte range (seekable, Scheme 2):
val env = Fee.parseEnvelope(blob)
val slice = Fee.decryptRangeWithKek(BytesFeeRangeSource(blob), 100, 5000, kek)
```

## Installation

Add one line to `app/build.gradle.kts`:

```kotlin
implementation("io.github.haven-hvn:ic-kotlin:0.3.0")
```

Or use the BOM for per-module control:

```kotlin
implementation(platform("io.github.haven-hvn:ic-kotlin-bom:0.3.0"))
implementation("io.github.haven-hvn:ic-agent")
implementation("io.github.haven-hvn:ic-crypto-vetkd")
implementation("io.github.haven-hvn:ic-crypto-fee")
```

## Modules

| Module | Description |
|--------|-------------|
| `ic-agent` | HTTP transport, CBOR envelopes, request-id, call/query |
| `ic-candid` | Candid encode/decode, Principal |
| `ic-cbor` | Minimal canonical CBOR codec |
| `ic-crypto-bls12381` | BLS12-381 field tower, curves, pairing, hash-to-G1 |
| `ic-crypto-vetkd` | vetKD decrypt: TransportSecretKey, EncryptedVetKey, IBE |
| `ic-crypto-fee` | FEE (FRC-0120) aligned decryption: Scheme 1/2, A256KW + X25519 |
| `ic-crypto-certification` | Certificate parsing + BLS threshold sig verification |
| `ic-android-adapters` | SecureRandom, dispatcher wrappers |
| `ic-kotlin` | Umbrella — one dependency gets everything |
| `ic-kotlin-bom` | Version-alignment platform |

## Requirements

- **minSdk**: 24 (Android 7.0+)
- **Kotlin**: 2.4+
- **Java**: 8 bytecode (runs on JDK 21+ for development)

## License

Apache-2.0
