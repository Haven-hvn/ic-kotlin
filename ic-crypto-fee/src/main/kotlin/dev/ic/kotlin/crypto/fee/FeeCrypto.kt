package dev.ic.kotlin.crypto.fee

import dev.ic.kotlin.cbor.CborEncoder
import dev.ic.kotlin.cbor.CborValue
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Internal cryptographic primitives for FEE (FRC-0120) decryption. */
internal object FeeCrypto {
    const val TAG_LEN: Int = 16
    const val GCM_TAG_BITS: Int = 128

    private val AIV: ByteArray = byteArrayOf(
        0xA6.toByte(), 0xA6.toByte(), 0xA6.toByte(), 0xA6.toByte(),
        0xA6.toByte(), 0xA6.toByte(), 0xA6.toByte(), 0xA6.toByte(),
    )

    fun zeroize(buf: ByteArray) {
        buf.fill(0)
    }

    // ---- AES-256-GCM ----

    fun aesGcmDecrypt(key: ByteArray, nonce: ByteArray, ciphertextAndTag: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertextAndTag)
    }

    fun aesGcmEncrypt(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    // ---- RFC 3394 AES Key Wrap (A256KW; unwraps a 32-byte CEK) ----
    //
    // Each ECB step operates on the 16-byte block (A || B_i): AES-ECB encrypts
    // 16-byte blocks, so the A half must ride along. A is carried across the
    // rounds as the high half with the RFC 3394 counter XOR.

    /** Unwraps [wrapped] under [kek] per RFC 3394 §2.2.2 (indexed form). */
    fun aesKeyUnwrap(kek: ByteArray, wrapped: ByteArray): ByteArray {
        require(kek.size == 32) { "KEK must be 32 bytes" }
        require(wrapped.isNotEmpty() && wrapped.size % 8 == 0 && wrapped.size >= 16) {
            "Wrapped key must be a non-empty multiple of 8 bytes"
        }
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(kek, "AES"))
        val n = wrapped.size / 8 - 1
        var a = wrapped.copyOfRange(0, 8)
        val b = Array(n) { i -> wrapped.copyOfRange(8 + i * 8, 8 + i * 8 + 8) }
        // RFC 3394 indexed unwrap: B = AES-1(K, (A ^ t) | R[i]), t = n*j + i.
        // The counter XOR applies to the INPUT half (unlike wrap, which XORs
        // the output MSB); swapping the two is the classic RFC 3394 bug.
        for (j in 5 downTo 0) {
            for (i in n downTo 1) {
                val t = (n * j + i).toLong()
                val block = ByteArray(16)
                System.arraycopy(xor8(a, longToBytesBe(t)), 0, block, 0, 8)
                System.arraycopy(b[i - 1], 0, block, 8, 8)
                val dec = cipher.doFinal(block)
                a = dec.copyOfRange(0, 8)
                b[i - 1] = dec.copyOfRange(8, 16)
            }
        }
        if (!a.contentEquals(AIV)) {
            throw IllegalStateException("AES Key Unwrap integrity check failed")
        }
        val out = ByteArray(wrapped.size - 8)
        for (i in 0 until n) {
            System.arraycopy(b[i], 0, out, i * 8, 8)
        }
        return out
    }

    /** Wraps [plaintext] under [kek] per RFC 3394 §2.2.1 (used by tests). */
    fun aesKeyWrap(kek: ByteArray, plaintext: ByteArray): ByteArray {
        require(kek.size == 32) { "KEK must be 32 bytes" }
        require(plaintext.isNotEmpty() && plaintext.size % 8 == 0) {
            "Plaintext key must be a non-empty multiple of 8 bytes"
        }
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(kek, "AES"))
        val n = plaintext.size / 8
        var a = AIV.copyOf()
        val b = Array(n) { i -> plaintext.copyOfRange(i * 8, i * 8 + 8) }
        // RFC 3394 indexed wrap: B = AES(K, A | R[i]); A = MSB(B) ^ t; R[i] = LSB(B).
        for (j in 0..5) {
            for (i in 1..n) {
                val block = ByteArray(16)
                System.arraycopy(a, 0, block, 0, 8)
                System.arraycopy(b[i - 1], 0, block, 8, 8)
                val enc = cipher.doFinal(block)
                val msb = enc.copyOfRange(0, 8)
                val lsb = enc.copyOfRange(8, 16)
                b[i - 1] = lsb
                a = xor8(msb, longToBytesBe((n * j + i).toLong()))
            }
        }
        val out = ByteArray(8 + plaintext.size)
        System.arraycopy(a, 0, out, 0, 8)
        for (i in 0 until n) {
            System.arraycopy(b[i], 0, out, 8 + i * 8, 8)
        }
        return out
    }

    private fun xor8(x: ByteArray, y: ByteArray): ByteArray {
        require(x.size == 8 && y.size == 8)
        return ByteArray(8) { i -> (x[i].toInt() xor y[i].toInt()).toByte() }
    }

    private fun longToBytesBe(v: Long): ByteArray {
        val out = ByteArray(8)
        for (i in 0 until 8) {
            out[i] = ((v ushr (8 * (7 - i))) and 0xff).toByte()
        }
        return out
    }

    // ---- HKDF-SHA-256 (RFC 5869) ----

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, outputLen: Int): ByteArray {
        val effectiveSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val prk = hmacSha256(effectiveSalt, ikm)
        val n = (outputLen + 31) / 32
        require(n <= 255) { "HKDF output length too large" }
        val okm = ByteArray(outputLen)
        var tPrev = ByteArray(0)
        var offset = 0
        for (i in 1..n) {
            tPrev = hmacSha256(prk, tPrev + info + byteArrayOf(i.toByte()))
            val toCopy = minOf(32, outputLen - offset)
            System.arraycopy(tPrev, 0, okm, offset, toCopy)
            offset += toCopy
        }
        return okm
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    // ---- CBOR builders (AAD + COSE_KDF_Context) ----

    fun buildAad(context: String, protectedBytes: ByteArray): ByteArray =
        CborEncoder.encode(
            CborValue.CborArray(
                listOf(
                    CborValue.CborTextString(context),
                    CborValue.CborByteString(protectedBytes),
                    CborValue.CborByteString(ByteArray(0)),
                )
            )
        )

    fun buildKdfInfo(recipientProtectedBytes: ByteArray): ByteArray =
        CborEncoder.encode(
            CborValue.CborArray(
                listOf(
                    CborValue.CborNegative(-5L),
                    CborValue.CborArray(List(3) { CborValue.CborNull }),
                    CborValue.CborArray(List(3) { CborValue.CborNull }),
                    CborValue.CborArray(
                        listOf(
                            CborValue.CborUnsigned(256L),
                            CborValue.CborByteString(recipientProtectedBytes),
                        )
                    ),
                )
            )
        )

    // ---- STREAM chunk nonce (FRC-0120 Scheme 2) ----

    const val MAX_STREAM_CHUNKS: Long = 0xffff_ffffL

    fun chunkNonce(baseNonce7: ByteArray, index: Int, last: Boolean): ByteArray =
        chunkNonce(baseNonce7, index.toLong() and 0xffff_ffffL, last)

    fun chunkNonce(baseNonce7: ByteArray, index: Long, last: Boolean): ByteArray {
        require(baseNonce7.size == 7) { "Scheme 2 base nonce must be 7 bytes" }
        require(index in 0L until MAX_STREAM_CHUNKS) {
            "Scheme 2 chunk index must fit in uint32 (0..${MAX_STREAM_CHUNKS - 1}), got $index"
        }
        val out = ByteArray(12)
        System.arraycopy(baseNonce7, 0, out, 0, 7)
        out[7] = ((index ushr 24) and 0xff).toByte()
        out[8] = ((index ushr 16) and 0xff).toByte()
        out[9] = ((index ushr 8) and 0xff).toByte()
        out[10] = (index and 0xff).toByte()
        out[11] = if (last) 0x01 else 0x00
        return out
    }

    fun chunkCount(plaintextSize: Int, chunkSize: Int): Int =
        chunkCount(plaintextSize.toLong(), chunkSize).toInt()

    fun chunkCount(plaintextSize: Long, chunkSize: Int): Long {
        require(plaintextSize >= 0L) { "plaintext size must be non-negative" }
        if (plaintextSize == 0L) return 1L
        val cs = chunkSize.toLong()
        val count = ((plaintextSize - 1L) / cs) + 1L
        if (count > MAX_STREAM_CHUNKS) {
            throw IllegalArgumentException(
                "Scheme 2 chunk count $count exceeds FRC-0120 limit $MAX_STREAM_CHUNKS"
            )
        }
        return count
    }

    /** Returns (chunkCount, lastChunkCiphertextLength). */
    fun layout(ciphertextLength: Int, chunkSize: Int): Pair<Int, Int> {
        val (count, lastLen) = layout(ciphertextLength.toLong(), chunkSize)
        return count.toInt() to lastLen
    }

    /** Returns (chunkCount, lastChunkCiphertextLength) for a 64-bit ciphertext length. */
    fun layout(ciphertextLength: Long, chunkSize: Int): Pair<Long, Int> {
        if (ciphertextLength < TAG_LEN) {
            throw IllegalArgumentException("Ciphertext too short (minimum one 16-byte tag)")
        }
        val stride = (chunkSize + TAG_LEN).toLong()
        val chunkCount = ((ciphertextLength - 1L) / stride) + 1L
        if (chunkCount > MAX_STREAM_CHUNKS) {
            throw IllegalArgumentException(
                "Scheme 2 chunk count $chunkCount exceeds FRC-0120 limit $MAX_STREAM_CHUNKS"
            )
        }
        val lastLen = (ciphertextLength - (chunkCount - 1L) * stride).toInt()
        if (lastLen < TAG_LEN) throw IllegalArgumentException("Final chunk shorter than its authentication tag")
        if (lastLen == TAG_LEN && chunkCount != 1L) {
            throw IllegalArgumentException("Trailing empty chunk after full chunks is not a valid encoding")
        }
        return chunkCount to lastLen
    }
}
