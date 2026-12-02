package dev.ic.kotlin.crypto.fee

import dev.ic.kotlin.cbor.CborEncoder
import dev.ic.kotlin.cbor.CborValue
import java.io.File
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class FeeTest {
    private fun resource(bytes: String): ByteArray =
        javaClass.getResourceAsStream(bytes)!!.readBytes()

    private fun hex(s: String): ByteArray = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun metaText(name: String): String =
        javaClass.getResourceAsStream("/fee-vectors/$name/meta.json")!!.bufferedReader().readText()

    private fun metaString(meta: String, key: String): String {
        val m = Regex("\"$key\"\\s*:\\s*\"([^\"]*)\"").find(meta)
        return m?.groupValues?.get(1) ?: error("missing $key in meta")
    }

    private fun cekOf(name: String): ByteArray = hex(metaString(metaText(name), "cek_hex"))

    private fun randomBytes(n: Int): ByteArray = ByteArray(n) { (it * 31 + 7).toByte() }

    // ---- go-fee / filecoin-encryption-envelope cross-implementation vectors ----

    @Test
    fun goFeeVectorsFullDecrypt() {
        for (name in listOf("empty-file-go", "exact-multiple-go", "kidless-recipient-go", "multi-chunk-go", "multi-chunk-ts", "multi-recipient-go")) {
            val blob = resource("/fee-vectors/$name/blob.bin")
            val plaintext = resource("/fee-vectors/$name/plaintext.bin")
            assertContentEquals(plaintext, Fee.decryptBlobWithCek(blob, cekOf(name)), "full decrypt $name")
        }
    }

    @Test
    fun goFeeVectorsRangeDecrypt() {
        for (name in listOf("multi-chunk-go", "multi-chunk-ts", "exact-multiple-go")) {
            val blob = resource("/fee-vectors/$name/blob.bin")
            val plaintext = resource("/fee-vectors/$name/plaintext.bin")
            val cek = cekOf(name)
            val src = BytesFeeRangeSource(blob)
            assertContentEquals(plaintext.copyOfRange(100, 5100), Fee.decryptRangeWithCek(src, 100, 5000, cek), "range $name")
            assertContentEquals(plaintext.copyOfRange(0, 1), Fee.decryptRangeWithCek(src, 0, 1, cek), "one byte $name")
            val tail = plaintext.size - 37
            assertContentEquals(plaintext.copyOfRange(tail, plaintext.size), Fee.decryptRangeWithCek(src, tail, 37, cek), "tail $name")
        }
    }

    @Test
    fun goFeeVectorsA256kwUnwrap() {
        for (name in listOf("multi-recipient-go", "kidless-recipient-go")) {
            val blob = resource("/fee-vectors/$name/blob.bin")
            val meta = metaText(name)
            // Extract the a256kw KEK (only occurrence in both fixtures).
            val kek = hex(metaString(meta, "a256kw_kek_hex"))
            val cek = Fee.parseEnvelope(blob).unwrapCek(kek)
            assertContentEquals(cekOf(name), cek, "unwrap $name")
        }
    }

    @Test
    fun multiRecipientX25519UnwrapAndDecrypt() {
        val blob = resource("/fee-vectors/multi-recipient-go/blob.bin")
        val plaintext = resource("/fee-vectors/multi-recipient-go/plaintext.bin")
        val meta = metaText("multi-recipient-go")
        val priv = hex(metaString(meta, "tenant_x25519_priv_hex"))
        val kid = hex(metaString(meta, "kid_hex"))
        val env = Fee.parseEnvelope(blob)
        assertEquals(1, env.ecdhRecipients.size)
        assertContentEquals(kid, env.ecdhRecipients[0].kid)
        assertContentEquals(cekOf("multi-recipient-go"), env.unwrapCekX25519(priv, kid))
        assertContentEquals(plaintext, Fee.decryptBlobWithX25519(blob, priv, kid))
        val wrongPriv = ByteArray(32) { 0x42 }
        val ex = assertFailsWith<IllegalStateException> {
            Fee.decryptBlobWithX25519(blob, wrongPriv)
        }
        assertTrue(ex.message!!.contains("No ECDH-ES"))
    }

    @Test
    fun isFeeBlobDetectsEnvelope() {
        assertTrue(Fee.isFeeBlob(resource("/fee-vectors/multi-chunk-go/blob.bin")))
        assertTrue(!Fee.isFeeBlob("not a fee blob".toByteArray()))
    }

    @Test
    fun fileRangeSourceDecrypts() {
        val blob = resource("/fee-vectors/multi-chunk-go/blob.bin")
        val plaintext = resource("/fee-vectors/multi-chunk-go/plaintext.bin")
        val tmp = File.createTempFile("fee-range-", ".bin")
        try {
            tmp.writeBytes(blob)
            val sliced = Fee.decryptRangeWithCek(FileFeeRangeSource(tmp), 100, 5000, cekOf("multi-chunk-go"))
            assertContentEquals(plaintext.copyOfRange(100, 5100), sliced)
        } finally {
            tmp.delete()
        }
    }

    @Test
    fun tamperedCiphertextFails() {
        val blob = resource("/fee-vectors/multi-chunk-go/blob.bin").copyOf()
        blob[blob.size - 1] = (blob[blob.size - 1].toInt() xor 1).toByte()
        val ex = assertFailsWith<IllegalStateException> {
            Fee.decryptBlobWithCek(blob, cekOf("multi-chunk-go"))
        }
        assertTrue(ex.message!!.contains("verification failed"))
    }

    @Test
    fun wrongCekFailsAndZeroCekRejected() {
        val blob = resource("/fee-vectors/multi-chunk-go/blob.bin")
        assertFailsWith<IllegalStateException> { Fee.decryptBlobWithCek(blob, randomBytes(32)) }
        val zero = ByteArray(32)
        assertFailsWith<IllegalArgumentException> { Fee.decryptBlobWithCek(blob, zero) }
    }

    // ---- Scheme 1 (alg 3) synthetic round-trips ----

    private fun buildScheme1Blob(plaintext: ByteArray, tag: Int, kek: ByteArray? = null): Pair<ByteArray, ByteArray> {
        val cek = randomBytes(32)
        val iv = randomBytes(12)
        val prot = CborEncoder.encode(
            CborValue.CborMap(
                linkedMapOf(
                    CborValue.CborUnsigned(1) to CborValue.CborUnsigned(3),
                    CborValue.CborUnsigned(16) to CborValue.CborTextString(Fee.TYP_FEE),
                    CborValue.CborUnsigned(5) to CborValue.CborByteString(iv),
                )
            )
        )
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        if (tag == 96) {
            val context = "Encrypt"
            val aad = FeeCrypto.buildAad(context, prot)
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, iv))
            cipher.updateAAD(aad)
            val ct = cipher.doFinal(plaintext)
            val wrapped = FeeCrypto.aesKeyWrap(requireNotNull(kek), cek)
            val recip = CborValue.CborArray(
                listOf(
                    CborValue.CborByteString(ByteArray(0)),
                    CborValue.CborMap(
                        linkedMapOf(
                            CborValue.CborUnsigned(1) to CborValue.CborNegative(-5),
                            CborValue.CborUnsigned(4) to CborValue.CborByteString("s1-kid".toByteArray()),
                        )
                    ),
                    CborValue.CborByteString(wrapped),
                )
            )
            val env = CborEncoder.encode(
                CborValue.CborTag(96, CborValue.CborArray(listOf(
                    CborValue.CborByteString(prot),
                    CborValue.CborMap(emptyMap()),
                    CborValue.CborNull,
                    CborValue.CborArray(listOf(recip)),
                )))
            )
            return (env + ct) to cek
        }
        val aad = FeeCrypto.buildAad("Encrypt0", prot)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(plaintext)
        val env = CborEncoder.encode(
            CborValue.CborTag(16, CborValue.CborArray(listOf(
                CborValue.CborByteString(prot),
                CborValue.CborMap(emptyMap()),
                CborValue.CborNull,
            )))
        )
        return (env + ct) to cek
    }

    @Test
    fun scheme1Tag16AndTag96FullAndRangeDecrypt() {
        val plaintext = "Scheme 1 single-shot AES-256-GCM interoperability payload!".toByteArray().repeat(20)
        val (blob16, cek16) = buildScheme1Blob(plaintext, tag = 16)
        assertContentEquals(plaintext, Fee.decryptBlobWithCek(blob16, cek16))
        assertContentEquals(
            plaintext.copyOfRange(10, 65),
            Fee.decryptRangeWithCek(BytesFeeRangeSource(blob16), 10, 55, cek16),
        )
        val kek = randomBytes(32)
        val (blob96, _) = buildScheme1Blob(plaintext, tag = 96, kek = kek)
        assertContentEquals(plaintext, Fee.decryptBytesWithKek(blob96, kek))
        assertContentEquals(
            plaintext.copyOfRange(20, 120),
            Fee.decryptRangeWithKek(BytesFeeRangeSource(blob96), 20, 100, kek),
        )
    }

    @Test
    fun scheme1ForbidsScheme2Headers() {
        val iv12 = randomBytes(12)
        // chunk_size (-1) forbidden in Scheme 1
        val protChunk = CborEncoder.encode(
            CborValue.CborMap(
                linkedMapOf(
                    CborValue.CborUnsigned(1) to CborValue.CborUnsigned(3),
                    CborValue.CborUnsigned(16) to CborValue.CborTextString(Fee.TYP_FEE),
                    CborValue.CborUnsigned(5) to CborValue.CborByteString(iv12),
                    CborValue.CborNegative(-1) to CborValue.CborUnsigned(4096),
                )
            )
        )
        val recip = CborValue.CborArray(
            listOf(
                CborValue.CborByteString(ByteArray(0)),
                CborValue.CborMap(linkedMapOf(CborValue.CborUnsigned(1) to CborValue.CborNegative(-5))),
                CborValue.CborByteString(ByteArray(40)),
            )
        )
        val envChunk = CborEncoder.encode(
            CborValue.CborTag(96, CborValue.CborArray(listOf(
                CborValue.CborByteString(protChunk),
                CborValue.CborMap(emptyMap()),
                CborValue.CborNull,
                CborValue.CborArray(listOf(recip)),
            )))
        )
        val ex1 = assertFailsWith<IllegalArgumentException> { Fee.parseEnvelope(envChunk) }
        assertTrue(ex1.message!!.contains("forbids chunk_size"))

        // plaintext_length (-65789) forbidden in Scheme 1
        val protPlen = CborEncoder.encode(
            CborValue.CborMap(
                linkedMapOf(
                    CborValue.CborUnsigned(1) to CborValue.CborUnsigned(3),
                    CborValue.CborUnsigned(16) to CborValue.CborTextString(Fee.TYP_FEE),
                    CborValue.CborUnsigned(5) to CborValue.CborByteString(iv12),
                    CborValue.CborNegative(-65789) to CborValue.CborUnsigned(100),
                )
            )
        )
        val envPlen = CborEncoder.encode(
            CborValue.CborTag(96, CborValue.CborArray(listOf(
                CborValue.CborByteString(protPlen),
                CborValue.CborMap(emptyMap()),
                CborValue.CborNull,
                CborValue.CborArray(listOf(recip)),
            )))
        )
        val ex2 = assertFailsWith<IllegalArgumentException> { Fee.parseEnvelope(envPlen) }
        assertTrue(ex2.message!!.contains("forbids plaintext_length"))

        // 7-byte IV rejected in Scheme 1
        val protIv7 = CborEncoder.encode(
            CborValue.CborMap(
                linkedMapOf(
                    CborValue.CborUnsigned(1) to CborValue.CborUnsigned(3),
                    CborValue.CborUnsigned(16) to CborValue.CborTextString(Fee.TYP_FEE),
                    CborValue.CborUnsigned(5) to CborValue.CborByteString(ByteArray(7)),
                )
            )
        )
        val envIv7 = CborEncoder.encode(
            CborValue.CborTag(96, CborValue.CborArray(listOf(
                CborValue.CborByteString(protIv7),
                CborValue.CborMap(emptyMap()),
                CborValue.CborNull,
                CborValue.CborArray(listOf(recip)),
            )))
        )
        val ex3 = assertFailsWith<IllegalArgumentException> { Fee.parseEnvelope(envIv7) }
        assertTrue(ex3.message!!.contains("12-byte iv"))
    }

    // ---- strict FRC-0120 CBOR parser validation ----

    @Test
    fun strictCborRejectsIndefiniteLength() {
        val indef = byteArrayOf(0xD8.toByte(), 0x60, 0x9F.toByte(), 0x40, 0xA0.toByte(), 0xF6.toByte(), 0x80.toByte(), 0xFF.toByte())
        val ex = assertFailsWith<IllegalArgumentException> { Fee.parseEnvelope(indef) }
        assertTrue(ex.message!!.contains("Indefinite-length CBOR"))
    }

    @Test
    fun strictCborRejectsNonMinimalInteger() {
        val nonMin = byteArrayOf(0xD9.toByte(), 0x00, 0x60, 0x83.toByte(), 0x40, 0xA0.toByte(), 0xF6.toByte())
        val ex = assertFailsWith<IllegalArgumentException> { Fee.parseEnvelope(nonMin) }
        assertTrue(ex.message!!.contains("Non-minimal CBOR"))
    }

    @Test
    fun strictCborRejectsFloats() {
        val base = randomBytes(7)
        val prot = CborEncoder.encode(
            CborValue.CborMap(
                linkedMapOf(
                    CborValue.CborUnsigned(1) to CborValue.CborNegative(-65793),
                    CborValue.CborUnsigned(16) to CborValue.CborTextString(Fee.TYP_FEE),
                    CborValue.CborUnsigned(5) to CborValue.CborByteString(base),
                    CborValue.CborNegative(-1) to CborValue.CborUnsigned(4096),
                    CborValue.CborNegative(-65792) to CborValue.CborMap(
                        linkedMapOf(CborValue.CborTextString("score") to CborValue.CborFloat(1.5))
                    ),
                )
            )
        )
        val recip = CborValue.CborArray(
            listOf(
                CborValue.CborByteString(ByteArray(0)),
                CborValue.CborMap(linkedMapOf(CborValue.CborUnsigned(1) to CborValue.CborNegative(-5))),
                CborValue.CborByteString(ByteArray(40)),
            )
        )
        val blob = CborEncoder.encode(
            CborValue.CborTag(96, CborValue.CborArray(listOf(
                CborValue.CborByteString(prot),
                CborValue.CborMap(emptyMap()),
                CborValue.CborNull,
                CborValue.CborArray(listOf(recip)),
            )))
        )
        val ex = assertFailsWith<IllegalArgumentException> { Fee.parseEnvelope(blob) }
        assertTrue(ex.message!!.contains("floating-point"))
    }

    @Test
    fun strictCborRejectsDuplicateAcrossProtectedAndUnprotected() {
        val base = randomBytes(7)
        val prot = CborEncoder.encode(
            CborValue.CborMap(
                linkedMapOf(
                    CborValue.CborUnsigned(1) to CborValue.CborNegative(-65793),
                    CborValue.CborUnsigned(16) to CborValue.CborTextString(Fee.TYP_FEE),
                    CborValue.CborUnsigned(5) to CborValue.CborByteString(base),
                    CborValue.CborNegative(-1) to CborValue.CborUnsigned(4096),
                    CborValue.CborUnsigned(4) to CborValue.CborByteString("kid1".toByteArray()),
                )
            )
        )
        val recip = CborValue.CborArray(
            listOf(
                CborValue.CborByteString(ByteArray(0)),
                CborValue.CborMap(linkedMapOf(CborValue.CborUnsigned(1) to CborValue.CborNegative(-5))),
                CborValue.CborByteString(ByteArray(40)),
            )
        )
        val blob = CborEncoder.encode(
            CborValue.CborTag(96, CborValue.CborArray(listOf(
                CborValue.CborByteString(prot),
                CborValue.CborMap(linkedMapOf(CborValue.CborUnsigned(4) to CborValue.CborByteString("kid1".toByteArray()))),
                CborValue.CborNull,
                CborValue.CborArray(listOf(recip)),
            )))
        )
        val ex = assertFailsWith<IllegalArgumentException> { Fee.parseEnvelope(blob) }
        assertTrue(ex.message!!.contains("Duplicate header labels across protected/unprotected"))
    }

    @Test
    fun strictCborRejectsNestedRecipientsAndForbiddenEcdhParams() {
        val base = randomBytes(7)
        val prot = CborEncoder.encode(
            CborValue.CborMap(
                linkedMapOf(
                    CborValue.CborUnsigned(1) to CborValue.CborNegative(-65793),
                    CborValue.CborUnsigned(16) to CborValue.CborTextString(Fee.TYP_FEE),
                    CborValue.CborUnsigned(5) to CborValue.CborByteString(base),
                    CborValue.CborNegative(-1) to CborValue.CborUnsigned(4096),
                )
            )
        )
        val nestedRecip = CborValue.CborArray(
            listOf(
                CborValue.CborByteString(ByteArray(0)),
                CborValue.CborMap(linkedMapOf(CborValue.CborUnsigned(1) to CborValue.CborNegative(-5))),
                CborValue.CborByteString(ByteArray(40)),
                CborValue.CborArray(emptyList()),
            )
        )
        val envNested = CborEncoder.encode(
            CborValue.CborTag(96, CborValue.CborArray(listOf(
                CborValue.CborByteString(prot),
                CborValue.CborMap(emptyMap()),
                CborValue.CborNull,
                CborValue.CborArray(listOf(nestedRecip)),
            )))
        )
        val ex1 = assertFailsWith<IllegalArgumentException> { Fee.parseEnvelope(envNested) }
        assertTrue(ex1.message!!.contains("Nested COSE_recipient"))

        val rProt = CborEncoder.encode(
            CborValue.CborMap(linkedMapOf(CborValue.CborUnsigned(1) to CborValue.CborNegative(-31)))
        )
        val epk = CborValue.CborMap(
            linkedMapOf(
                CborValue.CborUnsigned(1) to CborValue.CborUnsigned(1),
                CborValue.CborNegative(-1) to CborValue.CborUnsigned(4),
                CborValue.CborNegative(-2) to CborValue.CborByteString(randomBytes(32)),
            )
        )
        val badEcdh = CborValue.CborArray(
            listOf(
                CborValue.CborByteString(rProt),
                CborValue.CborMap(
                    linkedMapOf(
                        CborValue.CborNegative(-1) to epk,
                        CborValue.CborNegative(-20) to CborValue.CborByteString("salt".toByteArray()),
                    )
                ),
                CborValue.CborByteString(ByteArray(40)),
            )
        )
        val envBad = CborEncoder.encode(
            CborValue.CborTag(96, CborValue.CborArray(listOf(
                CborValue.CborByteString(prot),
                CborValue.CborMap(emptyMap()),
                CborValue.CborNull,
                CborValue.CborArray(listOf(badEcdh)),
            )))
        )
        val ex2 = assertFailsWith<IllegalArgumentException> { Fee.parseEnvelope(envBad) }
        assertTrue(ex2.message!!.contains("Salt (-20)"))
    }

    // ---- primitive test vectors (independent of the code under test) ----

    @Test
    fun rfc3394KnownAnswer() {
        // Generated with Python `cryptography` (RFC 3394) for kek=00..1f, cek=20..3f.
        val kek = ByteArray(32) { it.toByte() }
        val cek = ByteArray(32) { (it + 32).toByte() }
        val wrapped = hex("04f8a3c3c302d3b0b7e94b14dcf85ad1da69cd74056ed7907d3cb49fb27799a4104db058f2901adb")
        assertContentEquals(cek, FeeCrypto.aesKeyUnwrap(kek, wrapped))
        assertContentEquals(wrapped, FeeCrypto.aesKeyWrap(kek, cek))
    }

    @Test
    fun x25519KnownAnswer() {
        // Generated with Python `cryptography` for priv 00..1f / 20..3f.
        val alicePriv = ByteArray(32) { it.toByte() }
        val bobPriv = ByteArray(32) { (it + 32).toByte() }
        val alicePub = hex("8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f")
        val bobPub = hex("358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254")
        val shared = hex("9663aa1da97e848a914a436d04163dfbb89178f107f1b5b77ed3854203382854")
        assertContentEquals(shared, X25519.scalarMult(alicePriv, bobPub))
        assertContentEquals(shared, X25519.scalarMult(bobPriv, alicePub))
    }

    @Test
    fun rangeOutOfBoundsFails() {
        val blob = resource("/fee-vectors/multi-chunk-go/blob.bin")
        val ex = assertFailsWith<IllegalArgumentException> {
            Fee.decryptRangeWithCek(BytesFeeRangeSource(blob), 16000, 500, cekOf("multi-chunk-go"))
        }
        assertTrue(ex.message!!.contains("exceeds plaintext size"))
    }

    private fun ByteArray.repeat(n: Int): ByteArray = ByteArray(size * n).also { out ->
        for (i in 0 until n) System.arraycopy(this, 0, out, i * size, size)
    }
}




