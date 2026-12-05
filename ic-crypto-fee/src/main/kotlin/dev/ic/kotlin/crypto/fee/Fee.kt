package dev.ic.kotlin.crypto.fee

import dev.ic.kotlin.cbor.CborValue
import java.io.File
import java.io.RandomAccessFile
import javax.crypto.AEADBadTagException

/**
 * Filecoin Encryption Envelope (FEE, FRC-0120) decryption.
 *
 * An independent Android/JVM implementation of FRC-0120. Wire format:
 * `blob = COSE envelope (CBOR, tag 96 COSE_Encrypt or tag 16
 * COSE_Encrypt0) || detached ciphertext`.
 *
 * - Scheme 2 (`-65793`, chunked AES-256-GCM STREAM, 7-byte base nonce) for
 *   full, streaming and O(chunk_size) byte-range decryption.
 * - Scheme 1 (`3`, single-shot AES-256-GCM, 12-byte IV) for full and sliced
 *   range decryption; interop with `filecoin-encryption-envelope` (TS) and
 *   `filecoin-project/go-fee`.
 * - COSE recipients: A256KW (alg `-5`) and ECDH-ES + A256KW over X25519
 *   (alg `-31`).
 * - Strict RFC 8949 / FRC-0120 CBOR envelope validation (see [StrictCbor]).
 *
 * Key-management boundary: the VetKD KEK that wraps each file's fresh
 * per-file CEK is obtained by the caller (e.g. via `ic-crypto-vetkd`
 * IBE decryption of the gate's `encryptedAesKey`), then passed to
 * [Fee.decryptBytesWithKek] / [Fee.decryptRangeWithKek]. This module never
 * talks to canisters, never caches VetKeys, and never touches gate metadata
 * (modes 1/3/4); those stay in the caller and its application layer.
 */
public object Fee {
    public const val ALG_A256GCM: Long = 3L
    public const val ALG_STREAM: Long = -65793L
    public const val ALG_A256KW: Long = -5L
    public const val ALG_ECDH_ES_A256KW: Long = -31L
    public const val TYP_FEE: String = "application/vnd.filecoin-encryption+cose"
    // 260,080: 4 STREAM chunks per foc fr32 block (stride 260,096 * 4 = 1,040,384).
    public const val DEFAULT_CHUNK_SIZE: Int = 260080
    public const val MIN_CHUNK_SIZE: Int = 4096
    public const val MAX_CHUNK_SIZE: Int = 16777216

    private const val TAG_ENCRYPT: Int = 96
    private const val TAG_ENCRYPT0: Int = 16
    private const val MAX_ENVELOPE_BYTES: Int = 1024 * 1024
    private const val MAX_RECIPIENTS: Int = 16

    private const val LBL_ALG: Long = 1
    private const val LBL_CRIT: Long = 2
    private const val LBL_CTY: Long = 3
    private const val LBL_KID: Long = 4
    private const val LBL_IV: Long = 5
    private const val LBL_PARTIAL_IV: Long = 6
    private const val LBL_TYP: Long = 16
    private const val LBL_CHUNK_SIZE: Long = -1
    private const val LBL_PLAINTEXT_LENGTH: Long = -65789
    private const val LBL_APP_METADATA: Long = -65792

    private val FEE_CONTENT_LABELS: Set<Long> = setOf(
        LBL_ALG, LBL_IV, LBL_TYP, LBL_CHUNK_SIZE, LBL_PLAINTEXT_LENGTH,
        LBL_APP_METADATA, LBL_CRIT, LBL_PARTIAL_IV,
    )
    private val UNDERSTOOD_LABELS: Set<Long> = setOf(
        LBL_ALG, LBL_CTY, LBL_KID, LBL_TYP, LBL_IV,
        LBL_CHUNK_SIZE, LBL_PLAINTEXT_LENGTH, LBL_APP_METADATA, LBL_CRIT,
    )
    private val FORBIDDEN_ECDH_LABELS: Set<Long> = setOf(-20, -21, -22, -23, -24, -25, -26)

    private const val COSE_KEY_KTY: Long = 1
    private const val COSE_KEY_OKP: Long = 1
    private const val COSE_KEY_CRV: Long = -1
    private const val COSE_KEY_X25519: Long = 4
    private const val COSE_KEY_X: Long = -2

    // ---- public decryption surface ----

    /** Parses and validates a FEE envelope from a blob prefix (FRC-0120). */
    public fun parseEnvelope(prefix: ByteArray): FeeEnvelope {
        val (taggedValue, envelopeLength) = StrictCbor.decodePrefix(prefix, 0)
        if (envelopeLength > MAX_ENVELOPE_BYTES) {
            throw IllegalArgumentException("FEE envelope exceeds 1 MiB")
        }
        val tagged = taggedValue as? CborValue.CborTag
            ?: throw IllegalArgumentException("Not a FEE envelope (expected CBOR tag 16 or 96)")
        if (tagged.tag != TAG_ENCRYPT.toLong() && tagged.tag != TAG_ENCRYPT0.toLong()) {
            throw IllegalArgumentException("Not a FEE envelope (expected CBOR tag 16 or 96)")
        }
        val content = tagged.value as? CborValue.CborArray
            ?: throw IllegalArgumentException("COSE_Encrypt / COSE_Encrypt0 value must be an array")
        val items = content.items
        val context: String
        val protectedB: ByteArray
        val unprotected: Map<CborValue, CborValue>
        val recipientsRaw: List<CborValue> = if (tagged.tag == TAG_ENCRYPT.toLong()) {
            if (items.size != 4) throw IllegalArgumentException("COSE_Encrypt must have 4 elements")
            context = "Encrypt"
            protectedB = (items[0] as? CborValue.CborByteString)?.bytes
                ?: throw IllegalArgumentException("Missing protected header")
            if (items[2] != CborValue.CborNull) {
                throw IllegalArgumentException("FEE requires detached payload (ciphertext must be nil)")
            }
            unprotected = (items[1] as? CborValue.CborMap)?.entries
                ?: throw IllegalArgumentException("Unprotected header must be a map")
            val recs = items[3] as? CborValue.CborArray
                ?: throw IllegalArgumentException("Tag 96 requires a non-empty recipients array")
            if (recs.items.isEmpty()) throw IllegalArgumentException("Tag 96 requires a non-empty recipients array")
            if (recs.items.size > MAX_RECIPIENTS) throw IllegalArgumentException("Too many recipients")
            recs.items
        } else {
            if (items.size != 3) throw IllegalArgumentException("COSE_Encrypt0 must have 3 elements")
            context = "Encrypt0"
            protectedB = (items[0] as? CborValue.CborByteString)?.bytes
                ?: throw IllegalArgumentException("Missing protected header")
            if (items[2] != CborValue.CborNull) {
                throw IllegalArgumentException("FEE requires detached payload (ciphertext must be nil)")
            }
            unprotected = (items[1] as? CborValue.CborMap)?.entries
                ?: throw IllegalArgumentException("Unprotected header must be a map")
            emptyList()
        }
        if (protectedB.isEmpty()) throw IllegalArgumentException("Missing protected header")
        if (protectedB.size > MAX_ENVELOPE_BYTES) throw IllegalArgumentException("Protected header exceeds 1 MiB")
        val protected = (StrictCbor.decodeExactly(protectedB, "Protected header") as? CborValue.CborMap)?.entries
            ?: throw IllegalArgumentException("Protected header must be a CBOR map")
        val protectedLabels = protected.keys.mapNotNull { labelName(it) }.toSet()
        val unprotectedLabels = unprotected.keys.mapNotNull { labelName(it) }.toSet()
        val duplicated = protectedLabels intersect unprotectedLabels
        if (duplicated.isNotEmpty()) {
            throw IllegalArgumentException("Duplicate header labels across protected/unprotected: $duplicated")
        }
        if (LBL_PARTIAL_IV in protectedLabels || LBL_PARTIAL_IV in unprotectedLabels) {
            throw IllegalArgumentException("Partial IV (label 6) is forbidden in FEE headers")
        }
        val leaked = unprotectedLabels intersect FEE_CONTENT_LABELS
        if (leaked.isNotEmpty()) {
            throw IllegalArgumentException("FEE content parameters in unprotected header: ${leaked.toList().sorted()}")
        }
        validateCrit(protected)
        val alg = intLabel(protected, LBL_ALG)
            ?: throw IllegalArgumentException("Unsupported FEE alg: ${protected[labelKey(LBL_ALG)] ?: "null"}")
        if (alg != ALG_STREAM && alg != ALG_A256GCM) {
            throw IllegalArgumentException("Unsupported FEE alg: $alg")
        }
        val typ = (protected[labelKey(LBL_TYP)] as? CborValue.CborTextString)?.value
        if (typ != TYP_FEE) throw IllegalArgumentException("Unsupported FEE typ: ${protected[labelKey(LBL_TYP)]}")
        validateContentType(protected)
        validateKidForm(protected, "Protected")
        validateKidForm(unprotected, "Unprotected")
        val iv = (protected[labelKey(LBL_IV)] as? CborValue.CborByteString)?.bytes
        val chunkSize: Int
        val plaintextLengthLong: Long?
        if (alg == ALG_STREAM) {
            if (iv == null || iv.size != 7) {
                throw IllegalArgumentException("Scheme 2 requires a 7-byte base nonce in protected iv")
            }
            if (!protected.containsKey(labelKey(LBL_CHUNK_SIZE))) {
                throw IllegalArgumentException("Scheme 2 requires chunk_size in protected header")
            }
            chunkSize = validateChunkSize(intLabel(protected, LBL_CHUNK_SIZE) ?: -2)
            plaintextLengthLong = intLabel(protected, LBL_PLAINTEXT_LENGTH)
            if (protected.containsKey(labelKey(LBL_PLAINTEXT_LENGTH)) && plaintextLengthLong == null) {
                throw IllegalArgumentException("Invalid plaintext_length in protected header")
            }
            if (plaintextLengthLong != null) {
                if (plaintextLengthLong < 0L) {
                    throw IllegalArgumentException("Invalid plaintext_length in protected header")
                }
                val chunkCount = FeeCrypto.chunkCount(plaintextLengthLong, chunkSize)
                val tagOverhead = FeeCrypto.TAG_LEN.toLong() * chunkCount
                if (Long.MAX_VALUE - plaintextLengthLong < tagOverhead + envelopeLength) {
                    throw IllegalArgumentException("Invalid plaintext_length in protected header: overflows 64-bit blob size")
                }
            }
        } else {
            if (iv == null || iv.size != 12) {
                throw IllegalArgumentException("Scheme 1 (alg 3) requires a 12-byte iv in protected header")
            }
            if (protected.containsKey(labelKey(LBL_CHUNK_SIZE))) {
                throw IllegalArgumentException("Scheme 1 (alg 3) forbids chunk_size (-1) in protected header")
            }
            if (protected.containsKey(labelKey(LBL_PLAINTEXT_LENGTH))) {
                throw IllegalArgumentException("Scheme 1 (alg 3) forbids plaintext_length (-65789) in protected header")
            }
            chunkSize = DEFAULT_CHUNK_SIZE
            plaintextLengthLong = null
        }
        validateAppMetadata(protected)
        val (recipients, ecdhRecipients) = parseRecipients(recipientsRaw)
        if (tagged.tag == TAG_ENCRYPT.toLong() && recipients.isEmpty() && ecdhRecipients.isEmpty()) {
            throw IllegalArgumentException("No supported FEE recipient (A256KW or ECDH-ES+A256KW) found")
        }
        return FeeEnvelope(
            envelopeLength = envelopeLength,
            chunkSize = chunkSize,
            baseNonce = iv.copyOf(),
            plaintextLengthLong = plaintextLengthLong,
            aad = FeeCrypto.buildAad(context, protectedB),
            recipients = recipients,
            alg = alg,
            tag = tagged.tag,
            contentType = protected[labelKey(LBL_CTY)],
            appMetadata = parseAppMetadata(protected),
            ecdhRecipients = ecdhRecipients,
        )
    }

    /** True if [prefix] starts with a parseable FEE envelope. */
    public fun isFeeBlob(prefix: ByteArray): Boolean = try {
        parseEnvelope(prefix)
        true
    } catch (e: Exception) {
        false
    }

    /** Decrypts a whole FEE blob with a known 32-byte CEK. */
    public fun decryptBlobWithCek(blob: ByteArray, cek: ByteArray): ByteArray {
        validateCek(cek)
        val env = parseEnvelope(blob)
        val ciphertext = blob.copyOfRange(env.envelopeLength, blob.size)
        checkPlaintextLength(env, ciphertext.size)
        return decryptAll(env, ciphertext, cek)
    }

    /** Decrypts a whole FEE blob via an X25519 recipient private key (alg `-31`). */
    public fun decryptBlobWithX25519(blob: ByteArray, privateKeyBytes: ByteArray, kid: ByteArray? = null): ByteArray {
        val env = parseEnvelope(blob)
        val cek = env.unwrapCekX25519(privateKeyBytes, kid)
        try {
            val ciphertext = blob.copyOfRange(env.envelopeLength, blob.size)
            checkPlaintextLength(env, ciphertext.size)
            return decryptAll(env, ciphertext, cek)
        } finally {
            FeeCrypto.zeroize(cek)
        }
    }

    /**
     * Decrypts a whole FEE blob with an already-unwrapped 32-byte KEK.
     *
     * The caller unwraps the gate's `encryptedAesKey` with `ic-crypto-vetkd`
     * (VetKD IBE) and passes the raw KEK; this function unwraps the per-file
     * CEK with A256KW and decrypts Scheme 1 or Scheme 2.
     */
    public fun decryptBytesWithKek(blob: ByteArray, kek: ByteArray, kid: ByteArray? = null): ByteArray {
        require(kek.size == 32) { "KEK must be 32 bytes" }
        val env = parseEnvelope(blob)
        val cek = env.unwrapCek(kek, kid)
        try {
            val ciphertext = blob.copyOfRange(env.envelopeLength, blob.size)
            checkPlaintextLength(env, ciphertext.size)
            return decryptAll(env, ciphertext, cek)
        } finally {
            FeeCrypto.zeroize(cek)
        }
    }

    /**
     * Reads and validates the FEE envelope at offset 0 of [source] using FRC-0120's
     * incremental prefix growth (starting at 4 KiB and doubling on truncation up to 1 MiB).
     */
    public fun readEnvelope(source: FeeRangeSource): FeeEnvelope {
        val size = source.sizeLong()
        if (size <= 0L) throw IllegalArgumentException("Empty input: not a FEE envelope")
        var want = minOf(4096L, size).toInt()
        while (true) {
            val prefix = source.readAt(0L, want)
            try {
                return parseEnvelope(prefix)
            } catch (e: IllegalArgumentException) {
                if (want.toLong() >= size || want >= MAX_ENVELOPE_BYTES) throw e
                if (!isTruncationError(e)) throw e
                want = minOf((want * 2).toLong(), size, MAX_ENVELOPE_BYTES.toLong()).toInt()
            }
        }
    }

    /** Range-decrypts `[offset, offset+length)` with a known CEK (O(chunk_size) for Scheme 2). */
    public fun decryptRangeWithCek(source: FeeRangeSource, offset: Int, length: Int, cek: ByteArray): ByteArray =
        decryptRangeWithCek(source, offset.toLong(), length, cek)

    /** 64-bit range decryption of `[offset, offset+length)` with a known CEK (O(chunk_size) for Scheme 2). */
    public fun decryptRangeWithCek(source: FeeRangeSource, offset: Long, length: Int, cek: ByteArray): ByteArray {
        validateCek(cek)
        require(offset >= 0L && length > 0) { "Range must be non-empty with offset >= 0" }
        val env = readEnvelope(source)
        return decryptRangeWithEnv(source, env, offset, length, cek)
    }

    /**
     * 64-bit range decryption using a pre-parsed [env] and pre-unwrapped 32-byte [cek],
     * avoiding envelope re-reads and A256KW re-unwrapping on every chunk read.
     */
    public fun decryptRangeWithCek(
        source: FeeRangeSource,
        env: FeeEnvelope,
        offset: Long,
        length: Int,
        cek: ByteArray,
    ): ByteArray {
        validateCek(cek)
        require(offset >= 0L && length > 0) { "Range must be non-empty with offset >= 0" }
        return decryptRangeWithEnv(source, env, offset, length, cek)
    }

    /** Range-decrypts with an already-unwrapped KEK; unwraps the CEK first. */
    public fun decryptRangeWithKek(source: FeeRangeSource, offset: Int, length: Int, kek: ByteArray, kid: ByteArray? = null): ByteArray =
        decryptRangeWithKek(source, offset.toLong(), length, kek, kid)

    /** 64-bit range decryption with an already-unwrapped KEK; unwraps the CEK first. */
    public fun decryptRangeWithKek(source: FeeRangeSource, offset: Long, length: Int, kek: ByteArray, kid: ByteArray? = null): ByteArray {
        require(kek.size == 32) { "KEK must be 32 bytes" }
        require(offset >= 0L && length > 0) { "Range must be non-empty with offset >= 0" }
        val env = readEnvelope(source)
        val cek = env.unwrapCek(kek, kid)
        try {
            return decryptRangeWithEnv(source, env, offset, length, cek)
        } finally {
            FeeCrypto.zeroize(cek)
        }
    }

    // ---- header validation helpers ----

    private fun labelKey(label: Long): CborValue =
        if (label >= 0) CborValue.CborUnsigned(label) else CborValue.CborNegative(label)

    private fun labelName(key: CborValue): Long? = when (key) {
        is CborValue.CborUnsigned -> key.value
        is CborValue.CborNegative -> key.value
        else -> null
    }

    private fun intLabel(map: Map<CborValue, CborValue>, label: Long): Long? =
        when (val v = map[labelKey(label)]) {
            is CborValue.CborUnsigned -> v.value
            is CborValue.CborNegative -> v.value
            else -> null
        }

    private fun intLabelOrNull(map: Map<CborValue, CborValue>, label: Long): Int? {
        val v = intLabel(map, label) ?: return null
        if (v < Int.MIN_VALUE || v > Int.MAX_VALUE) return null
        return v.toInt()
    }

    private fun validateChunkSize(chunkSize: Long): Int {
        if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
            throw IllegalArgumentException("chunk_size must be $MIN_CHUNK_SIZE..$MAX_CHUNK_SIZE, got $chunkSize")
        }
        return chunkSize.toInt()
    }

    private fun validateCrit(protected: Map<CborValue, CborValue>) {
        val crit = protected[labelKey(LBL_CRIT)] ?: return
        val list = crit as? CborValue.CborArray
            ?: throw IllegalArgumentException("Invalid crit header: must be a non-empty list of labels")
        if (list.items.isEmpty()) throw IllegalArgumentException("Invalid crit header: must be a non-empty list of labels")
        for (item in list.items) {
            val lbl = item as? CborValue.CborUnsigned ?: item as? CborValue.CborNegative
            val name = when (lbl) {
                is CborValue.CborUnsigned -> lbl.value
                is CborValue.CborNegative -> lbl.value
                is CborValue.CborTextString -> null
                else -> throw IllegalArgumentException("Invalid crit header: must be a non-empty list of labels")
            }
            val asText = item as? CborValue.CborTextString
            val okText = asText != null
            if (name == null && !okText) throw IllegalArgumentException("Invalid crit header: must be a non-empty list of labels")
            if (name != null && (name !in UNDERSTOOD_LABELS || !protected.containsKey(labelKey(name)))) {
                throw IllegalArgumentException("Unrecognized or unprotected crit label: $name")
            }
            if (name == null && asText != null) {
                // Text labels are never in UNDERSTOOD_LABELS (all understood labels are ints).
                throw IllegalArgumentException("Unrecognized or unprotected crit label: ${asText.value}")
            }
        }
    }

    private fun validateContentType(protected: Map<CborValue, CborValue>) {
        val v = protected[labelKey(LBL_CTY)] ?: return
        val ok = v is CborValue.CborTextString || (v is CborValue.CborUnsigned && v.value >= 0)
        if (!ok) throw IllegalArgumentException("Invalid content_type (label 3) in protected header")
    }

    private fun validateKidForm(map: Map<CborValue, CborValue>, which: String) {
        val v = map[labelKey(LBL_KID)] ?: return
        if (v !is CborValue.CborByteString) throw IllegalArgumentException("$which kid (label 4) must be a byte string")
    }

    private fun validateAppMetadata(protected: Map<CborValue, CborValue>) {
        val v = protected[labelKey(LBL_APP_METADATA)] ?: return
        val m = v as? CborValue.CborMap
            ?: throw IllegalArgumentException("app_metadata must be a string-keyed map")
        for (k in m.entries.keys) {
            if (k !is CborValue.CborTextString) {
                throw IllegalArgumentException("app_metadata must be a string-keyed map")
            }
        }
    }

    private fun parseAppMetadata(protected: Map<CborValue, CborValue>): Map<String, CborValue>? {
        val v = protected[labelKey(LBL_APP_METADATA)] as? CborValue.CborMap ?: return null
        return v.entries.entries.associate { (k, value) -> (k as CborValue.CborTextString).value to value }
    }

    // ---- recipient parsing ----

    private fun parseRecipients(recipientsRaw: List<CborValue>): Pair<List<A256KwRecipient>, List<EcdhRecipient>> {
        val recipients = ArrayList<A256KwRecipient>()
        val ecdh = ArrayList<EcdhRecipient>()
        for (raw in recipientsRaw) {
            val arr = raw as? CborValue.CborArray
                ?: throw IllegalArgumentException("COSE_recipient must be a CBOR array")
            if (arr.items.size == 4) {
                throw IllegalArgumentException("Nested COSE_recipient layers are forbidden in FEE")
            }
            if (arr.items.size != 3) {
                throw IllegalArgumentException("COSE_recipient must have 3 elements")
            }
            val rProtected = (arr.items[0] as? CborValue.CborByteString)?.bytes
                ?: throw IllegalArgumentException("Recipient protected field must be a byte string")
            val rUnprotected = (arr.items[1] as? CborValue.CborMap)?.entries
                ?: throw IllegalArgumentException("Recipient unprotected header must be a map")
            if (rUnprotected.containsKey(labelKey(LBL_PARTIAL_IV))) {
                throw IllegalArgumentException("Partial IV (label 6) is forbidden in recipients")
            }
            val wrapped = (arr.items[2] as? CborValue.CborByteString)?.bytes
                ?: throw IllegalArgumentException("Malformed recipient: ciphertext must be a byte string")
            val rProtMap: Map<CborValue, CborValue> = if (rProtected.isEmpty()) {
                emptyMap()
            } else {
                val decoded = StrictCbor.decodeExactly(rProtected, "Recipient protected header")
                val m = decoded as? CborValue.CborMap
                    ?: throw IllegalArgumentException("Recipient protected header must be a CBOR map")
                if (m.entries.containsKey(labelKey(LBL_PARTIAL_IV))) {
                    throw IllegalArgumentException("Partial IV (label 6) is forbidden in recipients")
                }
                m.entries
            }
            val dup = rProtMap.keys.mapNotNull { labelName(it) }.toSet() intersect
                rUnprotected.keys.mapNotNull { labelName(it) }.toSet()
            if (dup.isNotEmpty()) {
                throw IllegalArgumentException("Duplicate recipient header labels across protected/unprotected: $dup")
            }
            val hasProtAlg = rProtMap.containsKey(labelKey(LBL_ALG))
            val hasUnprotAlg = rUnprotected.containsKey(labelKey(LBL_ALG))
            if (hasProtAlg == hasUnprotAlg) {
                throw IllegalArgumentException("Recipient must carry alg (label 1) in exactly one header map")
            }
            val rAlg = intLabel(rProtMap, LBL_ALG) ?: intLabel(rUnprotected, LBL_ALG)
            val kidRaw = rUnprotected[labelKey(LBL_KID)] ?: rProtMap[labelKey(LBL_KID)]
            val kid: ByteArray? = when (kidRaw) {
                null -> null
                is CborValue.CborByteString -> kidRaw.bytes
                else -> throw IllegalArgumentException("Recipient kid (label 4) must be a byte string")
            }
            when {
                rAlg == ALG_A256KW -> {
                    if (rProtected.isNotEmpty() || !hasUnprotAlg) {
                        throw IllegalArgumentException("A256KW recipient protected header must be h''")
                    }
                    recipients.add(A256KwRecipient(kid = kid, wrappedCek = wrapped))
                }
                rAlg == ALG_ECDH_ES_A256KW -> {
                    if (!hasProtAlg || rProtMap != mapOf(labelKey(LBL_ALG) to CborValue.CborNegative(ALG_ECDH_ES_A256KW))) {
                        throw IllegalArgumentException("ECDH-ES+A256KW recipient protected header must be {1: -31}")
                    }
                    val unprotLabels = rUnprotected.keys.mapNotNull { labelName(it) }.toSet()
                    if ((unprotLabels intersect FORBIDDEN_ECDH_LABELS).isNotEmpty()) {
                        throw IllegalArgumentException(
                            "Salt (-20) and PartyU/V (-21..-26) are forbidden in FEE ECDH-ES recipients"
                        )
                    }
                    if (!rUnprotected.containsKey(labelKey(COSE_KEY_CRV))) {
                        throw IllegalArgumentException("ECDH-ES+A256KW recipient missing ephemeral key (-1)")
                    }
                    val epk = parseEcdhEphemeralKey(rUnprotected[labelKey(COSE_KEY_CRV)])
                    ecdh.add(
                        EcdhRecipient(
                            kid = kid,
                            ephemeralPublicKey = epk,
                            protectedBytes = rProtected.copyOf(),
                            wrappedCek = wrapped,
                        )
                    )
                }
                else -> {
                    // Unknown recipient algorithms are skipped without failing parse
                    // (heterogeneous envelopes).
                }
            }
        }
        return recipients to ecdh
    }

    private fun parseEcdhEphemeralKey(epk: CborValue?): ByteArray {
        val m = epk as? CborValue.CborMap
            ?: throw IllegalArgumentException("ECDH-ES ephemeral public key (-1) must be a COSE_Key map")
        if (intLabel(m.entries, COSE_KEY_KTY) != COSE_KEY_OKP) {
            throw IllegalArgumentException("ECDH-ES ephemeral COSE_Key must have kty=1 (OKP)")
        }
        if (intLabel(m.entries, COSE_KEY_CRV) != COSE_KEY_X25519) {
            throw IllegalArgumentException("ECDH-ES ephemeral COSE_Key must have crv=4 (X25519)")
        }
        val x = m.entries[labelKey(COSE_KEY_X)] as? CborValue.CborByteString
            ?: throw IllegalArgumentException("ECDH-ES ephemeral X25519 public key (-2) must be 32 bytes")
        if (x.bytes.size != 32) {
            throw IllegalArgumentException("ECDH-ES ephemeral X25519 public key (-2) must be 32 bytes")
        }
        return x.bytes.copyOf()
    }

    // ---- body decryption ----

    internal fun validateCek(cek: ByteArray) {
        if (cek.size != 32 || cek.all { it == 0.toByte() }) {
            throw IllegalArgumentException("Invalid CEK: must be 32 non-zero bytes")
        }
    }

    internal fun checkPlaintextLength(env: FeeEnvelope, ciphertextLength: Int): Int =
        checkPlaintextLengthLong(env, ciphertextLength.toLong()).toInt()

    internal fun checkPlaintextLengthLong(env: FeeEnvelope, ciphertextLength: Long): Long {
        if (env.alg == ALG_A256GCM) {
            if (ciphertextLength < FeeCrypto.TAG_LEN) {
                throw IllegalArgumentException("Ciphertext too short (minimum one 16-byte tag)")
            }
            return ciphertextLength - FeeCrypto.TAG_LEN
        }
        val (chunkCount, _lastLen) = FeeCrypto.layout(ciphertextLength, env.chunkSize)
        val plaintextSize = ciphertextLength - FeeCrypto.TAG_LEN.toLong() * chunkCount
        val declared = env.plaintextLengthLong
        if (declared != null) {
            val expectedChunks = FeeCrypto.chunkCount(declared, env.chunkSize)
            val expectedCt = declared + FeeCrypto.TAG_LEN.toLong() * expectedChunks
            if (expectedCt != ciphertextLength || plaintextSize != declared) {
                throw IllegalArgumentException("Ciphertext length does not match protected plaintext_length")
            }
        }
        return plaintextSize
    }

    private fun decryptChunk(env: FeeEnvelope, index: Long, last: Boolean, chunkCt: ByteArray, cek: ByteArray): ByteArray {
        val nonce = FeeCrypto.chunkNonce(env.baseNonce, index, last)
        return try {
            FeeCrypto.aesGcmDecrypt(cek, nonce, chunkCt, env.aad)
        } catch (e: AEADBadTagException) {
            throw IllegalStateException("FEE AES-GCM verification failed on chunk $index", e)
        } catch (e: IllegalArgumentException) {
            throw IllegalStateException("FEE AES-GCM verification failed on chunk $index", e)
        }
    }

    private fun decryptScheme1Body(env: FeeEnvelope, ciphertext: ByteArray, cek: ByteArray): ByteArray {
        validateCek(cek)
        checkPlaintextLength(env, ciphertext.size)
        return try {
            FeeCrypto.aesGcmDecrypt(cek, env.baseNonce, ciphertext, env.aad)
        } catch (e: AEADBadTagException) {
            throw IllegalStateException("FEE Scheme 1 AES-GCM verification failed", e)
        } catch (e: IllegalArgumentException) {
            throw IllegalStateException("FEE Scheme 1 AES-GCM verification failed", e)
        }
    }

    private fun decryptAll(env: FeeEnvelope, ciphertext: ByteArray, cek: ByteArray): ByteArray {
        validateCek(cek)
        if (env.alg == ALG_A256GCM) return decryptScheme1Body(env, ciphertext, cek)
        val (chunkCount, lastLen) = FeeCrypto.layout(ciphertext.size, env.chunkSize)
        val stride = env.chunkSize + FeeCrypto.TAG_LEN
        val out = java.io.ByteArrayOutputStream()
        for (i in 0 until chunkCount) {
            val isLast = i == chunkCount - 1
            val len = if (isLast) lastLen else stride
            val ct = ciphertext.copyOfRange(i * stride, i * stride + len)
            out.write(decryptChunk(env, i.toLong(), isLast, ct, cek))
        }
        return out.toByteArray()
    }

    private fun decryptRangeWithEnv(
        source: FeeRangeSource,
        env: FeeEnvelope,
        offset: Long,
        length: Int,
        cek: ByteArray,
    ): ByteArray {
        validateCek(cek)
        val blobLength = source.sizeLong()
        val ciphertextLength = blobLength - env.envelopeLength.toLong()
        val plaintextSize = checkPlaintextLengthLong(env, ciphertextLength)
        if (offset < 0L || length <= 0) throw IllegalArgumentException("Range must be non-empty with offset >= 0")
        if (length.toLong() > plaintextSize - offset) {
            throw IllegalArgumentException(
                "Range [$offset, ${offset + length}) exceeds plaintext size $plaintextSize"
            )
        }
        if (env.alg == ALG_A256GCM) {
            if (ciphertextLength > Int.MAX_VALUE || offset + length > Int.MAX_VALUE) {
                throw IllegalStateException("Scheme 1 payload exceeds 2 GiB in-memory buffer limit")
            }
            // Scheme 1 is not seekable; verify the full AEAD tag before releasing the slice.
            val fullCt = source.readAt(env.envelopeLength.toLong(), ciphertextLength.toInt())
            val fullPt = decryptScheme1Body(env, fullCt, cek)
            val offInt = offset.toInt()
            return fullPt.copyOfRange(offInt, offInt + length)
        }
        val (chunkCount, lastLen) = FeeCrypto.layout(ciphertextLength, env.chunkSize)
        val chunkSizeLong = env.chunkSize.toLong()
        val stride = chunkSizeLong + FeeCrypto.TAG_LEN
        val first = offset / chunkSizeLong
        val last = (offset + length.toLong() - 1L) / chunkSizeLong
        val out = java.io.ByteArrayOutputStream()
        for (i in first..last) {
            val isLast = i == chunkCount - 1L
            val ctLen = if (isLast) lastLen else stride.toInt()
            val chunkCt = source.readAt(env.envelopeLength.toLong() + i * stride, ctLen)
            out.write(decryptChunk(env, i, isLast, chunkCt, cek))
        }
        val window = out.toByteArray()
        val start = (offset - first * chunkSizeLong).toInt()
        return window.copyOfRange(start, start + length)
    }

    private fun isTruncationError(e: IllegalArgumentException): Boolean {
        val msg = (e.message ?: "").lowercase()
        return msg.contains("premature") || msg.contains("truncat") ||
            msg.contains("unexpected end") || msg.contains("unexpected eof") ||
            msg.contains("not enough") || msg.contains("short")
    }
}

/** A256KW recipient (`kid`, 40-byte wrapped CEK). */
public class A256KwRecipient(
    public val kid: ByteArray?,
    public val wrappedCek: ByteArray,
) {
    override fun equals(other: Any?): Boolean =
        this === other || (other is A256KwRecipient && kidEquals(kid, other.kid) &&
            wrappedCek.contentEquals(other.wrappedCek))

    override fun hashCode(): Int =
        ((kid?.contentHashCode() ?: 0) * 31 + wrappedCek.contentHashCode())

    override fun toString(): String =
        "A256KwRecipient(kid=${kid?.joinToString("") { "%02x".format(it) }}, wrappedCekSize=${wrappedCek.size})"
}

private fun kidEquals(a: ByteArray?, b: ByteArray?): Boolean =
    if (a == null || b == null) a == null && b == null else a.contentEquals(b)

/** ECDH-ES + A256KW over X25519 recipient (alg `-31`). */
public class EcdhRecipient(
    public val kid: ByteArray?,
    public val ephemeralPublicKey: ByteArray,
    public val protectedBytes: ByteArray,
    public val wrappedCek: ByteArray,
) {
    override fun equals(other: Any?): Boolean =
        this === other || (other is EcdhRecipient && kidEquals(kid, other.kid) &&
            ephemeralPublicKey.contentEquals(other.ephemeralPublicKey) &&
            protectedBytes.contentEquals(other.protectedBytes) &&
            wrappedCek.contentEquals(other.wrappedCek))

    override fun hashCode(): Int {
        var h = (kid?.contentHashCode() ?: 0)
        h = h * 31 + ephemeralPublicKey.contentHashCode()
        h = h * 31 + protectedBytes.contentHashCode()
        h = h * 31 + wrappedCek.contentHashCode()
        return h
    }

    override fun toString(): String =
        "EcdhRecipient(kid=${kid?.joinToString("") { "%02x".format(it) }}, wrappedCekSize=${wrappedCek.size})"
}

/** A parsed and validated FEE envelope plus the derived body-decryption inputs. */
public class FeeEnvelope(
    public val envelopeLength: Int,
    public val chunkSize: Int,
    public val baseNonce: ByteArray,
    public val plaintextLengthLong: Long?,
    public val aad: ByteArray,
    public val recipients: List<A256KwRecipient>,
    public val alg: Long,
    public val tag: Long,
    public val contentType: CborValue?,
    public val appMetadata: Map<String, CborValue>?,
    public val ecdhRecipients: List<EcdhRecipient>,
) {
    /**
     * 32-bit view of [plaintextLengthLong] for payloads `<= Int.MAX_VALUE` (returns `null` when
     * absent or when the declared plaintext length exceeds `2 GiB - 1`). Prefer
     * [plaintextLengthLong] for large media.
     */
    public val plaintextLength: Int?
        get() = plaintextLengthLong?.takeIf { it <= Int.MAX_VALUE }?.toInt()

    public constructor(
        envelopeLength: Int,
        chunkSize: Int,
        baseNonce: ByteArray,
        plaintextLength: Int?,
        aad: ByteArray,
        recipients: List<A256KwRecipient>,
        alg: Long,
        tag: Long,
        contentType: CborValue?,
        appMetadata: Map<String, CborValue>?,
        ecdhRecipients: List<EcdhRecipient>,
    ) : this(
        envelopeLength = envelopeLength,
        chunkSize = chunkSize,
        baseNonce = baseNonce,
        plaintextLengthLong = plaintextLength?.toLong(),
        aad = aad,
        recipients = recipients,
        alg = alg,
        tag = tag,
        contentType = contentType,
        appMetadata = appMetadata,
        ecdhRecipients = ecdhRecipients,
    )
    /**
     * Unwraps the 32-byte CEK with an A256KW KEK.
     *
     * Tries [kid]-matched recipients first when supplied, then the rest;
     * malformed entries are skipped so one bad recipient cannot block a valid one.
     */
    public fun unwrapCek(kek: ByteArray, kid: ByteArray? = null): ByteArray {
        if (kek.size != 32) throw IllegalArgumentException("KEK must be 32 bytes")
        val ordered = if (kid != null) {
            recipients.sortedWith(compareBy<A256KwRecipient> { !(it.kid?.contentEquals(kid) == true) })
        } else {
            recipients
        }
        var last: Exception? = null
        for (r in ordered) {
            if (r.wrappedCek.size != 40) continue
            try {
                val cek = FeeCrypto.aesKeyUnwrap(kek, r.wrappedCek)
                if (cek.size != 32 || cek.all { it == 0.toByte() }) {
                    last = IllegalArgumentException("Unwrapped CEK is invalid")
                    continue
                }
                return cek
            } catch (e: Exception) {
                last = e
            }
        }
        throw IllegalStateException("No A256KW recipient could be unwrapped with this KEK", last)
    }

    /**
     * Unwraps the CEK from an ECDH-ES + A256KW (X25519, alg `-31`) recipient:
     * X25519 shared secret, HKDF-SHA-256 with `COSE_KDF_Context`
     * `[-5, [nil,nil,nil], [nil,nil,nil], [256, recipient_protected]]`, A256KW unwrap.
     */
    public fun unwrapCekX25519(privateKeyBytes: ByteArray, kid: ByteArray? = null): ByteArray {
        if (privateKeyBytes.size != 32) throw IllegalArgumentException("X25519 private key must be 32 bytes")
        val ordered = if (kid != null) {
            ecdhRecipients.sortedWith(compareBy<EcdhRecipient> { !(it.kid?.contentEquals(kid) == true) })
        } else {
            ecdhRecipients
        }
        var last: Exception? = null
        for (r in ordered) {
            if (r.wrappedCek.size != 40 || r.ephemeralPublicKey.size != 32) continue
            var shared: ByteArray? = null
            var kek: ByteArray? = null
            try {
                shared = X25519.scalarMult(privateKeyBytes, r.ephemeralPublicKey)
                val info = FeeCrypto.buildKdfInfo(r.protectedBytes)
                kek = FeeCrypto.hkdfSha256(shared, ByteArray(0), info, 32)
                val cek = FeeCrypto.aesKeyUnwrap(kek, r.wrappedCek)
                if (cek.size != 32 || cek.all { it == 0.toByte() }) {
                    last = IllegalArgumentException("Unwrapped CEK is invalid")
                    continue
                }
                return cek
            } catch (e: Exception) {
                last = e
            } finally {
                shared?.let { FeeCrypto.zeroize(it) }
                kek?.let { FeeCrypto.zeroize(it) }
            }
        }
        throw IllegalStateException("No ECDH-ES+A256KW recipient could be unwrapped with this X25519 key", last)
    }

    override fun equals(other: Any?): Boolean =
        this === other || (other is FeeEnvelope &&
            envelopeLength == other.envelopeLength && chunkSize == other.chunkSize &&
            baseNonce.contentEquals(other.baseNonce) && plaintextLengthLong == other.plaintextLengthLong &&
            aad.contentEquals(other.aad) && recipients == other.recipients &&
            alg == other.alg && tag == other.tag &&
            contentType == other.contentType && appMetadata == other.appMetadata &&
            ecdhRecipients == other.ecdhRecipients)

    override fun hashCode(): Int {
        var h = envelopeLength
        h = h * 31 + chunkSize
        h = h * 31 + baseNonce.contentHashCode()
        h = h * 31 + (plaintextLengthLong?.hashCode() ?: 0)
        h = h * 31 + aad.contentHashCode()
        h = h * 31 + recipients.hashCode()
        h = h * 31 + alg.hashCode()
        h = h * 31 + tag.hashCode()
        h = h * 31 + (contentType?.hashCode() ?: 0)
        h = h * 31 + (appMetadata?.hashCode() ?: 0)
        h = h * 31 + ecdhRecipients.hashCode()
        return h
    }

    override fun toString(): String =
        "FeeEnvelope(envelopeLength=$envelopeLength, chunkSize=$chunkSize, alg=$alg, tag=$tag)"
}

/** Seekable byte source for range decryption. */
public interface FeeRangeSource {
    public fun size(): Int
    public fun readAt(offset: Int, length: Int): ByteArray

    /** 64-bit byte size of the FEE blob; defaults to [size] for sources `<= 2 GiB - 1`. */
    public fun sizeLong(): Long = size().toLong()

    /** 64-bit range read; defaults to [readAt] for offsets `<= 2 GiB - 1`. */
    public fun readAt(offset: Long, length: Int): ByteArray {
        if (offset < 0L || offset > Int.MAX_VALUE) {
            throw IllegalStateException("Offset $offset exceeds 32-bit FeeRangeSource implementation")
        }
        return readAt(offset.toInt(), length)
    }
}

/** In-memory [FeeRangeSource] over a whole blob. */
public class BytesFeeRangeSource(
    private val data: ByteArray,
) : FeeRangeSource {
    override fun size(): Int = data.size
    override fun sizeLong(): Long = data.size.toLong()

    override fun readAt(offset: Int, length: Int): ByteArray = readAt(offset.toLong(), length)

    override fun readAt(offset: Long, length: Int): ByteArray {
        if (offset < 0L || length < 0 || offset + length.toLong() > data.size.toLong()) {
            throw IllegalStateException("Short read at $offset: wanted $length")
        }
        val start = offset.toInt()
        return data.copyOfRange(start, start + length)
    }
}

/** File-backed [FeeRangeSource]; each read opens, seeks, and reads (supports files > 2 GiB). */
public class FileFeeRangeSource(
    private val path: File,
) : FeeRangeSource {
    private val fileLength: Long = path.length()

    override fun size(): Int {
        if (fileLength > Int.MAX_VALUE) throw IllegalStateException("FEE file exceeds 2 GiB Int.size() budget; use sizeLong()")
        return fileLength.toInt()
    }

    override fun sizeLong(): Long = fileLength

    override fun readAt(offset: Int, length: Int): ByteArray = readAt(offset.toLong(), length)

    override fun readAt(offset: Long, length: Int): ByteArray {
        if (offset < 0L || length < 0) throw IllegalStateException("Negative read bounds")
        RandomAccessFile(path, "r").use { raf ->
            raf.seek(offset)
            val out = ByteArray(length)
            raf.readFully(out)
            return out
        }
    }
}






