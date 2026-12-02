package dev.ic.kotlin.crypto.fee

import dev.ic.kotlin.cbor.CborValue
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

/**
 * Strict CBOR decoder for FEE (FRC-0120) envelopes.
 *
 * Mirrors the haven-cli `fee.py` strict profile: definite-length items only,
 * shortest-form integer/length encodings, no floats, no duplicate map keys,
 * bounded nesting depth, collection sizes, and string allocations.
 *
 * Results are returned in the shared [CborValue] model so callers can reuse
 * [dev.ic.kotlin.cbor.CborEncoder] for AAD construction. Encoding the decoded
 * tree is not expected to reproduce attacker-controlled bytes exactly: callers
 * that need the original bytes (protected headers, AAD inputs) must retain the
 * raw [CborValue.CborByteString] payloads, exactly as the Python decoder does.
 */
internal object StrictCbor {
    internal const val MAX_DEPTH: Int = 16
    internal const val MAX_COLLECTION_LEN: Int = 256
    internal const val MAX_STRING_BYTES: Int = 1024 * 1024

    private const val BREAK: Int = 0xff
    private val LONG_MAX_BIG: BigInteger = BigInteger.valueOf(Long.MAX_VALUE)

    /** Decodes one item starting at [offset]; returns the value and the end offset. */
    fun decodePrefix(bytes: ByteArray, offset: Int = 0): Pair<CborValue, Int> {
        val cursor = Cursor(bytes, offset)
        val value = readValue(cursor, 0)
        return value to cursor.position
    }

    /** Decodes exactly one item with no trailing bytes. */
    fun decodeExactly(bytes: ByteArray, label: String): CborValue {
        if (bytes.isEmpty()) throw IllegalArgumentException("Invalid $label CBOR: empty")
        val (value, end) = decodePrefix(bytes, 0)
        if (end != bytes.size) throw IllegalArgumentException("$label has trailing bytes")
        return value
    }

    private class Cursor(val bytes: ByteArray, var position: Int) {
        fun readByte(): Int {
            if (position >= bytes.size) {
                throw IllegalArgumentException("Invalid FEE CBOR: premature end of stream")
            }
            return bytes[position++].toInt() and 0xff
        }

        fun readBytes(count: Int, context: String): ByteArray {
            if (count < 0 || position + count > bytes.size) {
                throw IllegalArgumentException("Invalid FEE CBOR: premature end of $context")
            }
            val result = bytes.copyOfRange(position, position + count)
            position += count
            return result
        }
    }

    private fun readArgument(cursor: Cursor, ai: Int, context: String): BigInteger = when {
        ai == 31 -> throw IllegalArgumentException("Indefinite-length CBOR items are forbidden in FEE ($context)")
        ai < 24 -> BigInteger.valueOf(ai.toLong())
        ai == 24 -> {
            val val0 = cursor.readByte()
            if (val0 < 24) {
                throw IllegalArgumentException("Non-minimal CBOR integer/length encoding ($context)")
            }
            BigInteger.valueOf(val0.toLong())
        }
        ai == 25 -> {
            val raw = cursor.readBytes(2, context)
            val val0 = ((raw[0].toInt() and 0xff) shl 8) or (raw[1].toInt() and 0xff)
            if (val0 <= 0xff) {
                throw IllegalArgumentException("Non-minimal CBOR integer/length encoding ($context)")
            }
            BigInteger.valueOf(val0.toLong())
        }
        ai == 26 -> {
            val raw = cursor.readBytes(4, context)
            val val0 = ((raw[0].toInt() and 0xff) shl 24) or
                ((raw[1].toInt() and 0xff) shl 16) or
                ((raw[2].toInt() and 0xff) shl 8) or
                (raw[3].toInt() and 0xff)
            if ((val0.toLong() and 0xffffffffL) <= 0xffffL) {
                throw IllegalArgumentException("Non-minimal CBOR integer/length encoding ($context)")
            }
            BigInteger.valueOf(val0.toLong() and 0xffffffffL)
        }
        ai == 27 -> {
            val raw = cursor.readBytes(8, context)
            var val0 = 0L
            for (b in raw) {
                val0 = (val0 shl 8) or (b.toLong() and 0xffL)
            }
            if (val0 < 0 || val0 <= 0xffffffffL) {
                throw IllegalArgumentException("Non-minimal CBOR integer/length encoding ($context)")
            }
            BigInteger.valueOf(val0).shiftRight(0)
        }
        else -> throw IllegalArgumentException("Invalid CBOR additional info $ai ($context)")
    }

    private fun readValue(cursor: Cursor, depth: Int): CborValue {
        if (depth > MAX_DEPTH) throw IllegalArgumentException("FEE CBOR exceeds maximum nesting depth")
        val head = cursor.readByte()
        val major = head ushr 5
        val ai = head and 0x1f
        return when (major) {
            0 -> {
                val arg = readArgument(cursor, ai, "uint")
                if (arg <= LONG_MAX_BIG) CborValue.CborUnsigned(arg.toLong())
                else CborValue.CborBigUnsigned(arg)
            }
            1 -> {
                val arg = readArgument(cursor, ai, "nint")
                if (arg > LONG_MAX_BIG) {
                    throw IllegalArgumentException("CBOR negative integer below Long.MIN_VALUE is not supported")
                }
                CborValue.CborNegative(-1L - arg.toLong())
            }
            2 -> {
                val length = readArgument(cursor, ai, "bstr")
                if (length > BigInteger.valueOf(MAX_STRING_BYTES.toLong())) {
                    throw IllegalArgumentException(
                        "CBOR byte string length $length exceeds bound $MAX_STRING_BYTES"
                    )
                }
                CborValue.CborByteString(cursor.readBytes(length.toInt(), "byte string"))
            }
            3 -> {
                val length = readArgument(cursor, ai, "tstr")
                if (length > BigInteger.valueOf(MAX_STRING_BYTES.toLong())) {
                    throw IllegalArgumentException(
                        "CBOR text string length $length exceeds bound $MAX_STRING_BYTES"
                    )
                }
                val raw = cursor.readBytes(length.toInt(), "text string")
                CborValue.CborTextString(decodeUtf8Strict(raw))
            }
            4 -> {
                if (ai == 31) throw IllegalArgumentException("Indefinite-length CBOR items are forbidden in FEE (array)")
                val length = readArgument(cursor, ai, "array")
                if (length > BigInteger.valueOf(MAX_COLLECTION_LEN.toLong())) {
                    throw IllegalArgumentException("CBOR array length $length exceeds limit $MAX_COLLECTION_LEN")
                }
                val count = length.toInt()
                CborValue.CborArray(List(count) { readValue(cursor, depth + 1) })
            }
            5 -> {
                if (ai == 31) throw IllegalArgumentException("Indefinite-length CBOR items are forbidden in FEE (map)")
                val length = readArgument(cursor, ai, "map")
                if (length > BigInteger.valueOf(MAX_COLLECTION_LEN.toLong())) {
                    throw IllegalArgumentException("CBOR map length $length exceeds limit $MAX_COLLECTION_LEN")
                }
                val count = length.toInt()
                val entries = LinkedHashMap<CborValue, CborValue>()
                repeat(count) {
                    val key = readValue(cursor, depth + 1)
                    val value = readValue(cursor, depth + 1)
                    if (entries.containsKey(key)) {
                        throw IllegalArgumentException("Duplicate CBOR map key: $key")
                    }
                    entries[key] = value
                }
                CborValue.CborMap(entries)
            }
            6 -> {
                val tag = readArgument(cursor, ai, "tag")
                if (tag > LONG_MAX_BIG) throw IllegalArgumentException("CBOR tag exceeding 2^63 - 1 is not supported")
                CborValue.CborTag(tag.toLong(), readValue(cursor, depth + 1))
            }
            7 -> when (ai) {
                20 -> CborValue.CborBoolean(false)
                21 -> CborValue.CborBoolean(true)
                22 -> CborValue.CborNull
                25, 26, 27 -> throw IllegalArgumentException(
                    "CBOR floating-point values are forbidden in FEE envelopes"
                )
                31 -> throw IllegalArgumentException("Unexpected CBOR break stop code in FEE envelope")
                else -> throw IllegalArgumentException("Unsupported CBOR simple value (ai=$ai) in FEE envelope")
            }
            else -> throw IllegalArgumentException("Invalid CBOR major type $major")
        }
    }

    private fun decodeUtf8Strict(raw: ByteArray): String {
        val decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            decoder.decode(ByteBuffer.wrap(raw)).toString()
        } catch (e: CharacterCodingException) {
            throw IllegalArgumentException("Invalid UTF-8 in CBOR text string: ${e.message}", e)
        }
    }
}

/** Reads [count] bytes from [bytes] at [offset]; used by tests via Fee helpers. */
internal fun readByteSlice(bytes: ByteArray, offset: Int, count: Int): ByteArray =
    bytes.copyOfRange(offset, offset + count)
