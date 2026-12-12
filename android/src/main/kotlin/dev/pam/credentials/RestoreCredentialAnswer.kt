package dev.pam.credentials

import dev.pam.nativeapp.protocol.WireMap
import dev.pam.nativeapp.protocol.WireValue

/** The module's answer to one call, in the wire values of pam-native.idl.json (RestoreCredentialAnswer). */
internal data class RestoreCredentialAnswer(
    val status: Status,
    val value: String? = null,
    val error: String? = null,
) {
    enum class Status(val wire: Long) {
        DONE(1),
        UNSUPPORTED(2),
        FAILED(3),
    }

    fun encode(): ByteArray = WireMap.encode(
        buildMap {
            put("status", WireValue.Integer(status.wire))
            value?.let { put("value", WireValue.Text(it)) }
            error?.let { put("error", WireValue.Text(it)) }
        },
    )

    companion object {
        /** The RestoreCredential::ERROR_* reasons in PHP. */
        const val UNSUPPORTED = "unsupported"
        const val E2EE_UNAVAILABLE = "e2eeUnavailable"
        const val INVALID_REQUEST = "invalidRequest"
        const val INTERRUPTED = "interrupted"
        const val CANCELLED = "cancelled"
        const val UNEXPECTED = "unexpectedError"

        fun done(value: String? = null) = RestoreCredentialAnswer(Status.DONE, value = value)

        fun unsupported() = RestoreCredentialAnswer(Status.UNSUPPORTED, error = UNSUPPORTED)

        fun failed(error: String) = RestoreCredentialAnswer(Status.FAILED, error = error)
    }
}
