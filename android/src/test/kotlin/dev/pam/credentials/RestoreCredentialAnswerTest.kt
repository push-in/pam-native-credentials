package dev.pam.credentials

import dev.pam.nativeapp.protocol.WireMap
import dev.pam.nativeapp.protocol.WireValue
import org.junit.Assert.assertEquals
import org.junit.Test

/** The answers in the wire values of pam-native.idl.json (RestoreCredentialAnswer). */
class RestoreCredentialAnswerTest {
    @Test
    fun aResponseIsDoneWithItsJson() {
        assertEquals(
            mapOf("status" to WireValue.Integer(1), "value" to WireValue.Text("{}")),
            WireMap.decode(RestoreCredentialAnswer.done("{}").encode()),
        )
        assertEquals(mapOf("status" to WireValue.Integer(1)), WireMap.decode(RestoreCredentialAnswer.done().encode()))
    }

    @Test
    fun failuresCarryOnlyTheirReason() {
        assertEquals(
            mapOf("status" to WireValue.Integer(2), "error" to WireValue.Text("unsupported")),
            WireMap.decode(RestoreCredentialAnswer.unsupported().encode()),
        )
        assertEquals(
            mapOf("status" to WireValue.Integer(3), "error" to WireValue.Text("e2eeUnavailable")),
            WireMap.decode(RestoreCredentialAnswer.failed(RestoreCredentialAnswer.E2EE_UNAVAILABLE).encode()),
        )
    }
}
