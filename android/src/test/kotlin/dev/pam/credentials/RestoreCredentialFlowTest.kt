package dev.pam.credentials

import androidx.credentials.exceptions.ClearCredentialInterruptedException
import androidx.credentials.exceptions.ClearCredentialProviderConfigurationException
import androidx.credentials.exceptions.ClearCredentialUnknownException
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialInterruptedException
import androidx.credentials.exceptions.CreateCredentialNoCreateOptionException
import androidx.credentials.exceptions.CreateCredentialProviderConfigurationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialInterruptedException
import androidx.credentials.exceptions.GetCredentialProviderConfigurationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialUnsupportedException
import androidx.credentials.exceptions.domerrors.DataError
import androidx.credentials.exceptions.restorecredential.CreateRestoreCredentialDomException
import androidx.credentials.exceptions.restorecredential.E2eeUnavailableException
import dev.pam.credentials.RestoreCredentialAnswer.Companion.CANCELLED
import dev.pam.credentials.RestoreCredentialAnswer.Companion.E2EE_UNAVAILABLE
import dev.pam.credentials.RestoreCredentialAnswer.Companion.INTERRUPTED
import dev.pam.credentials.RestoreCredentialAnswer.Companion.INVALID_REQUEST
import dev.pam.credentials.RestoreCredentialAnswer.Companion.UNEXPECTED
import dev.pam.nativeapp.modules.ModuleResultStatus
import dev.pam.nativeapp.protocol.WireMap
import dev.pam.nativeapp.protocol.WireValue
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The flow and the module against a scripted store: the real androidx
 * exception types (credentials 1.6.0) map to the PHP reasons, every call
 * answers once, and the platform's message never reaches the answer.
 */
class RestoreCredentialFlowTest {
    private class Script : RestoreCredentialStore {
        val calls = mutableListOf<String>()
        var created: Result<String?> = Result.success(REGISTRATION)
        var got: Result<String?> = Result.success(AUTHENTICATION)
        var cleared: Result<Unit> = Result.success(Unit)
        var throwing: RuntimeException? = null

        override fun create(requestJson: String, cloudBackup: Boolean, done: (Result<String?>) -> Unit) {
            calls.add("create $cloudBackup $requestJson")
            throwing?.let { throw it }
            done(created)
            done(created)
        }

        override fun get(requestJson: String, done: (Result<String?>) -> Unit) {
            calls.add("get $requestJson")
            throwing?.let { throw it }
            done(got)
        }

        override fun clear(done: (Result<Unit>) -> Unit) {
            calls.add("clear")
            throwing?.let { throw it }
            done(cleared)
        }
    }

    private val store = Script()
    private val module = CredentialsModule(RestoreCredentialFlow(store), sdk = 28)

    private fun invoke(method: String, payload: Map<String, WireValue>): List<Pair<ModuleResultStatus, Map<String, WireValue>?>> {
        val answers = mutableListOf<Pair<ModuleResultStatus, Map<String, WireValue>?>>()
        module.invoke(method, WireMap.encode(payload)) { status, bytes ->
            answers.add(status to if (status == ModuleResultStatus.SUCCESS) WireMap.decode(bytes) else null)
        }
        return answers
    }

    private fun answer(method: String, payload: Map<String, WireValue> = emptyMap()): Map<String, WireValue> {
        val answers = invoke(method, payload)
        assertEquals("$method answers once", 1, answers.size)
        assertEquals(ModuleResultStatus.SUCCESS, answers[0].first)
        return answers[0].second!!
    }

    private fun failed(reason: String) = mapOf("status" to WireValue.Integer(3), "error" to WireValue.Text(reason))

    private val unsupported = mapOf("status" to WireValue.Integer(2), "error" to WireValue.Text("unsupported"))

    private val save = mapOf("requestJson" to WireValue.Text(REGISTRATION_OPTIONS), "cloudBackup" to WireValue.Flag(false))

    @Test
    fun saveAnswersTheRegistrationResponseOnceAndPassesTheBackupChoice() {
        assertEquals(
            mapOf("status" to WireValue.Integer(1), "value" to WireValue.Text(REGISTRATION)),
            answer("save", save),
        )
        assertEquals(listOf("create false $REGISTRATION_OPTIONS"), store.calls)
    }

    @Test
    fun getAnswersTheAuthenticationResponseOrNothing() {
        assertEquals(
            mapOf("status" to WireValue.Integer(1), "value" to WireValue.Text(AUTHENTICATION)),
            answer("get", mapOf("requestJson" to WireValue.Text(OPTIONS))),
        )
        // CredentialManagerStore turns NoCredentialException into a null value.
        store.got = Result.success(null)
        assertEquals(mapOf("status" to WireValue.Integer(1)), answer("get", mapOf("requestJson" to WireValue.Text(OPTIONS))))
    }

    @Test
    fun clearIsDoneWithoutAValue() {
        assertEquals(mapOf("status" to WireValue.Integer(1)), answer("clear"))
        assertEquals(listOf("clear"), store.calls)
    }

    @Test
    fun withoutAProviderEveryCallIsUnsupported() {
        store.created = Result.failure(CreateCredentialProviderConfigurationException("this device requires a Google Play Services update"))
        assertEquals(unsupported, answer("save", save))
        store.created = Result.failure(CreateCredentialUnsupportedException("raw platform text"))
        assertEquals(unsupported, answer("save", save))
        store.created = Result.failure(CreateCredentialNoCreateOptionException("raw platform text"))
        assertEquals(unsupported, answer("save", save))
        store.got = Result.failure(GetCredentialProviderConfigurationException("raw platform text"))
        assertEquals(unsupported, answer("get", mapOf("requestJson" to WireValue.Text(OPTIONS))))
        store.got = Result.failure(GetCredentialUnsupportedException("raw platform text"))
        assertEquals(unsupported, answer("get", mapOf("requestJson" to WireValue.Text(OPTIONS))))
        store.cleared = Result.failure(ClearCredentialProviderConfigurationException("raw platform text"))
        assertEquals(unsupported, answer("clear"))
    }

    @Test
    fun platformFailuresBecomeTypedReasonsWithoutThePlatformText() {
        val cases = listOf(
            E2eeUnavailableException("no screen lock") to E2EE_UNAVAILABLE,
            CreateRestoreCredentialDomException(DataError(), "bad rp") to INVALID_REQUEST,
            CreateCredentialInterruptedException("raw") to INTERRUPTED,
            CreateCredentialCancellationException("raw") to CANCELLED,
            CreateCredentialUnknownException("raw") to UNEXPECTED,
        )
        for ((error, reason) in cases) {
            store.created = Result.failure(error)
            assertEquals(error::class.simpleName, failed(reason), answer("save", save))
        }
        for ((error, reason) in listOf(
            GetCredentialInterruptedException("raw") to INTERRUPTED,
            GetCredentialCancellationException("raw") to CANCELLED,
            GetCredentialUnknownException("raw") to UNEXPECTED,
            IllegalStateException("not a restore credential") to UNEXPECTED,
        )) {
            store.got = Result.failure(error)
            assertEquals(error::class.simpleName, failed(reason), answer("get", mapOf("requestJson" to WireValue.Text(OPTIONS))))
        }
        store.cleared = Result.failure(ClearCredentialInterruptedException("raw"))
        assertEquals(failed(INTERRUPTED), answer("clear"))
        store.cleared = Result.failure(ClearCredentialUnknownException("raw"))
        assertEquals(failed(UNEXPECTED), answer("clear"))
    }

    @Test
    fun aThrowBeforeTheCallbackIsAnAnswer() {
        // CreateRestoreCredentialRequest throws for options without user.id.
        store.throwing = IllegalArgumentException("user.id must be defined in requestJson")
        assertEquals(failed(INVALID_REQUEST), answer("save", save))
        store.throwing = SecurityException("raw")
        assertEquals(failed(UNEXPECTED), answer("clear"))
    }

    @Test
    fun malformedPayloadsAreInvalidRequestsAndNeverReachTheStore() {
        assertEquals(failed(INVALID_REQUEST), answer("save", mapOf("requestJson" to WireValue.Text(REGISTRATION_OPTIONS))))
        assertEquals(failed(INVALID_REQUEST), answer("save", mapOf("requestJson" to WireValue.Text(""), "cloudBackup" to WireValue.Flag(true))))
        assertEquals(failed(INVALID_REQUEST), answer("get", mapOf("requestJson" to WireValue.Integer(1))))
        val garbage = mutableListOf<ModuleResultStatus>()
        module.invoke("get", byteArrayOf(9, 9, 9)) { status, _ -> garbage.add(status) }
        assertEquals(listOf(ModuleResultStatus.SUCCESS), garbage)
        assertEquals(emptyList<String>(), store.calls)
    }

    @Test
    fun aUserIdThatIsNotUnpaddedBase64UrlOfAtMost64BytesNeverReachesTheStore() {
        // Play services 25.26 saved a numeric user.id; 23.18 refused it (push-in/pam-team#448).
        val refused = listOf("42", "\"\"", "\"a+b/\"", "\"YWJj=\"", "\"abcde\"", "\"${"A".repeat(87)}\"", "null", "{}")
        for (id in refused) {
            val options = REGISTRATION_OPTIONS.replace("\"dXNlcg\"", id)
            val payload = mapOf("requestJson" to WireValue.Text(options), "cloudBackup" to WireValue.Flag(false))
            assertEquals(id, failed(INVALID_REQUEST), answer("save", payload))
        }
        for (options in listOf("""{"challenge":"Y2hhbGxlbmdl"}""", """{"user":"dXNlcg"}""", "[]", "{")) {
            val payload = mapOf("requestJson" to WireValue.Text(options), "cloudBackup" to WireValue.Flag(false))
            assertEquals(options, failed(INVALID_REQUEST), answer("save", payload))
        }
        assertEquals(emptyList<String>(), store.calls)

        // 86 characters are 64 bytes, the WebAuthn limit: those options reach the store.
        val longest = REGISTRATION_OPTIONS.replace("\"dXNlcg\"", "\"${"A".repeat(86)}\"")
        answer("save", mapOf("requestJson" to WireValue.Text(longest), "cloudBackup" to WireValue.Flag(true)))
        assertEquals(listOf("create true $longest"), store.calls)
    }

    @Test
    fun belowAndroid9EveryCallIsUnsupportedWithoutReachingTheStore() {
        val old = CredentialsModule(RestoreCredentialFlow(store), sdk = 27)
        val answers = mutableListOf<Map<String, WireValue>>()
        for ((method, payload) in listOf("save" to save, "get" to mapOf("requestJson" to WireValue.Text(OPTIONS)), "clear" to emptyMap())) {
            old.invoke(method, WireMap.encode(payload)) { _, bytes -> answers.add(WireMap.decode(bytes)) }
        }
        assertEquals(listOf(unsupported, unsupported, unsupported), answers)
        assertEquals(emptyList<String>(), store.calls)
    }

    @Test
    fun anUnknownMethodIsAModuleFailure() {
        assertEquals(listOf(ModuleResultStatus.FAILURE to null), invoke("isSupported", emptyMap()))
    }

    private companion object {
        const val OPTIONS = """{"challenge":"Y2hhbGxlbmdl","rpId":"example.com"}"""
        const val REGISTRATION_OPTIONS = """{"challenge":"Y2hhbGxlbmdl","rp":{"id":"example.com"},"user":{"id":"dXNlcg","name":"ana"}}"""
        const val REGISTRATION = """{"id":"cred","type":"public-key","response":{}}"""
        const val AUTHENTICATION = """{"id":"cred","type":"public-key","response":{"signature":"c2ln"}}"""
    }
}
