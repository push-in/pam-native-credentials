package dev.pam.credentials

import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.util.Base64
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import dev.pam.nativeapp.modules.ModuleResultStatus
import dev.pam.nativeapp.protocol.WireMap
import dev.pam.nativeapp.protocol.WireValue
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The real module, androidx.credentials 1.6.0 and the device's Google Play
 * services (push-in/pam-team#448). With Play services 24.22+ on Android 9+
 * the whole cycle runs: save, get the same credential back, clear, nothing
 * left. Below that every call must be a typed `unsupported`, never a crash
 * or silence. The Play services version and each answer are reported as
 * instrumentation status, so the run shows which path it took.
 */
class CredentialsModuleDeviceTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val module = CredentialsModule(instrumentation.targetContext)
    private val playServices: Long? = playServicesVersion()
    private val supported = Build.VERSION.SDK_INT >= 28 && (playServices ?: 0) >= MIN_PLAY_SERVICES

    private fun report(line: String) {
        Log.i("PamCredentials", line)
        instrumentation.sendStatus(0, Bundle().apply { putString("stream", "PAM credentials: $line\n") })
    }

    private fun call(method: String, payload: Map<String, WireValue> = emptyMap()): Map<String, WireValue> {
        val done = CountDownLatch(1)
        var status: ModuleResultStatus? = null
        var result = ByteArray(0)
        module.invoke(method, WireMap.encode(payload)) { answerStatus, bytes ->
            status = answerStatus
            result = bytes
            done.countDown()
        }
        assertTrue("$method answered within 30 s", done.await(30, TimeUnit.SECONDS))
        assertEquals("$method: ${String(result)}", ModuleResultStatus.SUCCESS, status)
        val answer = WireMap.decode(result)
        report("$method -> ${answer.mapValues { (key, value) -> if (key == "value") "<${(value as WireValue.Text).value.length} chars>" else value }}")
        return answer
    }

    private fun save(options: String, cloudBackup: Boolean) =
        call("save", mapOf("requestJson" to WireValue.Text(options), "cloudBackup" to WireValue.Flag(cloudBackup)))

    private fun get(options: String = authentication()) = call("get", mapOf("requestJson" to WireValue.Text(options)))

    private fun json(answer: Map<String, WireValue>): JSONObject {
        assertEquals("done: $answer", WireValue.Integer(1), answer["status"])
        return JSONObject((answer["value"] as WireValue.Text).value)
    }

    @Before
    fun reportTheDevice() {
        report("API ${Build.VERSION.SDK_INT}, Play services $playServices, restore credentials ${if (supported) "expected" else "not expected"}")
    }

    @Test
    fun saveGetAndClearAreTheWholeCycleOrTypedUnsupported() {
        if (!supported) {
            for (answer in listOf(save(registration(), cloudBackup = false), get(), call("clear"))) {
                assertEquals(UNSUPPORTED, answer)
            }
            return
        }
        assertEquals(DONE, call("clear"))
        assertEquals("no restore credential after clear", DONE, get())

        val userId = base64Url(random(32))
        val registered = json(save(registration(userId), cloudBackup = false))
        val credentialId = registered.getString("id")
        assertEquals("public-key", registered.getString("type"))
        assertTrue(registered.getJSONObject("response").getString("attestationObject").isNotEmpty())

        val challenge = base64Url(random(32))
        val asserted = json(get(authentication(challenge)))
        assertEquals("the credential saved is the one read", credentialId, asserted.getString("id"))
        val response = asserted.getJSONObject("response")
        assertEquals("the user handle is the registered user.id", userId, response.getString("userHandle"))
        val clientData = JSONObject(String(Base64.decode(response.getString("clientDataJSON"), Base64.URL_SAFE)))
        assertEquals("webauthn.get", clientData.getString("type"))
        assertEquals("signed over the server's challenge", challenge, clientData.getString("challenge"))
        report("origin ${clientData.getString("origin")}")

        assertEquals(DONE, call("clear"))
        assertEquals("clear removes it", DONE, get())
    }

    @Test
    fun cloudBackupIsSavedOrATypedE2eeUnavailable() {
        val answer = save(registration(), cloudBackup = true)
        when {
            !supported -> assertEquals(UNSUPPORTED, answer)
            answer["status"] == WireValue.Integer(1) -> json(answer)
            // The emulator has no screen lock and no backup account.
            else -> assertEquals(failed("e2eeUnavailable"), answer)
        }
        if (supported) assertEquals(DONE, call("clear"))
    }

    @Test
    fun optionsWithoutAValidUserIdAreInvalidRequestsOnEveryDevice() {
        // The module checks user.id before any provider is asked, so the answer does
        // not depend on Play services: CI run 48884980909 saw a numeric user.id
        // answered invalidRequest by Play services 23.18 (API 34) and saved by 25.26
        // (API 36).
        val numericUser = JSONObject(registration()).apply { getJSONObject("user").put("id", 42) }.toString()
        assertEquals(failed("invalidRequest"), save(numericUser, cloudBackup = false))
        val noUser = JSONObject(registration()).apply { remove("user") }.toString()
        assertEquals(failed("invalidRequest"), save(noUser, cloudBackup = false))
    }

    private fun playServicesVersion(): Long? = try {
        val info = instrumentation.targetContext.packageManager.getPackageInfo("com.google.android.gms", 0)
        if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else @Suppress("DEPRECATION") info.versionCode.toLong()
    } catch (error: PackageManager.NameNotFoundException) {
        null
    }

    private companion object {
        const val MIN_PLAY_SERVICES = 242_200_000L
        val DONE = mapOf("status" to WireValue.Integer(1))
        val UNSUPPORTED = mapOf("status" to WireValue.Integer(2), "error" to WireValue.Text("unsupported"))

        fun failed(reason: String) = mapOf("status" to WireValue.Integer(3), "error" to WireValue.Text(reason))

        fun random(size: Int) = ByteArray(size).also { SecureRandom().nextBytes(it) }

        fun base64Url(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

        /** The shape of Google's sample and of nimbus-2fa's Passkeys::registrationOptions(). */
        fun registration(userId: String = base64Url(random(32))): String = JSONObject()
            .put("challenge", base64Url(random(32)))
            .put("rp", JSONObject().put("name", "PAM test").put("id", "pamphp.com"))
            .put("user", JSONObject().put("id", userId).put("name", "ana@example.com").put("displayName", "Ana"))
            .put("pubKeyCredParams", JSONArray().put(JSONObject().put("type", "public-key").put("alg", -7)))
            .put("attestation", "none")
            .put("excludeCredentials", JSONArray())
            .put(
                "authenticatorSelection",
                JSONObject().put("requireResidentKey", true).put("residentKey", "required").put("userVerification", "required"),
            )
            .toString()

        fun authentication(challenge: String = base64Url(random(32))): String = JSONObject()
            .put("challenge", challenge)
            .put("allowCredentials", JSONArray())
            .put("rpId", "pamphp.com")
            .put("userVerification", "discouraged")
            .toString()
    }
}
