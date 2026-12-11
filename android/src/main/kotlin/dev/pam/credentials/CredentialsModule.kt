package dev.pam.credentials

import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import dev.pam.nativeapp.modules.ModuleCompletion
import dev.pam.nativeapp.modules.ModuleResultStatus
import dev.pam.nativeapp.modules.NativeModule
import dev.pam.nativeapp.protocol.WireMap
import dev.pam.nativeapp.protocol.WireValue
import org.json.JSONException
import org.json.JSONObject

/**
 * The `credentials` module behind RestoreCredential:: on Android. Nothing
 * runs until PHP asks, and the JSON goes only to the caller. A malformed
 * payload is a typed `invalidRequest` answer: a FAILURE result means to PHP
 * that the module is not there (iOS, or a build without the plugin).
 */
class CredentialsModule internal constructor(
    private val flow: RestoreCredentialFlow,
    private val sdk: Int = Build.VERSION.SDK_INT,
) : NativeModule {
    constructor(context: Context) : this(storeFor(context.applicationContext))

    override fun invoke(method: String, payload: ByteArray, completion: ModuleCompletion) {
        val answer: (RestoreCredentialAnswer) -> Unit = { completion.complete(ModuleResultStatus.SUCCESS, it.encode()) }
        val values = try {
            WireMap.decode(payload)
        } catch (error: RuntimeException) {
            // IllegalArgumentException or BufferUnderflowException for a malformed payload.
            return answer(RestoreCredentialAnswer.failed(RestoreCredentialAnswer.INVALID_REQUEST))
        }
        val requestJson = (values["requestJson"] as? WireValue.Text)?.value
        // Restore Credentials needs Android 9; below it Play services has no restore key store.
        if (method in METHODS && sdk < MIN_SDK) return answer(RestoreCredentialAnswer.unsupported())
        when (method) {
            "save" -> {
                val cloudBackup = values["cloudBackup"] as? WireValue.Flag
                if (requestJson.isNullOrEmpty() || cloudBackup == null || !hasWebAuthnUserId(requestJson)) {
                    return answer(invalid())
                }
                flow.save(requestJson, cloudBackup.value, answer)
            }
            "get" -> {
                if (requestJson.isNullOrEmpty()) return answer(invalid())
                flow.get(requestJson, answer)
            }
            "clear" -> flow.clear(answer)
            else -> completion.complete(ModuleResultStatus.FAILURE, "Unknown credentials method $method".toByteArray())
        }
    }

    private fun invalid() = RestoreCredentialAnswer.failed(RestoreCredentialAnswer.INVALID_REQUEST)

    private companion object {
        const val MIN_SDK = 28
        val METHODS = setOf("save", "get", "clear")
        val BASE64URL = Regex("[A-Za-z0-9_-]+")

        /**
         * WebAuthn's `user.id`, as RestoreCredential::save() checks it in PHP:
         * unpadded base64url of 1 to 64 bytes. The device does not check it the
         * same way in every version (a JSON number was invalidRequest with Play
         * services 23.18 and saved by 25.26), so the module refuses it first.
         */
        fun hasWebAuthnUserId(requestJson: String): Boolean {
            val id = try {
                JSONObject(requestJson).optJSONObject("user")?.opt("id")
            } catch (error: JSONException) {
                return false
            }
            return id is String && BASE64URL.matches(id) && id.length % 4 != 1 && id.length * 6 / 8 <= 64
        }

        fun storeFor(context: Context): RestoreCredentialFlow {
            val main = Handler(Looper.getMainLooper())
            return RestoreCredentialFlow(CredentialManagerStore(context) { task -> main.post(task) })
        }
    }
}
