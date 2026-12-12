package dev.pam.credentials

import androidx.credentials.exceptions.ClearCredentialInterruptedException
import androidx.credentials.exceptions.ClearCredentialProviderConfigurationException
import androidx.credentials.exceptions.ClearCredentialUnsupportedException
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialInterruptedException
import androidx.credentials.exceptions.CreateCredentialNoCreateOptionException
import androidx.credentials.exceptions.CreateCredentialProviderConfigurationException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialInterruptedException
import androidx.credentials.exceptions.GetCredentialProviderConfigurationException
import androidx.credentials.exceptions.GetCredentialUnsupportedException
import androidx.credentials.exceptions.restorecredential.CreateRestoreCredentialDomException
import androidx.credentials.exceptions.restorecredential.E2eeUnavailableException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The three Restore Credentials calls behind the module, over a [store] that
 * talks to the Credential Manager. Each call answers exactly once; a failure
 * becomes a typed reason, never the platform's message.
 */
internal class RestoreCredentialFlow(private val store: RestoreCredentialStore) {
    fun save(requestJson: String, cloudBackup: Boolean, onAnswer: (RestoreCredentialAnswer) -> Unit) =
        run(onAnswer) { done -> store.create(requestJson, cloudBackup, done) }

    fun get(requestJson: String, onAnswer: (RestoreCredentialAnswer) -> Unit) =
        run(onAnswer) { done -> store.get(requestJson, done) }

    fun clear(onAnswer: (RestoreCredentialAnswer) -> Unit) =
        run(onAnswer) { done -> store.clear { result -> done(result.map { null }) } }

    private fun run(onAnswer: (RestoreCredentialAnswer) -> Unit, start: (done: (Result<String?>) -> Unit) -> Unit) {
        val answered = AtomicBoolean(false)
        val once: (RestoreCredentialAnswer) -> Unit = { answer ->
            if (answered.compareAndSet(false, true)) onAnswer(answer)
        }
        try {
            start { result -> once(result.fold({ RestoreCredentialAnswer.done(it) }, ::answerFor)) }
        } catch (error: RuntimeException) {
            // The Credential Manager throws for some requests before it calls back.
            once(answerFor(error))
        }
    }

    companion object {
        fun answerFor(error: Throwable): RestoreCredentialAnswer = when (error) {
            // No provider for restore credentials: no Play services, or older than 24.22.
            is CreateCredentialProviderConfigurationException,
            is GetCredentialProviderConfigurationException,
            is ClearCredentialProviderConfigurationException,
            is CreateCredentialUnsupportedException,
            is GetCredentialUnsupportedException,
            is ClearCredentialUnsupportedException,
            is CreateCredentialNoCreateOptionException,
            -> RestoreCredentialAnswer.unsupported()
            is E2eeUnavailableException -> RestoreCredentialAnswer.failed(RestoreCredentialAnswer.E2EE_UNAVAILABLE)
            // Malformed options: the androidx request constructors throw IllegalArgumentException.
            is CreateRestoreCredentialDomException,
            is IllegalArgumentException,
            -> RestoreCredentialAnswer.failed(RestoreCredentialAnswer.INVALID_REQUEST)
            is CreateCredentialInterruptedException,
            is GetCredentialInterruptedException,
            is ClearCredentialInterruptedException,
            -> RestoreCredentialAnswer.failed(RestoreCredentialAnswer.INTERRUPTED)
            is CreateCredentialCancellationException,
            is GetCredentialCancellationException,
            -> RestoreCredentialAnswer.failed(RestoreCredentialAnswer.CANCELLED)
            else -> RestoreCredentialAnswer.failed(RestoreCredentialAnswer.UNEXPECTED)
        }
    }
}

/** The Credential Manager calls the flow needs; [CredentialManagerStore] in the app, a script in tests. */
internal interface RestoreCredentialStore {
    /** The registration response JSON. */
    fun create(requestJson: String, cloudBackup: Boolean, done: (Result<String?>) -> Unit)

    /** The authentication response JSON, or null when the device has no restore credential. */
    fun get(requestJson: String, done: (Result<String?>) -> Unit)

    fun clear(done: (Result<Unit>) -> Unit)
}
