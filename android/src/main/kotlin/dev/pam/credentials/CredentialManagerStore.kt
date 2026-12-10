package dev.pam.credentials

import android.content.Context
import androidx.credentials.ClearCredentialStateRequest
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreateRestoreCredentialRequest
import androidx.credentials.CreateRestoreCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.CredentialManagerCallback
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetRestoreCredentialOption
import androidx.credentials.RestoreCredential
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import java.util.concurrent.Executor

/**
 * Restore Credentials through androidx.credentials, which hands them to
 * Google Play services (Block Store). None of these calls shows UI, so the
 * application context is enough. Callbacks run on [executor].
 */
internal class CredentialManagerStore(
    private val context: Context,
    private val executor: Executor,
) : RestoreCredentialStore {
    private val manager by lazy { CredentialManager.create(context) }

    override fun create(requestJson: String, cloudBackup: Boolean, done: (Result<String?>) -> Unit) {
        val request = CreateRestoreCredentialRequest(requestJson, cloudBackup)
        manager.createCredentialAsync(
            context,
            request,
            null,
            executor,
            object : CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException> {
                override fun onResult(result: CreateCredentialResponse) {
                    done(
                        if (result is CreateRestoreCredentialResponse) {
                            Result.success(result.responseJson)
                        } else {
                            Result.failure(IllegalStateException("not a restore credential response"))
                        },
                    )
                }

                override fun onError(e: CreateCredentialException) = done(Result.failure(e))
            },
        )
    }

    override fun get(requestJson: String, done: (Result<String?>) -> Unit) {
        val request = GetCredentialRequest(listOf(GetRestoreCredentialOption(requestJson)))
        manager.getCredentialAsync(
            context,
            request,
            null,
            executor,
            object : CredentialManagerCallback<GetCredentialResponse, GetCredentialException> {
                override fun onResult(result: GetCredentialResponse) {
                    val credential = result.credential
                    done(
                        if (credential is RestoreCredential) {
                            Result.success(credential.authenticationResponseJson)
                        } else {
                            Result.failure(IllegalStateException("not a restore credential"))
                        },
                    )
                }

                override fun onError(e: GetCredentialException) =
                    done(if (e is NoCredentialException) Result.success(null) else Result.failure(e))
            },
        )
    }

    override fun clear(done: (Result<Unit>) -> Unit) {
        manager.clearCredentialStateAsync(
            ClearCredentialStateRequest(ClearCredentialStateRequest.TYPE_CLEAR_RESTORE_CREDENTIAL),
            null,
            executor,
            object : CredentialManagerCallback<Void?, ClearCredentialException> {
                override fun onResult(result: Void?) = done(Result.success(Unit))

                override fun onError(e: ClearCredentialException) = done(Result.failure(e))
            },
        )
    }
}
