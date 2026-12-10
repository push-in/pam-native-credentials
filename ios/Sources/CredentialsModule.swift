import Foundation
import PamNative

/// The `credentials` module on iOS. iOS has no Restore Credentials: the
/// Keychain, with iCloud Keychain or an encrypted device backup, already
/// moves an app's sign-in to a new iPhone. Every call answers `unsupported`
/// at once, so PHP gets a typed RestoreCredentialUnsupported and never
/// waits; nothing is stored and no framework is linked.
public final class CredentialsModule: NativeModule, @unchecked Sendable {
    /// RestoreCredentialAnswer in pam-native.idl.json: status Unsupported (2)
    /// with RestoreCredential::ERROR_UNSUPPORTED.
    static var unsupported: [String: WireValue] { ["status": .integer(2), "error": .text("unsupported")] }

    public init() {}

    public func invoke(method: String, payload: Data, completion: @escaping ModuleCompletion) {
        let reply = Reply(completion)
        switch method {
        case "save", "get", "clear":
            // Answers go out on the main thread, as the core's own modules do.
            DispatchQueue.main.async {
                do {
                    reply.completion(.success, try WireMap.encode(Self.unsupported))
                } catch {
                    reply.completion(.failure, Data("Cannot encode the credentials answer".utf8))
                }
            }
        default:
            completion(.failure, Data("Unknown credentials method \(method)".utf8))
        }
    }
}

/// The core's completion, carried to the main thread.
private final class Reply: @unchecked Sendable {
    let completion: ModuleCompletion

    init(_ completion: @escaping ModuleCompletion) {
        self.completion = completion
    }
}
