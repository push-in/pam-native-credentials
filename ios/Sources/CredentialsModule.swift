import Foundation
import PamNative
#if PAM_OPTION_APPLE_SIGN_IN && canImport(AuthenticationServices) && canImport(UIKit)
import AuthenticationServices
import UIKit
#endif

/// The `credentials` module on iOS.
///
/// Restore Credentials (`save`, `get`, `clear`) does not exist on iOS: the
/// Keychain, with iCloud Keychain or an encrypted device backup, already
/// moves an app's sign-in to a new iPhone. Those calls answer `unsupported`
/// at once.
///
/// Sign in with Apple (`appleSignIn`, `appleCredentialState`) is compiled
/// only into apps that turn on `plugins.credentials.appleSignIn`: the core
/// then defines `PAM_OPTION_APPLE_SIGN_IN` for this target and adds the
/// entitlement. Without the option, nothing references AuthenticationServices
/// and both calls answer `unsupported`.
public final class CredentialsModule: NativeModule, @unchecked Sendable {
    /// RestoreCredentialAnswer in pam-native.idl.json: status Unsupported (2)
    /// with RestoreCredential::ERROR_UNSUPPORTED.
    static var unsupported: [String: WireValue] { ["status": .integer(2), "error": .text("unsupported")] }

    /// Made on the main thread at the first Sign in with Apple call; nil
    /// when the app did not turn it on.
    private let makeApple: @MainActor () -> AppleIDAuthorizing?
    /// Main thread only.
    private var apple: AppleIDAuthorizing??
    /// Main thread only: Apple shows one sheet at a time.
    private var signingIn = false

    public convenience init() {
        self.init(apple: { Self.systemAuthorizer() })
    }

    init(apple: @escaping @MainActor () -> AppleIDAuthorizing?) {
        self.makeApple = apple
    }

    @MainActor
    private static func systemAuthorizer() -> AppleIDAuthorizing? {
        #if PAM_OPTION_APPLE_SIGN_IN && canImport(AuthenticationServices) && canImport(UIKit)
        return SystemAppleIDAuthorizer()
        #else
        return nil
        #endif
    }

    public func invoke(method: String, payload: Data, completion: @escaping ModuleCompletion) {
        let reply = Reply(completion)
        switch method {
        case "save", "get", "clear":
            reply.answer(Self.unsupported)
        case "appleSignIn":
            guard let values = try? WireMap.decode(payload),
                  case .text(let nonce)? = values["nonce"],
                  case .flag(let email)? = values["email"],
                  case .flag(let fullName)? = values["fullName"]
            else {
                completion(.failure, Data("Invalid appleSignIn payload".utf8))
                return
            }
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    self.signIn(nonce: nonce, email: email, fullName: fullName, reply: reply)
                }
            }
        case "appleCredentialState":
            guard let values = try? WireMap.decode(payload), case .text(let user)? = values["user"] else {
                completion(.failure, Data("Invalid appleCredentialState payload".utf8))
                return
            }
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    self.credentialState(user: user, reply: reply)
                }
            }
        default:
            completion(.failure, Data("Unknown credentials method \(method)".utf8))
        }
    }

    @MainActor
    private func authorizer() -> AppleIDAuthorizing? {
        if let apple {
            return apple
        }
        let made = makeApple()
        apple = .some(made)
        return made
    }

    @MainActor
    private func signIn(nonce: String, email: Bool, fullName: Bool, reply: Reply) {
        guard let apple = authorizer() else {
            reply.answer(Self.unsupported)
            return
        }
        guard !signingIn else {
            reply.answer(AppleSignInAnswers.failed("busy"))
            return
        }
        signingIn = true
        apple.authorize(nonce: nonce, email: email, fullName: fullName) { outcome in
            self.signingIn = false
            reply.answer(AppleSignInAnswers.answer(for: outcome))
        }
    }

    @MainActor
    private func credentialState(user: String, reply: Reply) {
        guard let apple = authorizer() else {
            reply.answer(Self.unsupported)
            return
        }
        apple.credentialState(user: user) { state in
            reply.answer(AppleSignInAnswers.answer(forCredentialState: state))
        }
    }
}

/// What Apple's sheet ended with, as plain values.
enum AppleAuthorizationOutcome {
    case credential(AppleIDCredentialFields)
    /// The sheet returned a credential other than an Apple ID one.
    case otherCredential
    /// `NSError` domain and code of the failure.
    case error(domain: String, code: Int)
}

/// The fields of an `ASAuthorizationAppleIDCredential`.
struct AppleIDCredentialFields {
    var user: String
    var identityToken: Data?
    var authorizationCode: Data?
    var email: String?
    var givenName: String?
    var familyName: String?
    /// `ASUserDetectionStatus.rawValue`.
    var realUserStatus: Int
}

/// The seam between the module and AuthenticationServices. Completions run
/// on the main thread, once.
@MainActor
protocol AppleIDAuthorizing: AnyObject {
    func authorize(nonce: String, email: Bool, fullName: Bool, completion: @escaping @MainActor (AppleAuthorizationOutcome) -> Void)
    /// `ASAuthorizationAppleIDProvider.CredentialState.rawValue`, or nil when Apple failed.
    func credentialState(user: String, completion: @escaping @MainActor (Int?) -> Void)
}

/// AppleSignInAnswer and AppleCredentialStateAnswer of pam-native.idl.json.
enum AppleSignInAnswers {
    /// `ASAuthorizationError.errorDomain`.
    static let authorizationErrorDomain = "com.apple.AuthenticationServices.AuthorizationError"

    static func failed(_ reason: String) -> [String: WireValue] {
        ["status": .integer(3), "error": .text(reason)]
    }

    static func answer(for outcome: AppleAuthorizationOutcome) -> [String: WireValue] {
        switch outcome {
        case .otherCredential:
            return failed("failed")
        case .error(let domain, let code):
            return failed(domain == authorizationErrorDomain ? reason(forAuthorizationErrorCode: code) : "unexpectedError")
        case .credential(let fields):
            guard !fields.user.isEmpty,
                  let token = text(fields.identityToken),
                  let code = text(fields.authorizationCode)
            else {
                return failed("failed")
            }
            var answer: [String: WireValue] = [
                "status": .integer(1),
                "user": .text(fields.user),
                "identityToken": .text(token),
                "authorizationCode": .text(code),
                "realUserStatus": .integer(realUserStatus(fields.realUserStatus)),
            ]
            // Apple shares these on the first sign-in only; absent, not empty, otherwise.
            for (key, value) in [("email", fields.email), ("givenName", fields.givenName), ("familyName", fields.familyName)] {
                if let value, !value.isEmpty {
                    answer[key] = .text(value)
                }
            }
            return answer
        }
    }

    static func answer(forCredentialState state: Int?) -> [String: WireValue] {
        // ASAuthorizationAppleIDProvider.CredentialState: revoked 0, authorized 1, notFound 2, transferred 3.
        let wire: [Int: Int64] = [1: 1, 0: 2, 2: 3, 3: 4]
        guard let state, let value = wire[state] else {
            return failed("unexpectedError")
        }
        return ["status": .integer(1), "value": .integer(value)]
    }

    /// `ASAuthorizationError.Code` to Credentials::ERROR_* in PHP.
    static func reason(forAuthorizationErrorCode code: Int) -> String {
        switch code {
        case 1001: return "cancelled"
        case 1005: return "notInteractive"
        // invalidResponse, notHandled, failed, matchedExcludedCredential,
        // credentialImport, credentialExport.
        case 1002, 1003, 1004, 1006, 1007, 1008: return "failed"
        // unknown (1000): also a missing entitlement or no Apple Account.
        default: return "unexpectedError"
        }
    }

    /// `ASUserDetectionStatus`: unsupported 0, unknown 1, likelyReal 2.
    static func realUserStatus(_ raw: Int) -> Int64 {
        switch raw {
        case 1: return 2
        case 2: return 3
        default: return 1
        }
    }

    private static func text(_ data: Data?) -> String? {
        guard let data, let value = String(data: data, encoding: .utf8), !value.isEmpty else {
            return nil
        }
        return value
    }
}

#if PAM_OPTION_APPLE_SIGN_IN && canImport(AuthenticationServices) && canImport(UIKit)
/// Apple's sheet through `ASAuthorizationController`.
@MainActor
final class SystemAppleIDAuthorizer: AppleIDAuthorizing {
    private var controller: ASAuthorizationController?
    private var delegate: AuthorizationDelegate?

    func authorize(nonce: String, email: Bool, fullName: Bool, completion: @escaping @MainActor (AppleAuthorizationOutcome) -> Void) {
        let request = ASAuthorizationAppleIDProvider().createRequest()
        var scopes: [ASAuthorization.Scope] = []
        if email {
            scopes.append(.email)
        }
        if fullName {
            scopes.append(.fullName)
        }
        request.requestedScopes = scopes
        request.nonce = nonce
        let controller = ASAuthorizationController(authorizationRequests: [request])
        let delegate = AuthorizationDelegate { [weak self] outcome in
            self?.controller = nil
            self?.delegate = nil
            completion(outcome)
        }
        controller.delegate = delegate
        controller.presentationContextProvider = delegate
        // The controller holds its delegate weakly: keep both until it answers.
        self.controller = controller
        self.delegate = delegate
        controller.performRequests()
    }

    func credentialState(user: String, completion: @escaping @MainActor (Int?) -> Void) {
        let answer = StateReply(completion)
        ASAuthorizationAppleIDProvider().getCredentialState(forUserID: user) { state, error in
            let raw: Int? = error == nil ? state.rawValue : nil
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    answer.completion(raw)
                }
            }
        }
    }
}

/// The controller's delegate. The iOS 26 SDK declares both protocols
/// @MainActor and older ones do not: nonisolated methods that hop with
/// MainActor.assumeIsolated (AuthenticationServices calls them on the main
/// thread) conform either way.
private final class AuthorizationDelegate: NSObject, ASAuthorizationControllerDelegate,
    ASAuthorizationControllerPresentationContextProviding, @unchecked Sendable {
    private nonisolated let finish: @MainActor (AppleAuthorizationOutcome) -> Void

    init(_ finish: @escaping @MainActor (AppleAuthorizationOutcome) -> Void) {
        self.finish = finish
    }

    nonisolated func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        let outcome: AppleAuthorizationOutcome
        if let credential = authorization.credential as? ASAuthorizationAppleIDCredential {
            outcome = .credential(AppleIDCredentialFields(
                user: credential.user,
                identityToken: credential.identityToken,
                authorizationCode: credential.authorizationCode,
                email: credential.email,
                givenName: credential.fullName?.givenName,
                familyName: credential.fullName?.familyName,
                realUserStatus: credential.realUserStatus.rawValue
            ))
        } else {
            outcome = .otherCredential
        }
        let finish = self.finish
        let fields = UncheckedSendable(outcome)
        MainActor.assumeIsolated {
            finish(fields.value)
        }
    }

    nonisolated func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        let failure = error as NSError
        let outcome = UncheckedSendable(AppleAuthorizationOutcome.error(domain: failure.domain, code: failure.code))
        let finish = self.finish
        MainActor.assumeIsolated {
            finish(outcome.value)
        }
    }

    nonisolated func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        MainActor.assumeIsolated {
            let windows = UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .flatMap { $0.windows }
            return UncheckedSendable(windows.first { $0.isKeyWindow } ?? windows.first ?? ASPresentationAnchor())
        }.value
    }
}

/// Carries a value across MainActor.assumeIsolated, which runs on the calling (main) thread.
private struct UncheckedSendable<Value>: @unchecked Sendable {
    let value: Value

    init(_ value: Value) {
        self.value = value
    }
}

private final class StateReply: @unchecked Sendable {
    let completion: @MainActor (Int?) -> Void

    init(_ completion: @escaping @MainActor (Int?) -> Void) {
        self.completion = completion
    }
}
#endif

/// The core's completion, carried to the main thread.
private final class Reply: @unchecked Sendable {
    let completion: ModuleCompletion

    init(_ completion: @escaping ModuleCompletion) {
        self.completion = completion
    }

    /// Answers go out on the main thread, as the core's own modules do.
    func answer(_ values: [String: WireValue]) {
        let encoded = try? WireMap.encode(values)
        DispatchQueue.main.async {
            if let encoded {
                self.completion(.success, encoded)
            } else {
                self.completion(.failure, Data("Cannot encode the credentials answer".utf8))
            }
        }
    }
}
