import Foundation
import PamNative

// The iOS module against the core's real wire codec, with Sign in with Apple
// behind a fake AuthenticationServices: every answer, its thread, and the
// mapping of Apple's errors, credentials and states to the PHP contract.
// Prints one line per failed check, then a summary, for CI.

final class Received: @unchecked Sendable {
    var answers: [String] = []
}

/// Stands in for ASAuthorizationController: answers with the next scripted outcome.
final class FakeApple: AppleIDAuthorizing {
    var outcomes: [AppleAuthorizationOutcome] = []
    var states: [Int?] = []
    var requests: [String] = []
    /// Holds the sheet open until release() runs.
    var held: (() -> Void)?

    func authorize(nonce: String, email: Bool, fullName: Bool, completion: @escaping @MainActor (AppleAuthorizationOutcome) -> Void) {
        requests.append("\(nonce)/\(email)/\(fullName)")
        let outcome = outcomes.removeFirst()
        held = { completion(outcome) }
    }

    func release() {
        let answer = held
        held = nil
        answer?()
    }

    func credentialState(user: String, completion: @escaping @MainActor (Int?) -> Void) {
        requests.append(user)
        completion(states.removeFirst())
    }
}

final class Failures: @unchecked Sendable {
    static let shared = Failures()
    var count = 0
}

func expect(_ condition: Bool, _ what: String) {
    if !condition {
        Failures.shared.count += 1
        print("FAIL \(what)")
    }
}

/// Runs one call and waits for its answer: "success:<main thread>:<wire map>" or "failure:...".
@MainActor
func call(_ module: CredentialsModule, _ method: String, _ payload: [String: WireValue], before: (@MainActor () -> Void)? = nil) -> String {
    let received = Received()
    module.invoke(method: method, payload: try! WireMap.encode(payload)) { status, data in
        let answer = (try? WireMap.decode(data)).map { map in
            map.keys.sorted().map { "\($0)=\(map[$0]!)" }.joined(separator: ",")
        } ?? "bytes"
        received.answers.append("\(status == .success ? "success" : "failure"):\(Thread.isMainThread):\(answer)")
    }
    let deadline = Date().addingTimeInterval(5)
    var released = false
    while received.answers.isEmpty && Date() < deadline {
        RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        if !released, let before {
            before()
            released = true
        }
    }
    return received.answers.first ?? "timeout"
}

@MainActor
func runContracts() {
    let signIn: [String: WireValue] = ["nonce": .text("n0nce-0123456789abcdef"), "email": .flag(true), "fullName": .flag(false)]
    let unsupported = "success:true:error=text(\"unsupported\"),status=integer(2)"
    func failed(_ reason: String) -> String { "success:true:error=text(\"\(reason)\"),status=integer(3)" }
    let domain = AppleSignInAnswers.authorizationErrorDomain

    // Restore Credentials does not exist on iOS.
    let withoutApple = CredentialsModule(apple: { nil })
    for method in ["save", "get", "clear"] {
        expect(call(withoutApple, method, [:]) == unsupported, "\(method) answers unsupported")
    }
    expect(call(withoutApple, "isSupported", [:]) == "failure:true:bytes", "an unknown method is a module failure")

    // Without plugins.credentials.appleSignIn there is no authorizer.
    expect(call(withoutApple, "appleSignIn", signIn) == unsupported, "appleSignIn without the option")
    expect(call(withoutApple, "appleCredentialState", ["user": .text("001.abc.1")]) == unsupported, "appleCredentialState without the option")
    expect(call(CredentialsModule(), "appleSignIn", signIn) == unsupported, "the default module has no Apple on Linux")

    let apple = FakeApple()
    let module = CredentialsModule(apple: { apple })

    // A first sign-in: every field, the token and code as UTF-8 text, likelyReal (2) as wire 3.
    apple.outcomes = [.credential(AppleIDCredentialFields(
        user: "001.abc.1", identityToken: Data("h.p.s".utf8), authorizationCode: Data("c.0.x".utf8),
        email: "x@privaterelay.appleid.com", givenName: "Ana", familyName: "Souza", realUserStatus: 2
    ))]
    expect(call(module, "appleSignIn", signIn, before: apple.release) == "success:true:authorizationCode=text(\"c.0.x\"),email=text(\"x@privaterelay.appleid.com\"),familyName=text(\"Souza\"),givenName=text(\"Ana\"),identityToken=text(\"h.p.s\"),realUserStatus=integer(3),status=integer(1),user=text(\"001.abc.1\")", "first sign-in maps every field")
    expect(apple.requests.last == "n0nce-0123456789abcdef/true/false", "the nonce and scopes reach Apple")

    // A later sign-in: no email or name (empty strings stay out too), unsupported (0) as wire 1.
    apple.outcomes = [.credential(AppleIDCredentialFields(
        user: "001.abc.1", identityToken: Data("h.p.s".utf8), authorizationCode: Data("c.0.x".utf8),
        email: nil, givenName: "", familyName: nil, realUserStatus: 0
    ))]
    expect(call(module, "appleSignIn", signIn, before: apple.release) == "success:true:authorizationCode=text(\"c.0.x\"),identityToken=text(\"h.p.s\"),realUserStatus=integer(1),status=integer(1),user=text(\"001.abc.1\")", "later sign-in has no email or name")

    // What Apple can fail with.
    let errors: [(AppleAuthorizationOutcome, String, String)] = [
        (.error(domain: domain, code: 1001), "cancelled", "the user closed the sheet"),
        (.error(domain: domain, code: 1005), "notInteractive", "notInteractive"),
        (.error(domain: domain, code: 1004), "failed", "failed"),
        (.error(domain: domain, code: 1002), "failed", "invalidResponse from Apple"),
        (.error(domain: domain, code: 1003), "failed", "notHandled"),
        (.error(domain: domain, code: 1000), "unexpectedError", "unknown (no entitlement or no Apple Account)"),
        (.error(domain: NSURLErrorDomain, code: 1001), "unexpectedError", "the same code in another domain"),
        (.otherCredential, "failed", "a credential that is not an Apple ID one"),
        (.credential(AppleIDCredentialFields(user: "001.abc.1", identityToken: nil, authorizationCode: Data("c".utf8), email: nil, givenName: nil, familyName: nil, realUserStatus: 1)), "failed", "no identity token"),
        (.credential(AppleIDCredentialFields(user: "001.abc.1", identityToken: Data([0xFF, 0xFE]), authorizationCode: Data("c".utf8), email: nil, givenName: nil, familyName: nil, realUserStatus: 1)), "failed", "a token that is not UTF-8"),
        (.credential(AppleIDCredentialFields(user: "", identityToken: Data("h.p.s".utf8), authorizationCode: Data("c".utf8), email: nil, givenName: nil, familyName: nil, realUserStatus: 1)), "failed", "an empty user"),
    ]
    for (outcome, reason, what) in errors {
        apple.outcomes = [outcome]
        expect(call(module, "appleSignIn", signIn, before: apple.release) == failed(reason), what)
    }

    // One sheet at a time: a second sign-in while the first is open is busy, and the first still answers.
    apple.outcomes = [.error(domain: domain, code: 1001)]
    let first = Received()
    module.invoke(method: "appleSignIn", payload: try! WireMap.encode(signIn)) { status, data in
        first.answers.append((try? WireMap.decode(data))?["error"].map { "\($0)" } ?? "-")
    }
    RunLoop.main.run(until: Date().addingTimeInterval(0.05))
    expect(call(module, "appleSignIn", signIn) == failed("busy"), "a second sheet is busy")
    apple.release()
    RunLoop.main.run(until: Date().addingTimeInterval(0.05))
    expect(first.answers == ["text(\"cancelled\")"], "the open sheet still answers")
    apple.outcomes = [.error(domain: domain, code: 1001)]
    expect(call(module, "appleSignIn", signIn, before: apple.release) == failed("cancelled"), "a sheet after the busy one opens")

    // Credential state: Apple's revoked 0, authorized 1, notFound 2, transferred 3 to wire 2, 1, 3, 4.
    for (raw, wire) in [(0, 2), (1, 1), (2, 3), (3, 4)] {
        apple.states = [raw]
        expect(call(module, "appleCredentialState", ["user": .text("001.abc.1")]) == "success:true:status=integer(1),value=integer(\(wire))", "credential state \(raw)")
    }
    apple.states = [nil]
    expect(call(module, "appleCredentialState", ["user": .text("001.abc.1")]) == failed("unexpectedError"), "Apple failed the state")
    apple.states = [9]
    expect(call(module, "appleCredentialState", ["user": .text("001.abc.1")]) == failed("unexpectedError"), "a state Apple may add later")
    expect(apple.requests.last == "001.abc.1", "the user reaches Apple")

    // Payloads outside the contract never reach Apple.
    let before = apple.requests.count
    for (method, payload) in [
        ("appleSignIn", ["email": WireValue.flag(true), "fullName": .flag(true)]),
        ("appleSignIn", ["nonce": .integer(1), "email": .flag(true), "fullName": .flag(true)]),
        ("appleSignIn", ["nonce": .text("n"), "email": .text("yes"), "fullName": .flag(true)]),
        ("appleCredentialState", [:]),
    ] {
        expect(call(module, method, payload) == "failure:true:bytes", "\(method) refuses \(payload)")
    }
    expect(apple.requests.count == before, "no bad payload reached Apple")

}

MainActor.assumeIsolated {
    runContracts()
}
let failures = Failures.shared.count
print(failures == 0 ? "credentials iOS contracts: all passed" : "credentials iOS contracts: \(failures) failed")
exit(failures == 0 ? 0 : 1)
