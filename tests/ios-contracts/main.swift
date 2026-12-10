import Foundation
import PamNative

// The iOS module against the core's real wire codec: every Restore
// Credentials method answers unsupported on the main thread, and an unknown
// method is a module failure. Prints one line for CI.

final class Received: @unchecked Sendable {
    var lines: [String] = []
}

let module = CredentialsModule()
let received = Received()
for method in ["save", "get", "clear", "isSupported"] {
    module.invoke(method: method, payload: try! WireMap.encode([:])) { status, data in
        let answer = (try? WireMap.decode(data)).map { "\($0["status"].map { "\($0)" } ?? "-")/\($0["error"].map { "\($0)" } ?? "-")" } ?? "bytes"
        received.lines.append("\(method):\(status == .success ? "success" : "failure"):\(Thread.isMainThread):\(answer)")
    }
}
let deadline = Date().addingTimeInterval(5)
while received.lines.count < 4 && Date() < deadline {
    RunLoop.main.run(until: Date().addingTimeInterval(0.01))
}
print(received.lines.sorted().joined(separator: " "))
let expected = Set(["save", "get", "clear"].map { "\($0):success:true:integer(2)/text(\"unsupported\")" } + ["isSupported:failure:true:bytes"])
exit(Set(received.lines) == expected ? 0 : 1)
