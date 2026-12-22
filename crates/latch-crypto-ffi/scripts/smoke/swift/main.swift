// A phone played in Swift through the generated binding, against the
// example workstation (examples/workstation.rs). The decision key is a
// CryptoKit P-256 key. `SecureEnclave.P256.Signing.PrivateKey` has the same
// methods; this test uses the software key so that it runs on any Mac.
//
// Run by scripts/check-bindings.sh on macOS. Argument: path of the
// workstation program.
//
// To verify: this file has not been compiled or run. It was written on a
// machine without a Swift compiler.

import CryptoKit
import Foundation

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

func unhex(_ text: String) -> Data {
    var data = Data()
    var index = text.startIndex
    while index < text.endIndex {
        let next = text.index(index, offsetBy: 2)
        data.append(UInt8(text[index..<next], radix: 16)!)
        index = next
    }
    return data
}

func check(_ condition: Bool, _ message: @autoclosure () -> String = "check failed", line: UInt = #line) {
    if !condition {
        FileHandle.standardError.write("line \(line): \(message())\n".data(using: .utf8)!)
        exit(1)
    }
}

final class Workstation {
    private let process = Process()
    private let toWorkstation = Pipe()
    private let fromWorkstation = Pipe()
    private var buffer = Data()
    private(set) var link = ""

    init(program: String) throws {
        process.executableURL = URL(fileURLWithPath: program)
        process.standardInput = toWorkstation
        process.standardOutput = fromWorkstation
        try process.run()
        link = read("link")
    }

    private func read(_ word: String) -> String {
        while true {
            if let end = buffer.firstIndex(of: 0x0a) {
                let line = String(decoding: buffer[buffer.startIndex..<end], as: UTF8.self)
                buffer.removeSubrange(buffer.startIndex...end)
                check(line.hasPrefix(word + " "), "expected '\(word) ...' from the workstation, got: \(line)")
                return String(line.dropFirst(word.count + 1))
            }
            let more = fromWorkstation.fileHandleForReading.availableData
            check(!more.isEmpty, "the workstation stopped")
            buffer.append(more)
        }
    }

    func ask(_ line: String, _ word: String) -> String {
        toWorkstation.fileHandleForWriting.write((line + "\n").data(using: .utf8)!)
        return read(word)
    }

    func close() {
        toWorkstation.fileHandleForWriting.closeFile()
        process.waitUntilExit()
    }
}

let workstation = try Workstation(program: CommandLine.arguments[1])
let v = versions()
print("binding \(v.bindingVersion), protocol \(v.protocolVersion), schema \(v.schemaVersion)")

// Pair. The public key goes in as 04 || X || Y.
let info = try parsePairingLink(link: workstation.link)
check(info.workstationLabel == "Smoke test")
let decisionKey = P256.Signing.PrivateKey()
check(decisionKey.publicKey.x963Representation.count == 65)
let keys = try createDeviceKeys()
let pairing = try respondToPairing(
    link: workstation.link,
    keys: keys,
    decisionPublicKey: decisionKey.publicKey.x963Representation,
    device: DeviceInfo(label: "Swift smoke test", platform: .ios),
    push: PushRegistration(service: .noPush)
)
check(pairing.request.url == "\(info.relayUrl)/v1/pair/\(info.slotId)/complete")
let accepted = workstation.ask("accept \(hex(pairing.handshake))", "code").split(separator: " ").map(String.init)
check(accepted[0] == pairing.code, "the two sides show different codes")
check(accepted[1] == pairing.deviceId)
var state = pairing.state
check(accepted[2] == hex(try sessionInfo(state: state).decisionPublicKey), "the workstation got another decision key")

// The pairing confirmation.
let pairedEnvelope = unhex(workstation.ask("paired", "envelope"))
let paired = try openEnvelope(state: state, envelope: pairedEnvelope)
state = paired.newState
if case .paired = paired.message {} else { check(false, "expected the pairing confirmation") }
do {
    _ = try openEnvelope(state: state, envelope: pairedEnvelope)
    check(false, "an envelope opened twice")
} catch LatchError.Replay {
} catch {
    check(false, "expected Replay, got \(error)")
}

// A high-risk event, approved with a DER signature.
let first = try openEnvelope(state: state, envelope: unhex(workstation.ask("event HIGH", "envelope")))
state = first.newState
guard case let .event(highSummary, highJson) = first.message else {
    check(false, "expected an event")
    exit(1)
}
check(highSummary.riskLevel == .high)
check(highSummary.eventType == .approvalRequest)
check(highSummary.biometricDecisions.contains(.approve))
check(!highSummary.acceptedDecisions.contains(.editArgs))
check(try eventSummary(eventJson: highJson) == highSummary)
do {
    _ = try prepareDecision(
        state: state, eventJson: highJson, kind: .approve, options: DecisionOptions(userPresence: .deviceUnlocked))
    check(false, "a high-risk approval without biometrics was prepared")
} catch LatchError.BiometricRequired {
} catch {
    check(false, "expected BiometricRequired, got \(error)")
}
let approve = try prepareDecision(
    state: state, eventJson: highJson, kind: .approve, options: DecisionOptions(userPresence: .biometric))
do {
    let other = try P256.Signing.PrivateKey().signature(for: approve.signingInput)
    _ = try finishDecision(
        state: state, prepared: approve.prepared, signature: other.derRepresentation, encoding: .der)
    check(false, "a signature by another key was accepted")
} catch LatchError.InvalidSignature {
} catch {
    check(false, "expected InvalidSignature, got \(error)")
}
let der = try decisionKey.signature(for: approve.signingInput).derRepresentation
let sealedApprove = try finishDecision(state: state, prepared: approve.prepared, signature: der, encoding: .der)
state = sealedApprove.newState
let answer = workstation.ask("decision \(hex(sealedApprove.request.body))", "accepted")
check(answer == "APPROVE biometric", "the workstation read the decision as: \(answer)")

// A second event, steered, with the signature as r || s.
let second = try openEnvelope(state: state, envelope: unhex(workstation.ask("event MEDIUM", "envelope")))
state = second.newState
guard case let .event(mediumSummary, mediumJson) = second.message else {
    check(false, "expected an event")
    exit(1)
}
let steer = try prepareDecision(
    state: state, eventJson: mediumJson, kind: .steer,
    options: DecisionOptions(userPresence: .deviceUnlocked, steerText: "Use a transaction."))
let raw = try decisionKey.signature(for: steer.signingInput).rawRepresentation
check(raw.count == 64)
let sealedSteer = try finishDecision(state: state, prepared: steer.prepared, signature: raw, encoding: .raw)
state = sealedSteer.newState
check(workstation.ask("decision \(hex(sealedSteer.request.body))", "accepted") == "STEER device_unlocked")
check(try sessionInfo(state: state).generation == 5)

// A signed request for the relay.
let request = try signRequest(
    authKey: keys.authKey, deviceId: pairing.deviceId, relayUrl: pairing.relayUrl, request: sealedSteer.request)
check(request.method == "POST")
check(request.url == "https://relay.example/v1/events/\(mediumSummary.eventId)/decision")
check(request.headers.map { $0.name } == ["content-type", "latch-device", "latch-timestamp", "latch-signature"])
check(try eventsRequest(deviceId: pairing.deviceId, afterSeq: 7).path == "/v1/devices/\(pairing.deviceId)/events?after=7")

workstation.close()
print("swift smoke test passed")
