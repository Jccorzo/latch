// A phone played in Swift through the generated binding, against the
// example workstation (examples/workstation.rs). The decision key is a
// CryptoKit P-256 key. `SecureEnclave.P256.Signing.PrivateKey` has the same
// methods; this test uses the software key so that it runs on any Mac.
//
// Run by scripts/check-bindings.sh on macOS. Argument: path of the
// workstation program.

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
    push: PushRegistration.noPush
)
check(pairing.request.url == "\(info.relayUrl)/v1/pair/\(info.slotId)/complete")
let accepted = workstation.ask("accept \(hex(pairing.handshake))", "code").split(separator: " ").map(String.init)
// No code before the workstation's value has been checked against the link.
do {
    _ = try pairingCode(pendingCode: pairing.pendingCode, pairingReveal: Data(repeating: 7, count: 32))
    check(false, "a value the link did not commit to gave a code")
} catch LatchError.PairingRevealMismatch {}
let code = try pairingCode(pendingCode: pairing.pendingCode, pairingReveal: unhex(accepted[3]))
check(accepted[0] == code, "the two sides show different codes")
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

// A registration with a Live Activity on show, and one the library refuses.
let registration = try pushTokenRequest(
    deviceId: pairing.deviceId,
    push: .apns(
        token: "74657374", appId: "com.example.latch",
        liveActivity: LiveActivityTokens(
            startToken: nil, updates: [LiveActivityUpdate(activityId: "activity-1", token: "746f6b656e")]),
        environment: .sandbox))
check(registration.method == "PUT")
do {
    _ = try pushTokenRequest(deviceId: pairing.deviceId, push: .fcm(token: "a token", appId: nil, liveActivity: false))
    check(false, "a token with a space was taken")
} catch LatchError.InvalidArgument {}

// A high-risk event that arrives in a push, approved with a DER signature.
let carried = unhex(workstation.ask("event HIGH", "envelope")).base64EncodedString()
    .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
    .replacingOccurrences(of: "=", with: "")
let push = try parsePushBody(
    body: Data(
        """
        {"v":"1","k":"alert","e":"evt_smoke","d":"\(pairing.deviceId)","s":"3","x":"1800000000000","c":"\(carried)"}
        """.utf8))
check(push.kind == .alert && push.eventId == "evt_smoke" && push.deviceId == pairing.deviceId)
let first = try openEnvelope(state: state, envelope: push.envelope!)
state = first.newState
guard case let .event(highSummary, highJson) = first.message else {
    check(false, "expected an event")
    exit(1)
}
check(highSummary.riskLevel == .high)
check(highSummary.eventType == .approvalRequest)
check(!highSummary.acknowledgeOnly)
check(highSummary.biometricDecisions.contains(.approve))
check(!highSummary.acceptedDecisions.contains(.editArgs))
check(try eventSummary(eventJson: highJson) == highSummary)
do {
    _ = try prepareDecision(
        state: state, eventJson: highJson, kind: .approve, options: DecisionOptions(userPresence: .deviceUnlocked))
    check(false, "a high-risk approval without biometrics was prepared")
} catch LatchError.PresenceRequired {
} catch {
    check(false, "expected PresenceRequired, got \(error)")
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
// A field on a kind that does not take it, and a grant outside its limits,
// are refused before anything is signed.
do {
    _ = try prepareDecision(
        state: state, eventJson: mediumJson, kind: .approve,
        options: DecisionOptions(userPresence: .deviceUnlocked, steerText: ""))
    check(false, "an approval with steer text was prepared")
} catch LatchError.DecisionUnexpectedField {
} catch {
    check(false, "expected DecisionUnexpectedField, got \(error)")
}
check(maxGrantTtlSeconds() == 28800)
do {
    let tooLong = PatternGrant(pattern: "npm test*", ttlSeconds: maxGrantTtlSeconds() + 1, scope: .session)
    _ = try prepareDecision(
        state: state, eventJson: mediumJson, kind: .approvePattern,
        options: DecisionOptions(userPresence: .deviceUnlocked, patternGrant: tooLong))
    check(false, "a grant for more than eight hours was prepared")
} catch LatchError.InvalidGrant {
} catch {
    check(false, "expected InvalidGrant, got \(error)")
}
let raw = try decisionKey.signature(for: steer.signingInput).rawRepresentation
check(raw.count == 64)
let sealedSteer = try finishDecision(state: state, prepared: steer.prepared, signature: raw, encoding: .raw)
state = sealedSteer.newState
check(workstation.ask("decision \(hex(sealedSteer.request.body))", "accepted") == "STEER device_unlocked")
check(try sessionInfo(state: state).generation == 5)

// An approval request whose agent cannot be held back: a notice. It takes one
// decision, which means "seen", and that needs no biometric check even at
// high risk.
let third = try openEnvelope(state: state, envelope: unhex(workstation.ask("notice HIGH", "envelope")))
state = third.newState
guard case let .event(noticeSummary, noticeJson) = third.message else {
    check(false, "expected an event")
    exit(1)
}
check(noticeSummary.acknowledgeOnly)
check(noticeSummary.acceptedDecisions == [.approve])
check(noticeSummary.biometricDecisions.isEmpty)
let seen = try prepareDecision(
    state: state, eventJson: noticeJson, kind: .approve, options: DecisionOptions(userPresence: .deviceUnlocked))
let seenSignature = try decisionKey.signature(for: seen.signingInput).derRepresentation
let sealedSeen = try finishDecision(state: state, prepared: seen.prepared, signature: seenSignature, encoding: .der)
state = sealedSeen.newState
check(workstation.ask("decision \(hex(sealedSeen.request.body))", "accepted") == "APPROVE device_unlocked")
check(try sessionInfo(state: state).generation == 7)

// The workstation says it refused a decision.
let fourth = try openEnvelope(state: state, envelope: unhex(workstation.ask("refuse", "envelope")))
state = fourth.newState
guard
    case let .decisionResult(refusedEventId, refusedOutcome, refusedReason, refusedOver, refusedBy, refusedAbout) =
        fourth.message
else {
    check(false, "expected a refused decision")
    exit(1)
}
check(refusedEventId == noticeSummary.eventId)
check(refusedOutcome == .refused && !refusedOver)
check(refusedReason == .presenceRequired && refusedBy == nil)
check(refusedAbout == DecisionRef(decision: .approve, decisionNonce: sealedSeen.decisionNonce))
check(try sessionInfo(state: state).generation == 8)

// The user stops the agent, with no event that waits. The keystore signs the
// raw form this time, and the workstation says what became of it.
guard let session = noticeSummary.agentSession else {
    check(false, "the event names no session")
    exit(1)
}
check(session.harness == "claude-code" && session.sessionId == "session-1")
do {
    _ = try prepareStop(state: state, session: session, userPresence: .notVerified)
    check(false, "a stop from a locked phone was accepted")
} catch LatchError.PresenceRequired {
} catch {
    check(false, "expected PresenceRequired, got \(error)")
}
let stop = try prepareStop(state: state, session: session, userPresence: .deviceUnlocked)
let stopSignature = try decisionKey.signature(for: stop.signingInput).rawRepresentation
let sealedStop = try finishCommand(state: state, prepared: stop.prepared, signature: stopSignature, encoding: .raw)
state = sealedStop.newState
check(sealedStop.request.path == "/v1/devices/\(pairing.deviceId)/messages")
let fifth = try openEnvelope(
    state: state, envelope: unhex(workstation.ask("stop \(hex(sealedStop.request.body))", "envelope")))
state = fifth.newState
guard case let .commandResult(commandId, stopOutcome, stopReason, keptUntil) = fifth.message else {
    check(false, "expected the result of a stop")
    exit(1)
}
check(commandId == sealedStop.commandId)
check(stopOutcome == .kept && stopReason == nil && keptUntil == 1_800_000_000_000)
check(try sessionInfo(state: state).generation == 10)

// The card asks, and is answered. The key alone opens the state; the answer
// is made with the session, like every other. The workstation's key has moved
// on, and the app follows it: the session state first, then the copy.
guard let key = try cardKeyToStore(state: state, stored: nil) else {
    check(false, "the pairing gave no card key")
    exit(1)
}
let sealedCard = unhex(workstation.ask("card MEDIUM", "card"))
let cardData = sealedCard.base64EncodedString()
    .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
    .replacingOccurrences(of: "=", with: "")
let cardPush = try parseCardPush(
    body: Data("{\"v\":\"1\",\"k\":\"card\",\"d\":\"\(pairing.deviceId)\",\"l\":\"\(cardData)\"}".utf8))
check(cardPush == CardPush(deviceId: pairing.deviceId, entry: CardEntry(state: sealedCard, awaySinceUnixMs: nil)))
let openedCard = try openCard(state: state, sealed: sealedCard)
let card = openedCard.card
check(try openCardState(cardKey: key, sealed: sealedCard) == card)
let said = card.saidAtUnixMs
check(cardNews(saidAtUnixMs: said, keptSaidAtUnixMs: nil, nowUnixMs: said) == .newer)
check(cardNews(saidAtUnixMs: said, keptSaidAtUnixMs: said, nowUnixMs: said) == .same)
check(cardNews(saidAtUnixMs: said, keptSaidAtUnixMs: said + 1, nowUnixMs: said) == .older)
check(cardNews(saidAtUnixMs: said + 300_001, keptSaidAtUnixMs: said, nowUnixMs: said) == .clocksDiffer)
guard let stateWithNextKey = openedCard.newState else {
    check(false, "the key did not move on")
    exit(1)
}
state = stateWithNextKey
let nextKey = try cardKeyToStore(state: state, stored: key)
check(try nextKey != nil && nextKey == cardKey(state: state))
check(try cardKeyToStore(state: state, stored: nextKey) == nil)
check(try openCard(state: state, sealed: sealedCard).newState == nil)
guard case let .waitingForYou(pendingCount, _, runningCount, _, question) = card.work,
    case let .asked(asked) = question,
    case let .whole(command, _, cwd, _) = asked.text
else {
    check(false, "expected a question on the card")
    exit(1)
}
check(pendingCount == 1 && runningCount == 1 && asked.riskLevel == .medium && asked.eventType == .approvalRequest)
check(command == "rm -rf build" && cwd == "/src/app")
check(asked.canApprove && !asked.bypassMode)
do {
    _ = try prepareCardDecision(
        state: state, sealed: sealedCard, eventId: "evt_other", actionSha256: asked.actionSha256,
        kind: .approve, userPresence: .deviceUnlocked)
    check(false, "an answer for another event than the one on the card was prepared")
} catch LatchError.InvalidArgument {}
do {
    _ = try prepareCardDecision(
        state: state, sealed: sealedCard, eventId: asked.eventId, actionSha256: Data(count: 32),
        kind: .approve, userPresence: .deviceUnlocked)
    check(false, "an answer for another action than the one on the card was prepared")
} catch LatchError.InvalidArgument {}
let onCard = try prepareCardDecision(
    state: state, sealed: sealedCard, eventId: asked.eventId, actionSha256: asked.actionSha256,
    kind: .approve, userPresence: .deviceUnlocked)
let onCardSignature = try decisionKey.signature(for: onCard.signingInput).derRepresentation
let sealedOnCard = try finishDecision(
    state: state, prepared: onCard.prepared, signature: onCardSignature, encoding: .der)
state = sealedOnCard.newState
check(workstation.ask("decision \(hex(sealedOnCard.request.body))", "accepted") == "APPROVE device_unlocked")
check(try sessionInfo(state: state).generation == 12)

// A refusal from the relay, read from its body, and from the status alone.
let notFound = Data("{\"code\":\"not_found\",\"message\":\"no such event\"}".utf8)
let refusal = try parseErrorResponse(status: 404, body: notFound)
check(refusal.code == .notFound && refusal.message == "no such event")
check(refusal.sealedEnvelope == .giveUp)
let fromProxy = try parseErrorResponse(status: 403, body: Data("<html>".utf8))
check(fromProxy.code == .unrecognized && fromProxy.message == nil)
check(fromProxy.sealedEnvelope == .sendAgain)
check(try parseErrorResponse(status: 302, body: Data()).code == .unrecognized)

// A signed request for the relay.
let request = try signRequest(
    authKey: keys.authKey, deviceId: pairing.deviceId, relayUrl: pairing.relayUrl, request: sealedSteer.request)
check(request.method == "POST")
check(request.url == "https://relay.example/v1/events/\(mediumSummary.eventId)/decision")
check(request.headers.map { $0.name } == ["content-type", "latch-device", "latch-timestamp", "latch-signature"])
let atRelayTime = try signRequestAt(
    authKey: keys.authKey, deviceId: pairing.deviceId, relayUrl: pairing.relayUrl, request: sealedSteer.request,
    timestampUnixMs: 1_800_000_000_000)
check(atRelayTime.headers.contains { $0.name == "latch-timestamp" && $0.value == "1800000000000" })
check(try eventsRequest(deviceId: pairing.deviceId, afterSeq: 7).path == "/v1/devices/\(pairing.deviceId)/events?after=7")

workstation.close()
print("swift smoke test passed")
