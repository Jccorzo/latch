// A phone played in Kotlin through the generated binding, against the
// example workstation (examples/workstation.rs). The decision key is a JCA
// P-256 key: the same `Signature` API an Android app uses, with the JVM's
// software provider in place of the Android Keystore.
//
// Run by scripts/check-bindings.sh. Argument: path of the workstation program.

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import latch.crypto.*

fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

fun unhex(text: String): ByteArray = ByteArray(text.length / 2) { text.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

class Workstation(program: String) {
    private val process = ProcessBuilder(program).redirectError(ProcessBuilder.Redirect.INHERIT).start()
    private val reader = process.inputStream.bufferedReader()
    private val writer = process.outputStream.bufferedWriter()
    val link: String = read("link")

    private fun read(word: String): String {
        val line = reader.readLine() ?: error("the workstation stopped")
        check(line.startsWith("$word ")) { "expected '$word ...' from the workstation, got: $line" }
        return line.substring(word.length + 1)
    }

    fun ask(line: String, word: String): String {
        writer.write(line)
        writer.newLine()
        writer.flush()
        return read(word)
    }

    fun close() {
        writer.close()
        process.waitFor()
    }
}

fun newDecisionKey(): KeyPair =
    KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

fun sign(algorithm: String, key: KeyPair, message: ByteArray): ByteArray =
    Signature.getInstance(algorithm).run {
        initSign(key.private)
        update(message)
        sign()
    }

inline fun <reified E : LatchException> expectError(what: String, call: () -> Unit) {
    try {
        call()
    } catch (e: LatchException) {
        check(e is E) { "$what: expected ${E::class.simpleName}, got ${e::class.simpleName}" }
        check(!e.message.isNullOrEmpty()) { "$what: the error has no message" }
        return
    }
    error("$what: expected ${E::class.simpleName}, but the call succeeded")
}

fun main(args: Array<String>) {
    val workstation = Workstation(args[0])
    val v = versions()
    println("binding ${v.bindingVersion}, protocol ${v.protocolVersion}, schema ${v.schemaVersion}")

    // Pair. The public key goes in as `getEncoded()` returns it.
    val info = parsePairingLink(workstation.link)
    check(info.workstationLabel == "Smoke test")
    val decisionKey = newDecisionKey()
    check(decisionKey.public.encoded.size == 91) { "the JCA public key is not 91 bytes of X.509" }
    val keys = createDeviceKeys()
    val pairing =
        respondToPairing(
            workstation.link,
            keys,
            decisionKey.public.encoded,
            DeviceInfo(label = "Kotlin smoke test", platform = Platform.ANDROID),
            PushRegistration.NoPush,
        )
    check(pairing.request.url == "${info.relayUrl}/v1/pair/${info.slotId}/complete")
    val accepted = workstation.ask("accept ${hex(pairing.handshake)}", "code").split(" ")
    // No code before the workstation's value has been checked against the link.
    try {
        pairingCode(pairing.pendingCode, ByteArray(32) { 7 })
        error("a value the link did not commit to gave a code")
    } catch (e: LatchException.PairingRevealMismatch) {
    }
    val code = pairingCode(pairing.pendingCode, unhex(accepted[3]))
    check(accepted[0] == code) { "the two sides show different codes" }
    check(accepted[1] == pairing.deviceId)
    var state = pairing.state
    check(accepted[2] == hex(sessionInfo(state).decisionPublicKey)) { "the workstation got another decision key" }

    // The pairing confirmation.
    val pairedEnvelope = unhex(workstation.ask("paired", "envelope"))
    val paired = openEnvelope(state, pairedEnvelope)
    state = paired.newState
    check(paired.message is IncomingMessage.Paired)
    expectError<LatchException.Replay>("opening an envelope twice") { openEnvelope(state, pairedEnvelope) }

    // A registration with a Live Activity on show, and one the library refuses.
    val activity = LiveActivityTokens(null, listOf(LiveActivityUpdate("activity-1", "746f6b656e")))
    val registration =
        pushTokenRequest(
            pairing.deviceId, PushRegistration.Apns("74657374", "com.example.latch", activity, PushEnvironment.SANDBOX))
    check(registration.method == "PUT")
    expectError<LatchException.InvalidArgument>("a token with a space") {
        pushTokenRequest(pairing.deviceId, PushRegistration.Fcm("a token", null, false))
    }

    // A high-risk event that arrives in a push, approved with a DER signature.
    val carried =
        Base64.getUrlEncoder().withoutPadding().encodeToString(unhex(workstation.ask("event HIGH", "envelope")))
    val text =
        """{"v":"1","k":"alert","e":"evt_smoke","d":"${pairing.deviceId}","s":"3","x":"1800000000000","c":"$carried"}"""
    val push = parsePushBody(text.toByteArray())
    check(push.kind == PushKind.ALERT && push.eventId == "evt_smoke" && push.deviceId == pairing.deviceId)
    val first = openEnvelope(state, push.envelope!!)
    state = first.newState
    val high = first.message as IncomingMessage.Event
    check(high.summary.riskLevel == RiskLevel.HIGH)
    check(high.summary.eventType == EventType.APPROVAL_REQUEST)
    check(!high.summary.acknowledgeOnly)
    check(DecisionKind.APPROVE in high.summary.biometricDecisions)
    check(DecisionKind.EDIT_ARGS !in high.summary.acceptedDecisions)
    check(eventSummary(high.eventJson) == high.summary)
    expectError<LatchException.PresenceRequired>("a high-risk approval without biometrics") {
        prepareDecision(state, high.eventJson, DecisionKind.APPROVE, DecisionOptions(UserPresence.DEVICE_UNLOCKED))
    }
    val approve = prepareDecision(state, high.eventJson, DecisionKind.APPROVE, DecisionOptions(UserPresence.BIOMETRIC))
    expectError<LatchException.InvalidSignature>("a signature by another key") {
        val other = sign("SHA256withECDSA", newDecisionKey(), approve.signingInput)
        finishDecision(state, approve.prepared, other, SignatureEncoding.DER)
    }
    val der = sign("SHA256withECDSA", decisionKey, approve.signingInput)
    val sealedApprove = finishDecision(state, approve.prepared, der, SignatureEncoding.DER)
    state = sealedApprove.newState
    val answer = workstation.ask("decision ${hex(sealedApprove.request.body)}", "accepted")
    check(answer == "APPROVE biometric") { "the workstation read the decision as: $answer" }

    // A second event, steered, with the signature as r || s.
    val second = openEnvelope(state, unhex(workstation.ask("event MEDIUM", "envelope")))
    state = second.newState
    val medium = second.message as IncomingMessage.Event
    val steer =
        prepareDecision(
            state,
            medium.eventJson,
            DecisionKind.STEER,
            DecisionOptions(UserPresence.DEVICE_UNLOCKED, steerText = "Use a transaction."),
        )
    // A field on a kind that does not take it, and a grant outside its limits,
    // are refused before anything is signed.
    expectError<LatchException.DecisionUnexpectedField>("an approval with steer text") {
        prepareDecision(
            state, medium.eventJson, DecisionKind.APPROVE, DecisionOptions(UserPresence.DEVICE_UNLOCKED, steerText = ""))
    }
    check(maxGrantTtlSeconds() == 28800u)
    val tooLong = PatternGrant("npm test*", maxGrantTtlSeconds() + 1u, GrantScope.SESSION)
    expectError<LatchException.InvalidGrant>("a grant for more than eight hours") {
        prepareDecision(
            state,
            medium.eventJson,
            DecisionKind.APPROVE_PATTERN,
            DecisionOptions(UserPresence.DEVICE_UNLOCKED, patternGrant = tooLong),
        )
    }
    val raw = sign("SHA256withECDSAinP1363Format", decisionKey, steer.signingInput)
    check(raw.size == 64)
    val sealedSteer = finishDecision(state, steer.prepared, raw, SignatureEncoding.RAW)
    state = sealedSteer.newState
    check(workstation.ask("decision ${hex(sealedSteer.request.body)}", "accepted") == "STEER device_unlocked")
    check(sessionInfo(state).generation == 5uL) { "generation is ${sessionInfo(state).generation}" }

    // An approval request whose agent cannot be held back: a notice. It takes
    // one decision, which means "seen", and that needs no biometric check
    // even at high risk.
    val third = openEnvelope(state, unhex(workstation.ask("notice HIGH", "envelope")))
    state = third.newState
    val notice = third.message as IncomingMessage.Event
    check(notice.summary.acknowledgeOnly)
    check(notice.summary.acceptedDecisions == listOf(DecisionKind.APPROVE))
    check(notice.summary.biometricDecisions.isEmpty())
    expectError<LatchException.DecisionNotAccepted>("a denial of a notice") {
        prepareDecision(state, notice.eventJson, DecisionKind.DENY, DecisionOptions(UserPresence.DEVICE_UNLOCKED))
    }
    val seen = prepareDecision(state, notice.eventJson, DecisionKind.APPROVE, DecisionOptions(UserPresence.DEVICE_UNLOCKED))
    val sealedSeen =
        finishDecision(state, seen.prepared, sign("SHA256withECDSA", decisionKey, seen.signingInput), SignatureEncoding.DER)
    state = sealedSeen.newState
    check(workstation.ask("decision ${hex(sealedSeen.request.body)}", "accepted") == "APPROVE device_unlocked")
    check(sessionInfo(state).generation == 7uL) { "generation is ${sessionInfo(state).generation}" }

    // The workstation says it refused a decision.
    val fourth = openEnvelope(state, unhex(workstation.ask("refuse", "envelope")))
    state = fourth.newState
    val refused = fourth.message as IncomingMessage.DecisionResult
    check(refused.eventId == notice.summary.eventId)
    check(refused.outcome == DecisionOutcome.REFUSED && !refused.eventOver)
    check(refused.reason == RefusalReason.PRESENCE_REQUIRED && refused.decidedBy == null)
    check(refused.about == DecisionRef(DecisionKind.APPROVE, sealedSeen.decisionNonce))
    check(sessionInfo(state).generation == 8uL) { "generation is ${sessionInfo(state).generation}" }

    // The user stops the agent, with no event that waits. The keystore signs
    // the raw form this time, and the workstation says what became of it.
    val session = checkNotNull(notice.summary.agentSession) { "the event names no session" }
    check(session == AgentSession("claude-code", "session-1"))
    expectError<LatchException.PresenceRequired>("a stop from a locked phone") {
        prepareStop(state, session, UserPresence.NOT_VERIFIED)
    }
    val stop = prepareStop(state, session, UserPresence.DEVICE_UNLOCKED)
    val stopSignature = sign("SHA256withECDSAinP1363Format", decisionKey, stop.signingInput)
    val sealedStop = finishCommand(state, stop.prepared, stopSignature, SignatureEncoding.RAW)
    state = sealedStop.newState
    check(sealedStop.request.path == "/v1/devices/${pairing.deviceId}/messages")
    val fifth = openEnvelope(state, unhex(workstation.ask("stop ${hex(sealedStop.request.body)}", "envelope")))
    state = fifth.newState
    val stopped = fifth.message as IncomingMessage.CommandResult
    check(stopped.commandId == sealedStop.commandId)
    check(stopped.outcome == CommandOutcome.KEPT && stopped.reason == null)
    check(stopped.untilUnixMs == 1_800_000_000_000uL)
    check(sessionInfo(state).generation == 10uL) { "generation is ${sessionInfo(state).generation}" }

    // The card asks, and is answered. The key alone opens the state; the
    // answer is made with the session, like every other. The workstation's key
    // has moved on, and the app follows it: the session state first, then the
    // copy.
    val key = checkNotNull(cardKeyToStore(state, null)) { "the pairing gave no card key" }
    val sealedCard = unhex(workstation.ask("card MEDIUM", "card"))
    val cardData = Base64.getUrlEncoder().withoutPadding().encodeToString(sealedCard)
    val cardPush = parseCardPush("""{"v":"1","k":"card","d":"${pairing.deviceId}","l":"$cardData"}""".toByteArray())
    check(cardPush.deviceId == pairing.deviceId)
    check(cardPush.entry!!.state.contentEquals(sealedCard) && cardPush.entry!!.awaySinceUnixMs == null)
    val openedCard = openCard(state, sealedCard)
    state = checkNotNull(openedCard.newState) { "the key did not move on" }
    val nextKey = checkNotNull(cardKeyToStore(state, key)) { "the copy is behind" }
    check(nextKey.contentEquals(cardKey(state)) && cardKeyToStore(state, nextKey) == null)
    check(openCard(state, sealedCard).newState == null)
    check(openCardState(key, sealedCard).saidAtUnixMs == openedCard.card.saidAtUnixMs)
    val said = openedCard.card.saidAtUnixMs
    check(cardNews(said, null, said) == CardNews.NEWER && cardNews(said, said, said) == CardNews.SAME)
    check(cardNews(said, said + 1UL, said) == CardNews.OLDER)
    check(cardNews(said + 300_001UL, said, said) == CardNews.CLOCKS_DIFFER)
    val waiting = openedCard.card.work as CardWork.WaitingForYou
    check(waiting.pendingCount == 1u && waiting.runningCount == 1u)
    val asked = (waiting.question as CardQuestion.Asked).request
    val whole = asked.text as CardText.Whole
    check(asked.canApprove && !asked.bypassMode)
    check(asked.riskLevel == RiskLevel.MEDIUM && asked.eventType == EventType.APPROVAL_REQUEST)
    check(whole.command == "rm -rf build" && whole.cwd == "/src/app")
    expectError<LatchException.InvalidArgument>("an answer for another event than the one on the card") {
        prepareCardDecision(
            state, sealedCard, "evt_other", asked.actionSha256, DecisionKind.APPROVE, UserPresence.DEVICE_UNLOCKED)
    }
    expectError<LatchException.InvalidArgument>("an answer for another action than the one on the card") {
        prepareCardDecision(
            state, sealedCard, asked.eventId, ByteArray(32), DecisionKind.APPROVE, UserPresence.DEVICE_UNLOCKED)
    }
    val onCard = prepareCardDecision(
        state, sealedCard, asked.eventId, asked.actionSha256, DecisionKind.APPROVE, UserPresence.DEVICE_UNLOCKED)
    val onCardSignature = sign("SHA256withECDSA", decisionKey, onCard.signingInput)
    val sealedOnCard = finishDecision(state, onCard.prepared, onCardSignature, SignatureEncoding.DER)
    state = sealedOnCard.newState
    check(workstation.ask("decision ${hex(sealedOnCard.request.body)}", "accepted") == "APPROVE device_unlocked")
    check(sessionInfo(state).generation == 12uL) { "generation is ${sessionInfo(state).generation}" }

    // A refusal from the relay, read from its body, and from the status alone.
    val body = """{"code":"not_found","message":"no such event"}""".toByteArray()
    val refusal = parseErrorResponse(404u.toUShort(), body)
    check(refusal.code == RelayErrorCode.NOT_FOUND && refusal.message == "no such event")
    check(refusal.sealedEnvelope == SealedEnvelopeRule.GIVE_UP)
    val fromProxy = parseErrorResponse(403u.toUShort(), "<html>".toByteArray())
    check(fromProxy.code == RelayErrorCode.UNRECOGNIZED && fromProxy.message == null)
    check(fromProxy.sealedEnvelope == SealedEnvelopeRule.SEND_AGAIN)
    check(parseErrorResponse(302u.toUShort(), ByteArray(0)).code == RelayErrorCode.UNRECOGNIZED)

    // A signed request for the relay.
    val request = signRequest(keys.authKey, pairing.deviceId, pairing.relayUrl, sealedSteer.request)
    check(request.method == "POST")
    check(request.url == "https://relay.example/v1/events/${medium.summary.eventId}/decision")
    check(request.headers.map { it.name } == listOf("content-type", "latch-device", "latch-timestamp", "latch-signature"))
    val atRelayTime =
        signRequestAt(keys.authKey, pairing.deviceId, pairing.relayUrl, sealedSteer.request, 1_800_000_000_000uL)
    check(atRelayTime.headers.any { it.name == "latch-timestamp" && it.value == "1800000000000" })
    check(eventsRequest(pairing.deviceId, 7uL).path == "/v1/devices/${pairing.deviceId}/events?after=7")

    workstation.close()
    println("kotlin smoke test passed")
}
