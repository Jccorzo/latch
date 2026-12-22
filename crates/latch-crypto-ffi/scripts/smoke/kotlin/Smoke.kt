// A phone played in Kotlin through the generated binding, against the
// example workstation (examples/workstation.rs). The decision key and the
// presence key are JCA P-256 keys: the same `Signature` API an Android app
// uses, with the JVM's software provider in place of the Android Keystore.
// A real app makes the presence key with a rule that asks for a biometric
// check at every use.
//
// Run by scripts/check-bindings.sh. Argument: path of the workstation program.

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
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

    // Pair. The public keys go in as `getEncoded()` returns them.
    val info = parsePairingLink(workstation.link)
    check(info.workstationLabel == "Smoke test")
    val decisionKey = newDecisionKey()
    val presenceKey = newDecisionKey()
    check(decisionKey.public.encoded.size == 91) { "the JCA public key is not 91 bytes of X.509" }
    val keys = createDeviceKeys()
    val pairing =
        respondToPairing(
            workstation.link,
            keys,
            decisionKey.public.encoded,
            presenceKey.public.encoded,
            DeviceInfo(label = "Kotlin smoke test", platform = Platform.ANDROID),
            PushRegistration(service = PushService.NO_PUSH),
        )
    check(pairing.request.url == "${info.relayUrl}/v1/pair/${info.slotId}/complete")
    val accepted = workstation.ask("accept ${hex(pairing.handshake)}", "code").split(" ")
    check(accepted[0] == pairing.code) { "the two sides show different codes" }
    check(accepted[1] == pairing.deviceId)
    var state = pairing.state
    check(accepted[2] == hex(sessionInfo(state).decisionPublicKey)) { "the workstation got another decision key" }
    check(accepted[3] == hex(sessionInfo(state).presencePublicKey)) { "the workstation got another presence key" }
    expectError<LatchException.InvalidKey>("one key for both purposes") {
        respondToPairing(
            workstation.link,
            createDeviceKeys(),
            decisionKey.public.encoded,
            decisionKey.public.encoded,
            DeviceInfo(label = "Kotlin smoke test", platform = Platform.ANDROID),
            PushRegistration(service = PushService.NO_PUSH),
        )
    }

    // The pairing confirmation.
    val pairedEnvelope = unhex(workstation.ask("paired", "envelope"))
    val paired = openEnvelope(state, pairedEnvelope)
    state = paired.newState
    check(paired.message is IncomingMessage.Paired)
    expectError<LatchException.Replay>("opening an envelope twice") { openEnvelope(state, pairedEnvelope) }

    // A high-risk event, approved with a DER signature.
    val first = openEnvelope(state, unhex(workstation.ask("event HIGH", "envelope")))
    state = first.newState
    val high = first.message as IncomingMessage.Event
    check(high.summary.riskLevel == RiskLevel.HIGH)
    check(high.summary.eventType == EventType.APPROVAL_REQUEST)
    check(!high.summary.acknowledgeOnly)
    check(DecisionKind.APPROVE in high.summary.biometricDecisions)
    check(DecisionKind.EDIT_ARGS !in high.summary.acceptedDecisions)
    check(eventSummary(high.eventJson) == high.summary)
    expectError<LatchException.BiometricRequired>("a high-risk approval without biometrics") {
        prepareDecision(state, high.eventJson, DecisionKind.APPROVE, DecisionOptions(UserPresence.DEVICE_UNLOCKED))
    }
    val approve = prepareDecision(state, high.eventJson, DecisionKind.APPROVE, DecisionOptions(UserPresence.BIOMETRIC))
    expectError<LatchException.InvalidSignature>("a signature by another key") {
        val other = sign("SHA256withECDSA", newDecisionKey(), approve.signingInput)
        finishDecision(state, approve.prepared, other, SignatureEncoding.DER)
    }
    // A biometric decision is signed with the presence key. The decision
    // key's signature over the same bytes is refused.
    check(approve.signingKey == DecisionSigningKey.PRESENCE)
    expectError<LatchException.InvalidSignature>("a biometric decision signed with the decision key") {
        val unlocked = sign("SHA256withECDSA", decisionKey, approve.signingInput)
        finishDecision(state, approve.prepared, unlocked, SignatureEncoding.DER)
    }
    val der = sign("SHA256withECDSA", presenceKey, approve.signingInput)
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
    check(steer.signingKey == DecisionSigningKey.DECISION)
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
    val seen = prepareDecision(state, notice.eventJson, DecisionKind.APPROVE, DecisionOptions(UserPresence.NOT_VERIFIED))
    val sealedSeen =
        finishDecision(state, seen.prepared, sign("SHA256withECDSA", decisionKey, seen.signingInput), SignatureEncoding.DER)
    state = sealedSeen.newState
    check(workstation.ask("decision ${hex(sealedSeen.request.body)}", "accepted") == "APPROVE none")
    check(sessionInfo(state).generation == 7uL) { "generation is ${sessionInfo(state).generation}" }

    // The workstation says it refused a decision.
    val fourth = openEnvelope(state, unhex(workstation.ask("refuse", "envelope")))
    state = fourth.newState
    val refused = fourth.message as IncomingMessage.DecisionRefused
    check(refused.eventId == notice.summary.eventId)
    check(refused.reason == RefusalReason.PRESENCE_REQUIRED)
    check(sessionInfo(state).generation == 8uL) { "generation is ${sessionInfo(state).generation}" }

    // A refusal from the relay, read from its body, and from the status alone.
    val body = """{"code":"not_found","message":"no such event"}""".toByteArray()
    val refusal = parseErrorResponse(404u.toUShort(), body)
    check(refusal.code == RelayErrorCode.NOT_FOUND && refusal.message == "no such event")
    check(refusal.sealedEnvelope == SealedEnvelopeRule.TAKE_BACK)
    val fromProxy = parseErrorResponse(403u.toUShort(), "<html>".toByteArray())
    check(fromProxy.code == RelayErrorCode.UNAUTHORIZED && fromProxy.message == null)
    check(fromProxy.sealedEnvelope == SealedEnvelopeRule.SEND_AGAIN)
    check(parseErrorResponse(302u.toUShort(), ByteArray(0)).code == RelayErrorCode.UNRECOGNIZED)

    // A signed request for the relay.
    val request = signRequest(keys.authKey, pairing.deviceId, pairing.relayUrl, sealedSteer.request)
    check(request.method == "POST")
    check(request.url == "https://relay.example/v1/events/${medium.summary.eventId}/decision")
    check(request.headers.map { it.name } == listOf("content-type", "latch-device", "latch-timestamp", "latch-signature"))
    check(eventsRequest(pairing.deviceId, 7uL).path == "/v1/devices/${pairing.deviceId}/events?after=7")

    workstation.close()
    println("kotlin smoke test passed")
}
