// FLIT's built-in liveness check, run from the app. Beta.
//
// FLIT reveals the prompts one at a time: this starts the capture, shows each
// prompt (onPrompt), takes a few frames, and sends them back within the
// step's window; FLIT then reveals the next. FLIT judges the frames on its
// own servers and tells your *server* the verdict. The app only learns that
// the capture finished.
//
// With `attest: true` and your app named in FLIT's attestation settings, each
// step's frames are signed with the app's App Attest key, the same key
// `Flit.collect(key:attest:)` uses. FLIT then records the result as
// `assurance: attested`: the frames came from your unmodified app on a
// genuine iPhone. The camera is the `FlitLiveness` library's `FlitCamera`,
// or anything else that gives JPEG frames:
//
//     import FlitLiveness
//     let camera = try await FlitCamera.start()
//     preview.layer.addSublayer(camera.previewLayer)
//     try await Flit.liveness(session: session, key: "flit_pk_...", frames: camera) { prompt, context in
//         show(prompt)  // center, left, right, up, closer, then done
//     }
//     camera.stop()

import CryptoKit
import Foundation

/// Where a capture's frames come from: a JPEG of what the front camera sees
/// now, as the camera sees it (never mirrored).
public protocol FlitFrameSource: AnyObject {
    func grab() async throws -> Data
}

public enum FlitLivenessError: Error, Equatable {
    /// The session is not a built-in liveness session.
    case invalidSession
    /// FLIT could not be reached, or did not answer in time.
    case unreachable(String)
    /// FLIT refused the capture. `reason` is its code, such as
    /// `reference_required`, `no_attempts_remaining` or `challenge_closed`.
    case refused(String)
    /// The frame source could not give a frame.
    case camera(String)
}

/// What a prompt is shown with.
public struct FlitPromptContext {
    /// This step, from 0, and how many there are. Nil for "done".
    public let step: Int?
    public let of: Int?
    /// The payout being approved, from the session, to show beside the prompt.
    public let display: [String: Any]?
}

extension Flit {
    public static let defaultAPI = URL(string: "https://api.agentflit.com")!

    /// Run a built-in liveness capture.
    ///
    /// - Parameters:
    ///   - session: The challenge's `session`, from your server.
    ///   - key: Your collection key, `flit_pk_…`. It names the attested key to sign with.
    ///   - frames: The camera.
    ///   - attest: Sign each step with App Attest when FLIT asks for it.
    ///   - onPrompt: Called on the main actor with "center", "left", "right",
    ///     "up" or "closer" ("left" is the person's own left), then "done".
    public static func liveness(
        session: [String: Any],
        key: String,
        frames: FlitFrameSource,
        api: URL = defaultAPI,
        attest: Bool = true,
        timeout: TimeInterval = 10,
        onPrompt: @escaping @MainActor (String, FlitPromptContext) -> Void
    ) async throws {
        try await LivenessCapture(
            transport: URLSessionTransport(timeout: timeout), frames: frames,
            attestor: attest ? AppAttestor() : nil, store: KeychainStore()
        ).run(session: session, key: key, api: api, onPrompt: onPrompt)
    }
}

/// The steps of a capture, with everything it touches passed in so it can be
/// tested without a network, a camera or a Secure Enclave.
struct LivenessCapture {
    let transport: Transport
    let frames: FlitFrameSource
    var attestor: Attestor?
    var store: KeyStore
    var framesPerStep = 3
    /// Time to read a prompt and move before frames are taken.
    var settle: UInt64 = 900_000_000
    var interval: UInt64 = 220_000_000
    var sleep: (UInt64) async -> Void = { try? await Task.sleep(nanoseconds: $0) }
    var now: () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }

    func run(
        session: [String: Any], key: String, api: URL,
        onPrompt: @escaping @MainActor (String, FlitPromptContext) -> Void
    ) async throws {
        guard let token = session["capture_token"] as? String, !token.isEmpty,
              let path = session["capture_path"] as? String,
              let url = URL(string: path, relativeTo: api)?.absoluteURL
        else { throw FlitLivenessError.invalidSession }
        let display = session["display"] as? [String: Any]
        let signer = attestor.map { Signer(attestor: $0, store: store, name: Attestation.storeName(for: key)) }

        var step = try await post(["token": token, "action": "start", "platform": "ios"], to: url)

        while step["done"] as? Bool != true {
            guard let number = step["step"] as? Int, let prompt = step["prompt"] as? String else {
                throw FlitLivenessError.refused("invalid_reply")
            }
            let context = FlitPromptContext(step: number, of: step["of"] as? Int, display: display)
            await onPrompt(prompt, context)

            let bounds = step["frames"] as? [Int] ?? [2, 6]
            let count = min(max(framesPerStep, bounds.first ?? 2), bounds.last ?? 6)
            let revealed = now()
            await sleep(settle)

            var taken: [(t: Int, jpeg: Data)] = []
            for index in 0..<count {
                let jpeg: Data
                do { jpeg = try await frames.grab() } catch { throw FlitLivenessError.camera("\(error)") }
                taken.append((Int(((now() - revealed) * 1000).rounded()), jpeg))
                if index < count - 1 { await sleep(interval) }
            }

            var body: [String: Any] = [
                "token": token, "step": number,
                "frames": taken.map { ["t": $0.t, "image": $0.jpeg.base64EncodedString()] },
            ]
            var made: Proof?
            if step["sign"] as? Bool == true, let nonce = step["nonce"] as? String {
                let digest = LivenessCapture.digest(nonce: nonce, step: number, frames: taken)
                made = await signer?.proof(digest) ?? Proof(body: ["unavailable": "not_asked"])
                body["proof"] = made?.body
            }

            step = try await post(body, to: url)
            if let made = made { signer?.settle(made, status: step["attestation"] as? String) }
        }

        await onPrompt("done", FlitPromptContext(step: nil, of: nil, display: display))
    }

    /// What a step's proof is over. FLIT builds the same bytes:
    /// `liveness|<nonce>|<step>|<t>:<sha256 hex of the JPEG>,...`, hashed.
    static func digest(nonce: String, step: Int, frames: [(t: Int, jpeg: Data)]) -> Data {
        let parts = frames.map { "\($0.t):" + SHA256.hash(data: $0.jpeg).map { String(format: "%02x", $0) }.joined() }
        return Data(SHA256.hash(data: Data("liveness|\(nonce)|\(step)|\(parts.joined(separator: ","))".utf8)))
    }

    private func post(_ body: [String: Any], to url: URL) async throws -> [String: Any] {
        let payload = try JSONSerialization.data(withJSONObject: body)
        let status: Int, data: Data
        do {
            (status, data) = try await transport.post(payload, to: url)
        } catch {
            throw FlitLivenessError.unreachable("\(error)")
        }
        let reply = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        guard (200..<300).contains(status) else {
            let errors = reply?["errors"] as? [[String: Any]]
            let reason = (errors?.first?["context"] as? [String: Any])?["reason"] as? String
            throw FlitLivenessError.refused(reason ?? "HTTP \(status)")
        }
        return reply?["data"] as? [String: Any] ?? [:]
    }
}

/// The App Attest key, for liveness: attested over the first signed step
/// when the app has none, signing every step after.
struct Signer {
    let attestor: Attestor
    let store: KeyStore
    let name: String

    func proof(_ digest: Data) async -> Proof {
        guard attestor.isSupported else { return Proof(body: ["unavailable": "unsupported"]) }

        if let keyId = store.read(name), !keyId.isEmpty {
            do {
                let assertion = try await attestor.sign(keyId: keyId, clientDataHash: digest)
                return Proof(body: ["key_id": keyId, "assertion": assertion.base64EncodedString()])
            } catch AttestorError.invalidKey {
                store.write("", for: name)
            } catch AttestorError.unavailable(let reason) {
                return Proof(body: ["unavailable": reason])
            } catch {
                return Proof(body: ["unavailable": "error"])
            }
        }

        do {
            let keyId = try await attestor.generateKey()
            let attestation = try await attestor.attest(keyId: keyId, clientDataHash: digest)
            // Kept at once, so the next step signs with it rather than
            // attesting another; forgotten in `settle` if FLIT refuses it.
            store.write(keyId, for: name)
            return Proof(body: ["key_id": keyId, "attestation": attestation.base64EncodedString()], newKeyId: keyId)
        } catch AttestorError.unavailable(let reason) {
            return Proof(body: ["unavailable": reason])
        } catch {
            return Proof(body: ["unavailable": "error"])
        }
    }

    /// Forget a key FLIT does not know or would not accept.
    func settle(_ proof: Proof, status: String?) {
        guard proof.body["key_id"] != nil else { return }
        if status == "absent" || (proof.newKeyId != nil && status != "verified") {
            store.write("", for: name)
        }
    }
}
