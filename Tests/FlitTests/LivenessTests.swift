import XCTest
@testable import Flit

/// FLIT's capture endpoint, revealing four steps and remembering what it was sent.
final class CaptureServer: Transport {
    var sign = true
    var attestation: String? = "verified"
    var refuseStart: String?
    private(set) var sent: [[String: Any]] = []
    private(set) var urls: [URL] = []

    func post(_ body: Data, to url: URL) async throws -> (Int, Data) {
        let request = (try JSONSerialization.jsonObject(with: body)) as! [String: Any]
        sent.append(request)
        urls.append(url)
        if request["action"] as? String == "start", let reason = refuseStart {
            return (400, try JSONSerialization.data(withJSONObject: [
                "data": NSNull(), "errors": [["text": "No", "context": ["reason": reason]]],
            ]))
        }
        let next = request["action"] as? String == "start" ? 0 : (request["step"] as! Int) + 1
        var data: [String: Any]
        if next == 4 {
            data = ["done": true]
        } else {
            data = ["step": next, "prompt": ["center", "left", "up", "right"][next], "of": 4, "frames": [2, 6], "respond_within_ms": 6000]
            if sign { data["sign"] = true; data["nonce"] = "nonce-\(next)" }
        }
        if next > 0, sign, let attestation = attestation { data["attestation"] = attestation }
        return (200, try JSONSerialization.data(withJSONObject: ["data": data, "errors": []]))
    }

    var steps: [[String: Any]] { sent.filter { $0["action"] == nil } }
}

final class StillCamera: FlitFrameSource {
    var grabs = 0
    func grab() async throws -> Data { grabs += 1; return Data("jpeg \(grabs)".utf8) }
}

final class LivenessTests: XCTestCase {
    let session: [String: Any] = [
        "capture_token": "ch_1.secret", "capture_path": "/api/v1/liveness/capture", "display": ["amount": "5000.00"],
    ]
    let api = URL(string: "https://api.example.test")!
    let key = "flit_pk_test"

    func capture(_ server: CaptureServer, _ attestor: FakeAttestor?, _ store: MemoryStore = MemoryStore()) -> LivenessCapture {
        var clock: TimeInterval = 0
        var capture = LivenessCapture(transport: server, frames: StillCamera(), attestor: attestor, store: store)
        capture.sleep = { clock += Double($0) / 1e9 }
        capture.now = { clock }
        return capture
    }

    @MainActor
    func run(_ capture: LivenessCapture) async throws -> [String] {
        var shown: [String] = []
        try await capture.run(session: session, key: key, api: api) { prompt, _ in shown.append(prompt) }
        return shown
    }

    func testItStartsAsAnIPhoneAndAnswersEachPromptAsRevealed() async throws {
        let server = CaptureServer()

        let shown = try await run(capture(server, FakeAttestor()))

        XCTAssertEqual(shown, ["center", "left", "up", "right", "done"])
        XCTAssertEqual(server.urls.first, URL(string: "https://api.example.test/api/v1/liveness/capture"))
        XCTAssertEqual(server.sent.first?["platform"] as? String, "ios")
        XCTAssertEqual(server.sent.first?["token"] as? String, "ch_1.secret")
        let first = try XCTUnwrap(server.steps.first?["frames"] as? [[String: Any]])
        XCTAssertEqual(first.count, 3)
        // Timed from the reveal: the settle, then the interval between frames.
        XCTAssertEqual(first.map { $0["t"] as? Int }, [900, 1120, 1340])
    }

    func testTheFirstStepAttestsANewKeyAndTheRestSignWithIt() async throws {
        let server = CaptureServer()
        let attestor = FakeAttestor()
        let store = MemoryStore()

        _ = try await run(capture(server, attestor, store))

        let proofs = server.steps.compactMap { $0["proof"] as? [String: Any] }
        XCTAssertEqual(proofs.count, 4)
        XCTAssertNotNil(proofs[0]["attestation"])
        XCTAssertTrue(proofs.dropFirst().allSatisfy { $0["assertion"] != nil && $0["key_id"] as? String == "key-1" })
        XCTAssertEqual(attestor.keys, 1)
        XCTAssertEqual(store.read(Attestation.storeName(for: key)), "key-1")
    }

    func testEachProofIsOverItsOwnStepsFrames() async throws {
        let server = CaptureServer()
        let attestor = FakeAttestor()

        _ = try await run(capture(server, attestor))

        let step = server.steps[1]
        let frames = (step["frames"] as! [[String: Any]]).map {
            (t: $0["t"] as! Int, jpeg: Data(base64Encoded: $0["image"] as! String)!)
        }
        XCTAssertEqual(attestor.signed[0].1, LivenessCapture.digest(nonce: "nonce-1", step: 1, frames: frames))
    }

    func testTheDigestIsTheOneFlitBuilds() {
        // The same vector as FLIT's server test.
        let frames = [(t: 900, jpeg: Data("jpeg bytes".utf8)), (t: 1120, jpeg: Data("jpeg bytes".utf8))]
        let hex = LivenessCapture.digest(nonce: "n0nce", step: 2, frames: frames).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(hex, "f3207717919b27b4cb079ff96a6ba130e10fb0894244f69dea065ff90ff2c977")
    }

    func testAStoredKeySignsFromTheFirstStep() async throws {
        let server = CaptureServer()
        let attestor = FakeAttestor()
        let store = MemoryStore()
        store.write("key-old", for: Attestation.storeName(for: key))

        _ = try await run(capture(server, attestor, store))

        XCTAssertEqual(attestor.keys, 0)
        XCTAssertEqual(attestor.signed.count, 4)
    }

    func testAKeyFlitDoesNotKnowIsForgotten() async throws {
        let server = CaptureServer()
        server.attestation = "absent"
        let store = MemoryStore()
        store.write("key-old", for: Attestation.storeName(for: key))

        _ = try await run(capture(server, FakeAttestor(), store))

        XCTAssertEqual(store.read(Attestation.storeName(for: key)), "")
    }

    func testAPhoneThatCannotAttestSaysSo() async throws {
        let server = CaptureServer()
        let attestor = FakeAttestor()
        attestor.isSupported = false

        _ = try await run(capture(server, attestor))

        XCTAssertEqual((server.steps[0]["proof"] as? [String: Any])?["unavailable"] as? String, "unsupported")
    }

    func testNothingIsSignedWhenFlitDoesNotAsk() async throws {
        let server = CaptureServer()
        server.sign = false
        let attestor = FakeAttestor()

        _ = try await run(capture(server, attestor))

        XCTAssertTrue(server.steps.allSatisfy { $0["proof"] == nil })
        XCTAssertEqual(attestor.keys, 0)
    }

    func testARefusalCarriesFlitsReason() async {
        let server = CaptureServer()
        server.refuseStart = "reference_required"

        do {
            _ = try await run(capture(server, FakeAttestor()))
            XCTFail("expected a refusal")
        } catch {
            XCTAssertEqual(error as? FlitLivenessError, .refused("reference_required"))
        }
    }

    func testASessionThatIsNotBuiltInIsRefusedBeforeAnythingIsSent() async {
        let server = CaptureServer()
        var capture = capture(server, nil)
        capture.framesPerStep = 3

        do {
            try await capture.run(session: ["url": "https://vendor.example"], key: key, api: api) { _, _ in }
            XCTFail("expected a refusal")
        } catch {
            XCTAssertEqual(error as? FlitLivenessError, .invalidSession)
        }
        XCTAssertTrue(server.sent.isEmpty)
    }
}
