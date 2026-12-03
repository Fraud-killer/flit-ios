import CryptoKit
import XCTest
@testable import Flit

/// FLIT, answering the two addresses the SDK calls.
final class Server: Transport {
    var challenge: [String: Any]? = ["challenge": "challenge-1", "expires_in": 300, "attestation": ["ios": true, "android": false]]
    var challengeStatus = 200
    var outcome: [String: Any]? = ["status": "verified"]
    private(set) var collected: [[String: Any]] = []
    private(set) var asked = 0

    func post(_ body: Data, to url: URL) async throws -> (Int, Data) {
        let sent = (try JSONSerialization.jsonObject(with: body)) as! [String: Any]
        if url.lastPathComponent == "challenge" {
            asked += 1
            return (challengeStatus, try JSONSerialization.data(withJSONObject: ["data": challenge ?? [:], "errors": []]))
        }
        collected.append(sent)
        var data: [String: Any] = ["visit_token": "vt_1", "device_key": "flit_dk_1", "expires_in": 1800]
        if let outcome = outcome, sent["attestation"] != nil { data["attestation"] = outcome }
        return (200, try JSONSerialization.data(withJSONObject: ["data": data, "errors": []]))
    }

    var proof: [String: Any]? { collected.last?["attestation"] as? [String: Any] }
}

/// The Secure Enclave, pretended.
final class FakeAttestor: Attestor {
    var isSupported = true
    var keys = 0
    var attestFailure: AttestorError?
    var signFailure: AttestorError?
    private(set) var attested: [(String, Data)] = []
    private(set) var signed: [(String, Data)] = []

    func generateKey() async throws -> String { keys += 1; return "key-\(keys)" }
    func attest(keyId: String, clientDataHash: Data) async throws -> Data {
        if let failure = attestFailure { throw failure }
        attested.append((keyId, clientDataHash))
        return Data("attestation of \(keyId)".utf8)
    }
    func sign(keyId: String, clientDataHash: Data) async throws -> Data {
        if let failure = signFailure { throw failure }
        signed.append((keyId, clientDataHash))
        return Data("assertion by \(keyId)".utf8)
    }
}

final class AttestationTests: XCTestCase {
    let endpoint = URL(string: "https://api.example.test/api/v1/collect")!
    let key = "flit_pk_test"

    func collector(_ server: Server, _ store: MemoryStore, _ attestor: FakeAttestor?) -> Collector {
        Collector(transport: server, store: store, device: FakeDevice(), attestor: attestor)
    }

    func testWithoutAskingNothingAboutAttestationIsSent() async throws {
        let server = Server()

        let visit = try await collector(server, MemoryStore(), nil).collect(key: key, endpoint: endpoint)

        XCTAssertEqual(server.asked, 0)
        XCTAssertNil(server.collected[0]["attestation"])
        XCTAssertNil(visit.attestation)
    }

    func testTheFirstCollectionAttestsANewKeyOverTheChallengeAndTheInstallId() async throws {
        let server = Server(), store = MemoryStore(), attestor = FakeAttestor()

        let visit = try await collector(server, store, attestor).collect(key: key, endpoint: endpoint)

        let proof = server.proof!
        XCTAssertEqual(proof["challenge"] as? String, "challenge-1")
        XCTAssertEqual(proof["key_id"] as? String, "key-1")
        XCTAssertEqual(proof["attestation"] as? String, Data("attestation of key-1".utf8).base64EncodedString())
        XCTAssertNil(proof["assertion"])

        // The same bytes FLIT hashes: "<challenge>|<install id>".
        let installId = (server.collected[0]["signals"] as! [String: Any])["install_id"] as! String
        let expected = Data(SHA256.hash(data: Data("challenge-1|\(installId)".utf8)))
        XCTAssertEqual(attestor.attested.first?.1, expected)

        XCTAssertEqual(visit.attestation, "verified")
        XCTAssertEqual(store.read(Attestation.storeName(for: key)), "key-1", "kept once FLIT accepted it")
    }

    func testEveryCollectionAfterSignsWithTheKeptKey() async throws {
        let server = Server(), store = MemoryStore(), attestor = FakeAttestor()
        let collector = self.collector(server, store, attestor)

        _ = try await collector.collect(key: key, endpoint: endpoint)
        _ = try await collector.collect(key: key, endpoint: endpoint)

        XCTAssertEqual(attestor.keys, 1, "one key for the life of the install")
        XCTAssertEqual(server.proof?["key_id"] as? String, "key-1")
        XCTAssertEqual(server.proof?["assertion"] as? String, Data("assertion by key-1".utf8).base64EncodedString())
        XCTAssertNil(server.proof?["attestation"])
        XCTAssertEqual(server.asked, 2, "a fresh challenge each time")
    }

    func testAKeyFlitDidNotAcceptIsNotKept() async throws {
        let server = Server(), store = MemoryStore(), attestor = FakeAttestor()
        server.outcome = ["status": "failed", "reason": "wrong_app"]

        let visit = try await collector(server, store, attestor).collect(key: key, endpoint: endpoint)

        XCTAssertEqual(visit.attestation, "failed")
        XCTAssertNil(store.read(Attestation.storeName(for: key)))
    }

    func testAKeyFlitHasNoRecordOfIsForgottenAndAttestedAgainNextTime() async throws {
        let server = Server(), store = MemoryStore(), attestor = FakeAttestor()
        let collector = self.collector(server, store, attestor)
        _ = try await collector.collect(key: key, endpoint: endpoint)

        server.outcome = ["status": "absent", "reason": "key_unknown"]
        _ = try await collector.collect(key: key, endpoint: endpoint)
        server.outcome = ["status": "verified"]
        _ = try await collector.collect(key: key, endpoint: endpoint)

        XCTAssertEqual(server.proof?["key_id"] as? String, "key-2")
        XCTAssertNotNil(server.proof?["attestation"])
        XCTAssertEqual(store.read(Attestation.storeName(for: key)), "key-2")
    }

    func testAKeyThatDidNotSurviveAReinstallIsReplacedInTheSameCollection() async throws {
        let server = Server(), store = MemoryStore(), attestor = FakeAttestor()
        store.write("key-from-before", for: Attestation.storeName(for: key))
        attestor.signFailure = .invalidKey

        _ = try await collector(server, store, attestor).collect(key: key, endpoint: endpoint)

        XCTAssertEqual(server.proof?["key_id"] as? String, "key-1")
        XCTAssertNotNil(server.proof?["attestation"])
        XCTAssertEqual(store.read(Attestation.storeName(for: key)), "key-1")
    }

    func testAPhoneThatCannotAttestSaysSoAndStillCollects() async throws {
        let server = Server(), attestor = FakeAttestor()
        attestor.isSupported = false

        let visit = try await collector(server, MemoryStore(), attestor).collect(key: key, endpoint: endpoint)

        XCTAssertEqual(visit.token, "vt_1")
        XCTAssertEqual(server.proof as? [String: String], ["unavailable": "unsupported"])
        XCTAssertEqual(attestor.keys, 0)
    }

    func testAppleBeingUnreachableIsReportedAndCollectionGoesOn() async throws {
        let server = Server(), store = MemoryStore(), attestor = FakeAttestor()
        attestor.attestFailure = .unavailable("apple_unreachable")

        let visit = try await collector(server, store, attestor).collect(key: key, endpoint: endpoint)

        XCTAssertEqual(visit.token, "vt_1")
        XCTAssertEqual(server.proof as? [String: String], ["unavailable": "apple_unreachable"])
        XCTAssertNil(store.read(Attestation.storeName(for: key)))
    }

    func testAnApplicationThatDoesNotCheckIsSentNoProofAndTheEnclaveIsNotTouched() async throws {
        let server = Server(), attestor = FakeAttestor()
        server.challenge = ["challenge": NSNull(), "expires_in": 300, "attestation": ["ios": false, "android": false]]

        _ = try await collector(server, MemoryStore(), attestor).collect(key: key, endpoint: endpoint)

        XCTAssertNil(server.collected[0]["attestation"])
        XCTAssertEqual(attestor.keys, 0)
    }

    func testAChallengeThatCannotBeFetchedDoesNotStopCollection() async throws {
        let server = Server(), attestor = FakeAttestor()
        server.challengeStatus = 503

        let visit = try await collector(server, MemoryStore(), attestor).collect(key: key, endpoint: endpoint)

        XCTAssertEqual(visit.token, "vt_1")
        XCTAssertNil(server.collected[0]["attestation"])
    }

    func testTestAndLiveKeysKeepSeparateAttestedKeys() {
        XCTAssertNotEqual(Attestation.storeName(for: "flit_pk_test_a"), Attestation.storeName(for: "flit_pk_live_a"))
        XCTAssertEqual(Attestation.storeName(for: "flit_pk_a"), Attestation.storeName(for: "flit_pk_a"))
    }

    func testOnAMacTheRealServiceSaysItCannotAttest() {
        // The tests run on macOS, where App Attest is not offered.
        XCTAssertFalse(AppAttestor().isSupported)
    }
}
