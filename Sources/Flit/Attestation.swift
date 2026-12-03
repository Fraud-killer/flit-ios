import CryptoKit
import Foundation
#if canImport(DeviceCheck)
import DeviceCheck
#endif

/// Apple's App Attest, as much of it as the SDK uses. A protocol so tests
/// can stand in for the Secure Enclave.
protocol Attestor {
    /// False on a Mac, in most app extensions, and on anything before iOS 14.
    var isSupported: Bool { get }
    /// A new key in the Secure Enclave. Returns Apple's identifier for it.
    func generateKey() async throws -> String
    /// Apple's statement that the key belongs to this app on a genuine device.
    func attest(keyId: String, clientDataHash: Data) async throws -> Data
    /// A signature from an attested key.
    func sign(keyId: String, clientDataHash: Data) async throws -> Data
}

enum AttestorError: Error, Equatable {
    /// The key is no longer usable: it did not survive a reinstall or a
    /// restore, or Apple rejected it. Make a new one.
    case invalidKey
    case unavailable(String)
}

struct AppAttestor: Attestor {
    var isSupported: Bool {
        #if canImport(DeviceCheck)
        if #available(iOS 14.0, macOS 11.0, tvOS 15.0, watchOS 9.0, *) {
            return DCAppAttestService.shared.isSupported
        }
        #endif
        return false
    }

    func generateKey() async throws -> String {
        #if canImport(DeviceCheck)
        if #available(iOS 14.0, macOS 11.0, tvOS 15.0, watchOS 9.0, *) {
            return try await translating { try await DCAppAttestService.shared.generateKey() }
        }
        #endif
        throw AttestorError.unavailable("unsupported")
    }

    func attest(keyId: String, clientDataHash: Data) async throws -> Data {
        #if canImport(DeviceCheck)
        if #available(iOS 14.0, macOS 11.0, tvOS 15.0, watchOS 9.0, *) {
            return try await translating {
                try await DCAppAttestService.shared.attestKey(keyId, clientDataHash: clientDataHash)
            }
        }
        #endif
        throw AttestorError.unavailable("unsupported")
    }

    func sign(keyId: String, clientDataHash: Data) async throws -> Data {
        #if canImport(DeviceCheck)
        if #available(iOS 14.0, macOS 11.0, tvOS 15.0, watchOS 9.0, *) {
            return try await translating {
                try await DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: clientDataHash)
            }
        }
        #endif
        throw AttestorError.unavailable("unsupported")
    }

    #if canImport(DeviceCheck)
    private func translating<T>(_ work: () async throws -> T) async throws -> T {
        do {
            return try await work()
        } catch let error as DCError where error.code == .invalidKey {
            throw AttestorError.invalidKey
        } catch let error as DCError where error.code == .serverUnavailable {
            throw AttestorError.unavailable("apple_unreachable")
        } catch let error as DCError where error.code == .featureUnsupported {
            throw AttestorError.unavailable("unsupported")
        } catch {
            throw AttestorError.unavailable("error")
        }
    }
    #endif
}

/// The proof sent with a collection, and what to remember once FLIT has
/// answered.
struct Proof {
    /// What goes in the request as `attestation`.
    var body: [String: Any]
    /// The key this proof attests for the first time, to keep if FLIT accepts it.
    var newKeyId: String?
}

enum Attestation {
    /// What Apple is asked to vouch for: the challenge and the install id
    /// this collection reports, so the proof cannot be moved to another
    /// device's signals. FLIT builds the same bytes.
    static func clientDataHash(challenge: String, installId: String) -> Data {
        Data(SHA256.hash(data: Data("\(challenge)|\(installId)".utf8)))
    }

    /// Where the attested key's identifier is kept. One per collection key:
    /// test and live are different applications to FLIT, and each knows
    /// only the keys attested to it.
    static func storeName(for key: String) -> String {
        let digest = SHA256.hash(data: Data(key.utf8)).prefix(8).map { String(format: "%02x", $0) }.joined()
        return "flit.attest_key.\(digest)"
    }

    /// Ask FLIT for a challenge. Nil when this application does not check
    /// iOS attestation, or FLIT could not be asked: collection then goes
    /// ahead without a proof.
    static func challenge(key: String, endpoint: URL, transport: Transport) async -> String? {
        guard let payload = try? JSONSerialization.data(withJSONObject: ["key": key]),
              let (status, data) = try? await transport.post(payload, to: endpoint.appendingPathComponent("challenge")),
              (200..<300).contains(status),
              let reply = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let answer = reply["data"] as? [String: Any],
              (answer["attestation"] as? [String: Any])?["ios"] as? Bool == true
        else { return nil }
        return answer["challenge"] as? String
    }

    /// Make the proof for one collection. Never throws: a phone that cannot
    /// attest says so, and FLIT weighs a visit without proof as that.
    static func proof(challenge: String, installId: String, key: String, attestor: Attestor, store: KeyStore) async -> Proof {
        guard attestor.isSupported else { return Proof(body: ["unavailable": "unsupported"]) }

        let hash = clientDataHash(challenge: challenge, installId: installId)
        let name = storeName(for: key)

        if let keyId = store.read(name), !keyId.isEmpty {
            do {
                let assertion = try await attestor.sign(keyId: keyId, clientDataHash: hash)
                return Proof(body: ["challenge": challenge, "key_id": keyId, "assertion": assertion.base64EncodedString()])
            } catch AttestorError.invalidKey {
                // Gone with a reinstall or a restore. Fall through to a new one.
                store.write("", for: name)
            } catch AttestorError.unavailable(let reason) {
                return Proof(body: ["unavailable": reason])
            } catch {
                return Proof(body: ["unavailable": "error"])
            }
        }

        do {
            let keyId = try await attestor.generateKey()
            let attestation = try await attestor.attest(keyId: keyId, clientDataHash: hash)
            return Proof(
                body: ["challenge": challenge, "key_id": keyId, "attestation": attestation.base64EncodedString()],
                newKeyId: keyId
            )
        } catch AttestorError.unavailable(let reason) {
            return Proof(body: ["unavailable": reason])
        } catch {
            return Proof(body: ["unavailable": "error"])
        }
    }

    /// Once FLIT has answered: keep a key it accepted, forget one it does
    /// not know.
    static func settle(_ proof: Proof, answer: [String: Any]?, key: String, store: KeyStore) {
        let outcome = answer?["attestation"] as? [String: Any]
        let name = storeName(for: key)
        if let keyId = proof.newKeyId, outcome?["status"] as? String == "verified" {
            store.write(keyId, for: name)
        } else if outcome?["reason"] as? String == "key_unknown" {
            store.write("", for: name)
        }
    }
}
