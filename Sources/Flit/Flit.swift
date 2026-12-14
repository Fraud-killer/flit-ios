// FLIT iOS SDK.
//
// Collects what the app can say about the device and exchanges it for a
// short-lived visit token:
//
//     let visit = try await Flit.collect(key: "flit_pk_...")
//     // send visit.token to your own server with the login or payout
//
// Your server passes it as `visit_token` when it asks FLIT about the event.
// The collection key identifies your application and is safe to ship in an
// app; it authorises nothing.
//
// To have Apple vouch that the request came from your unmodified app on a
// genuine device, name your app in FLIT's settings and ask for it here:
//
//     let visit = try await Flit.collect(key: "flit_pk_...", attest: true)
//
// A failed collection must never stop a customer. Wrap the call, and carry
// on without a token if it throws: FLIT still decides, with less to go on.

import Foundation

public enum Flit {
    public static let version = "0.4.0"
    public static let defaultEndpoint = URL(string: "https://api.agentflit.com/api/v1/collect")!

    /// Collect the device's signals and exchange them for a visit token.
    ///
    /// - Parameters:
    ///   - key: Your application's collection key, `flit_pk_…`.
    ///   - endpoint: Where to send it. Leave as it is unless FLIT gave you another host.
    ///   - timeout: Seconds to wait for FLIT before giving up.
    ///   - attest: Send proof from Apple's App Attest that this is your app.
    ///     Needs the App Attest capability, and your team and bundle id in
    ///     FLIT's settings. Costs one more request, and on an install's
    ///     first collection a call to Apple.
    public static func collect(
        key: String,
        endpoint: URL = Flit.defaultEndpoint,
        timeout: TimeInterval = 5,
        attest: Bool = false
    ) async throws -> Visit {
        try await Collector(
            transport: URLSessionTransport(timeout: timeout),
            store: KeychainStore(),
            device: SystemDevice(),
            attestor: attest ? AppAttestor() : nil
        ).collect(key: key, endpoint: endpoint)
    }
}

/// What a collection returns.
public struct Visit: Equatable, Sendable {
    /// Send this to your server. It is good for `expiresIn` seconds.
    public let token: String
    /// FLIT's name for this device. The SDK keeps it; you do not need to.
    public let deviceKey: String
    public let expiresIn: Int
    /// What FLIT made of the proof, when you asked for attestation and your
    /// application checks it: "verified", "failed", "absent" or "unchecked".
    /// For your logs while setting up. Decide nothing on it in the app: the
    /// decision is your server's, from FLIT.
    public var attestation: String? = nil
}

public enum FlitError: Error, Equatable {
    case missingKey
    /// FLIT could not be reached, or did not answer in time.
    case unreachable(String)
    /// FLIT answered and refused. `message` is its reason.
    case refused(status: Int, message: String)
}

/// The steps of a collection, with everything it touches passed in so it
/// can be tested without a network, a Keychain or a phone.
struct Collector {
    let transport: Transport
    let store: KeyStore
    let device: Device
    /// Nil when the app did not ask for attestation.
    var attestor: Attestor? = nil

    static let deviceKeyName = "flit.device_key"
    static let installSeedName = "flit.install_seed"

    func collect(key: String, endpoint: URL) async throws -> Visit {
        guard !key.isEmpty else { throw FlitError.missingKey }

        let signals = Signals.collect(from: device, store: store)
        var body: [String: Any] = [
            "key": key,
            "sdk": ["platform": "ios", "version": Flit.version],
            "signals": signals,
        ]
        if let app = device.app { body["app"] = app }
        if let known = store.read(Collector.deviceKeyName) { body["device_key"] = known }

        // Proof from Apple, when the app asked for it and FLIT checks it.
        // Nothing here can fail the collection.
        var proof: Proof?
        if let attestor = attestor,
           let installId = signals["install_id"] as? String,
           let challenge = await Attestation.challenge(key: key, endpoint: endpoint, transport: transport) {
            let made = await Attestation.proof(
                challenge: challenge, installId: installId, key: key, attestor: attestor, store: store
            )
            body["attestation"] = made.body
            proof = made
        }

        let payload = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
        let (status, data) = try await transport.post(payload, to: endpoint)

        let reply = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        let answer = reply?["data"] as? [String: Any]

        guard (200..<300).contains(status),
              let token = answer?["visit_token"] as? String,
              let deviceKey = answer?["device_key"] as? String
        else {
            let errors = reply?["errors"] as? [[String: Any]]
            let message = errors?.first?["text"] as? String ?? "Collection failed"
            throw FlitError.refused(status: status, message: message)
        }

        // Kept in the Keychain, so the device is recognised after the app
        // is deleted and installed again.
        store.write(deviceKey, for: Collector.deviceKeyName)
        if let proof = proof { Attestation.settle(proof, answer: answer, key: key, store: store) }

        return Visit(
            token: token, deviceKey: deviceKey, expiresIn: answer?["expires_in"] as? Int ?? 0,
            attestation: (answer?["attestation"] as? [String: Any])?["status"] as? String
        )
    }
}
