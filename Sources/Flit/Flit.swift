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
// A failed collection must never stop a customer. Wrap the call, and carry
// on without a token if it throws: FLIT still decides, with less to go on.

import Foundation

public enum Flit {
    public static let version = "0.1.0"
    public static let defaultEndpoint = URL(string: "https://api.agentflit.com/api/v1/collect")!

    /// Collect the device's signals and exchange them for a visit token.
    ///
    /// - Parameters:
    ///   - key: Your application's collection key, `flit_pk_…`.
    ///   - endpoint: Where to send it. Leave as it is unless FLIT gave you another host.
    ///   - timeout: Seconds to wait for FLIT before giving up.
    public static func collect(
        key: String,
        endpoint: URL = Flit.defaultEndpoint,
        timeout: TimeInterval = 5
    ) async throws -> Visit {
        try await Collector(
            transport: URLSessionTransport(timeout: timeout),
            store: KeychainStore(),
            device: SystemDevice()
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

    static let deviceKeyName = "flit.device_key"
    static let installSeedName = "flit.install_seed"

    func collect(key: String, endpoint: URL) async throws -> Visit {
        guard !key.isEmpty else { throw FlitError.missingKey }

        var body: [String: Any] = [
            "key": key,
            "sdk": ["platform": "ios", "version": Flit.version],
            "signals": Signals.collect(from: device, store: store),
        ]
        if let app = device.app { body["app"] = app }
        if let known = store.read(Collector.deviceKeyName) { body["device_key"] = known }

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

        return Visit(token: token, deviceKey: deviceKey, expiresIn: answer?["expires_in"] as? Int ?? 0)
    }
}
