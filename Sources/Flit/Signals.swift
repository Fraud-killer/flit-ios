import CryptoKit
import Foundation

/// What is sent to FLIT about the device. Coarse values and hashes only:
/// no advertising id, no raw vendor id, no contacts, location or names.
enum Signals {
    static func collect(from device: Device, store: KeyStore) -> [String: Any] {
        var signals: [String: Any] = [
            "os": "ios",
            "os_version": device.osVersion,
            "model": device.model,
            "manufacturer": "Apple",
            "install_id": installId(device: device, store: store),
            "languages": Array(device.languages.prefix(10)),
            "timezone": device.timeZone.identifier,
            // Minutes east of UTC: +60 in Lagos.
            "utc_offset_minutes": device.timeZone.secondsFromGMT(for: device.now) / 60,
            "cpu_count": device.cpuCount,
            "memory_mb": device.memoryMegabytes,
            "user_agent": userAgent(device),
            "integrity": device.integrity,
        ]
        if let screen = device.screen { signals["screen"] = screen }
        return signals
    }

    /// An identifier for this install, hashed before it leaves the phone.
    ///
    /// Apple's vendor id is the same for every app from one developer, so it
    /// is hashed together with the app's bundle id: FLIT sees a value that
    /// means nothing outside this app. When iOS has no vendor id to give
    /// (briefly, after a restart before the first unlock) a random one is
    /// made and kept instead.
    static func installId(device: Device, store: KeyStore) -> String {
        let seed: String
        if let vendor = device.vendorId {
            seed = vendor
        } else if let kept = store.read(Collector.installSeedName) {
            seed = kept
        } else {
            seed = UUID().uuidString
            store.write(seed, for: Collector.installSeedName)
        }
        let scoped = "\(device.app?["id"] ?? "")|\(seed)"
        return SHA256.hash(data: Data(scoped.utf8)).map { String(format: "%02x", $0) }.joined().prefix(40).description
    }

    /// A line that says what sent this, for FLIT's records. Not a browser's.
    static func userAgent(_ device: Device) -> String {
        let app = device.app
        let name = (app?["id"] ?? "app").split(separator: ".").last.map(String.init) ?? "app"
        let version = app?["version"] ?? "0"
        return "\(name)/\(version) (iOS \(device.osVersion); \(device.model)) Flit/\(Flit.version)"
    }
}
