import XCTest
@testable import Flit

final class MemoryStore: KeyStore {
    var values: [String: String] = [:]
    func read(_ name: String) -> String? { values[name] }
    @discardableResult func write(_ value: String, for name: String) -> Bool { values[name] = value; return true }
}

final class FakeTransport: Transport {
    var reply: (Int, [String: Any]) = (200, ["data": ["visit_token": "vt_1", "device_key": "flit_dk_1", "expires_in": 1800], "errors": []])
    var failure: Error?
    private(set) var sent: [[String: Any]] = []
    private(set) var urls: [URL] = []

    func post(_ body: Data, to url: URL) async throws -> (Int, Data) {
        urls.append(url)
        sent.append((try JSONSerialization.jsonObject(with: body)) as! [String: Any])
        if let failure = failure { throw failure }
        return (reply.0, try JSONSerialization.data(withJSONObject: reply.1))
    }
}

struct FakeDevice: Device {
    var osVersion = "17.5.1"
    var model = "iPhone16,1"
    var vendorId: String? = "6F9619FF-8B86-D011-B42D-00C04FC964FF"
    var app: [String: String]? = ["id": "com.example.bank", "version": "3.1.0", "build": "412"]
    var languages = ["en-NG", "en"]
    var timeZone = TimeZone(identifier: "Africa/Lagos")!
    var now = Date(timeIntervalSince1970: 1_800_000_000)
    var cpuCount = 6
    var memoryMegabytes = 7680
    var screen: [String: Double]? = ["width": 393, "height": 852, "pixel_ratio": 3]
    var integrity: [String: Bool] = ["jailbroken": false, "emulator": false, "debugger": false, "hooking": false, "screen_captured": false]
}

final class CollectTests: XCTestCase {
    let endpoint = URL(string: "https://api.example.test/api/v1/collect")!

    func collector(_ transport: FakeTransport, _ store: MemoryStore = MemoryStore(), _ device: FakeDevice = FakeDevice()) -> Collector {
        Collector(transport: transport, store: store, device: device)
    }

    func testItSendsWhatTheServerExpectsOfANativeSdk() async throws {
        let transport = FakeTransport()

        let visit = try await collector(transport).collect(key: "flit_pk_test", endpoint: endpoint)

        XCTAssertEqual(visit, Visit(token: "vt_1", deviceKey: "flit_dk_1", expiresIn: 1800))
        XCTAssertEqual(transport.urls, [endpoint])
        let body = transport.sent[0]
        XCTAssertEqual(body["key"] as? String, "flit_pk_test")
        XCTAssertEqual(body["sdk"] as? [String: String], ["platform": "ios", "version": Flit.version])
        XCTAssertEqual(body["app"] as? [String: String], ["id": "com.example.bank", "version": "3.1.0", "build": "412"])
        XCTAssertNil(body["device_key"], "there is no key before the first collection")

        let signals = body["signals"] as! [String: Any]
        XCTAssertEqual(signals["os"] as? String, "ios")
        XCTAssertEqual(signals["os_version"] as? String, "17.5.1")
        XCTAssertEqual(signals["model"] as? String, "iPhone16,1")
        XCTAssertEqual(signals["manufacturer"] as? String, "Apple")
        XCTAssertEqual(signals["languages"] as? [String], ["en-NG", "en"])
        XCTAssertEqual(signals["timezone"] as? String, "Africa/Lagos")
        XCTAssertEqual(signals["cpu_count"] as? Int, 6)
        XCTAssertEqual(signals["memory_mb"] as? Int, 7680)
        XCTAssertEqual(signals["screen"] as? [String: Double], ["width": 393, "height": 852, "pixel_ratio": 3])
        XCTAssertEqual(signals["user_agent"] as? String, "bank/3.1.0 (iOS 17.5.1; iPhone16,1) Flit/\(Flit.version)")
        XCTAssertEqual((signals["integrity"] as? [String: Bool])?["jailbroken"], false)
    }

    func testTheOffsetIsMinutesEastOfUtc() async throws {
        // Lagos is an hour ahead of UTC all year. The server reads +60; a
        // browser's convention would have said -60.
        let transport = FakeTransport()
        _ = try await collector(transport).collect(key: "k", endpoint: endpoint)
        XCTAssertEqual((transport.sent[0]["signals"] as! [String: Any])["utc_offset_minutes"] as? Int, 60)

        var newYork = FakeDevice()
        newYork.timeZone = TimeZone(identifier: "America/New_York")!
        newYork.now = Date(timeIntervalSince1970: 1_800_000_000)   // January: UTC-5
        let west = FakeTransport()
        _ = try await collector(west, MemoryStore(), newYork).collect(key: "k", endpoint: endpoint)
        XCTAssertEqual((west.sent[0]["signals"] as! [String: Any])["utc_offset_minutes"] as? Int, -300)
    }

    func testTheDeviceKeyIsKeptAndSentNextTime() async throws {
        let transport = FakeTransport()
        let store = MemoryStore()

        _ = try await collector(transport, store).collect(key: "k", endpoint: endpoint)
        _ = try await collector(transport, store).collect(key: "k", endpoint: endpoint)

        XCTAssertEqual(store.read(Collector.deviceKeyName), "flit_dk_1")
        XCTAssertEqual(transport.sent[1]["device_key"] as? String, "flit_dk_1")
    }

    func testTheVendorIdNeverLeavesThePhone() async throws {
        let transport = FakeTransport()
        let device = FakeDevice()

        _ = try await collector(transport, MemoryStore(), device).collect(key: "k", endpoint: endpoint)

        let sent = String(data: try JSONSerialization.data(withJSONObject: transport.sent[0]), encoding: .utf8)!
        XCTAssertFalse(sent.lowercased().contains(device.vendorId!.lowercased()))
        let install = (transport.sent[0]["signals"] as! [String: Any])["install_id"] as! String
        XCTAssertEqual(install.count, 40)
        XCTAssertTrue(install.allSatisfy { $0.isHexDigit })
    }

    func testTheInstallIdIsStableForAnAppAndDifferentBetweenApps() {
        let device = FakeDevice()
        var other = FakeDevice()
        other.app = ["id": "com.example.wallet"]
        let store = MemoryStore()

        XCTAssertEqual(Signals.installId(device: device, store: store), Signals.installId(device: device, store: store))
        // One developer's two apps share a vendor id. FLIT must not be able to link them.
        XCTAssertNotEqual(Signals.installId(device: device, store: store), Signals.installId(device: other, store: store))
    }

    func testWithNoVendorIdARandomOneIsMadeOnceAndKept() {
        var device = FakeDevice()
        device.vendorId = nil
        let store = MemoryStore()

        let first = Signals.installId(device: device, store: store)

        XCTAssertNotNil(store.read(Collector.installSeedName))
        XCTAssertEqual(first, Signals.installId(device: device, store: store))
        XCTAssertNotEqual(first, Signals.installId(device: device, store: MemoryStore()))
    }

    func testARefusalCarriesFlitsReason() async {
        let transport = FakeTransport()
        transport.reply = (400, ["data": NSNull(), "errors": [["code": "collect_key_exist", "path": "key", "text": "Must refer to an application's collection key"]]])

        do {
            _ = try await collector(transport).collect(key: "flit_pk_wrong", endpoint: endpoint)
            XCTFail("a refusal should throw")
        } catch {
            XCTAssertEqual(error as? FlitError, .refused(status: 400, message: "Must refer to an application's collection key"))
        }
    }

    func testAReplyWithNoTokenIsARefusalNotACrash() async {
        let transport = FakeTransport()
        transport.reply = (200, ["data": ["device_key": "flit_dk_1"], "errors": []])

        do {
            _ = try await collector(transport).collect(key: "k", endpoint: endpoint)
            XCTFail("a reply with no token should throw")
        } catch {
            XCTAssertEqual(error as? FlitError, .refused(status: 200, message: "Collection failed"))
        }
    }

    func testAnUnreachableServerIsReportedAsThatAndKeepsNothing() async {
        let transport = FakeTransport()
        transport.failure = FlitError.unreachable("The request timed out.")
        let store = MemoryStore()

        do {
            _ = try await collector(transport, store).collect(key: "k", endpoint: endpoint)
            XCTFail("an unreachable server should throw")
        } catch {
            XCTAssertEqual(error as? FlitError, .unreachable("The request timed out."))
        }
        XCTAssertNil(store.read(Collector.deviceKeyName))
    }

    func testAnEmptyKeyIsRefusedBeforeAnythingIsSent() async {
        let transport = FakeTransport()

        do {
            _ = try await collector(transport).collect(key: "", endpoint: endpoint)
            XCTFail("an empty key should throw")
        } catch {
            XCTAssertEqual(error as? FlitError, .missingKey)
        }
        XCTAssertTrue(transport.sent.isEmpty)
    }

    func testTheRealDeviceAnswersEverythingTheServerValidates() throws {
        // On the machine running the tests, whatever it is: every value has
        // to be the kind the server checks for, and serialisable.
        let signals = Signals.collect(from: SystemDevice(), store: MemoryStore())

        XCTAssertNoThrow(try JSONSerialization.data(withJSONObject: signals))
        XCTAssertTrue(signals["os_version"] is String && signals["model"] is String)
        XCTAssertTrue(signals["cpu_count"] is Int && signals["memory_mb"] is Int && signals["utc_offset_minutes"] is Int)
        XCTAssertGreaterThanOrEqual((signals["install_id"] as! String).count, 16)
        let integrity = try XCTUnwrap(signals["integrity"] as? [String: Bool])
        XCTAssertEqual(Set(integrity.keys), ["jailbroken", "emulator", "debugger", "hooking", "screen_captured"])
    }
}
