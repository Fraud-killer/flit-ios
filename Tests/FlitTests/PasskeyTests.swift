import XCTest
@testable import Flit

/// The options and answers in the shape FLIT's server sends and takes. The
/// prompt itself is Apple's and needs a device.
final class PasskeyTests: XCTestCase {
    // As FLIT's server (py_webauthn's options_to_json) writes them.
    let registration: [String: Any] = [
        "rp": ["id": "shop.example", "name": "Shop"],
        "user": ["id": "AQID", "name": "ada@shop.example", "displayName": "ada@shop.example"],
        "challenge": "q83vEjRWeJA",
        "pubKeyCredParams": [["type": "public-key", "alg": -7]],
        "timeout": 300000,
        "excludeCredentials": [["type": "public-key", "id": "_-8"]],
        "authenticatorSelection": ["residentKey": "preferred", "userVerification": "required"],
        "attestation": "none",
    ]

    func testRegistrationOptionsAreDecoded() throws {
        let options = try RegistrationOptions(registration)

        XCTAssertEqual(options.rpId, "shop.example")
        XCTAssertEqual(options.challenge, Data([0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x90]))
        XCTAssertEqual(options.userId, Data([1, 2, 3]))
        XCTAssertEqual(options.userName, "ada@shop.example")
        XCTAssertEqual(options.excluded, [Data([0xff, 0xef])])
    }

    func testRegistrationOptionsWithoutAChallengeAreRefused() {
        var broken = registration
        broken["challenge"] = ""

        XCTAssertThrowsError(try RegistrationOptions(broken)) { error in
            XCTAssertEqual(error as? FlitPasskeyError, .invalidOptions(field: "challenge"))
        }
    }

    func testAStepUpSessionIsDecoded() throws {
        let session: [String: Any] = [
            "options": [
                "rpId": "shop.example", "challenge": "AAEC", "userVerification": "required",
                "allowCredentials": [["type": "public-key", "id": "BAUG"], ["type": "public-key", "id": "Bw"]],
            ],
            "display": ["amount": "5000.00", "currency": "NGN"],
        ]

        let options = try AssertionOptions(session: session)

        XCTAssertEqual(options.rpId, "shop.example")
        XCTAssertEqual(options.challenge, Data([0, 1, 2]))
        XCTAssertEqual(options.allowed, [Data([4, 5, 6]), Data([7])])
    }

    func testASessionWithoutOptionsIsRefused() {
        XCTAssertThrowsError(try AssertionOptions(session: ["display": [:]])) { error in
            XCTAssertEqual(error as? FlitPasskeyError, .invalidOptions(field: "options"))
        }
    }

    func testANewCredentialIsInTheShapeFlitFinishesWith() {
        let json = PasskeyJSON.registration(
            credentialID: Data([0xfb, 0xff]), clientDataJSON: Data("{}".utf8), attestationObject: Data([0xa0])
        )

        XCTAssertEqual(json["id"] as? String, "-_8")
        XCTAssertEqual(json["rawId"] as? String, "-_8")
        XCTAssertEqual(json["type"] as? String, "public-key")
        let response = json["response"] as? [String: Any]
        XCTAssertEqual(response?["clientDataJSON"] as? String, "e30")
        XCTAssertEqual(response?["attestationObject"] as? String, "oA")
        XCTAssertNotNil(try? JSONSerialization.data(withJSONObject: json))
    }

    func testASignedAnswerIsTheStringFlitVerifies() throws {
        let text = PasskeyJSON.assertion(
            credentialID: Data([1]), clientDataJSON: Data([2]), authenticatorData: Data([3]),
            signature: Data([4, 5]), userHandle: Data()
        )

        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        XCTAssertEqual(json["rawId"] as? String, "AQ")
        let response = try XCTUnwrap(json["response"] as? [String: Any])
        XCTAssertEqual(response["signature"] as? String, "BAU")
        XCTAssertNil(response["userHandle"], "an empty user handle is left out, not sent empty")
        XCTAssertFalse(text.contains(" "), "verify takes it as one dense string")
    }

    func testBase64URLRoundTrips() {
        for length in 0..<40 {
            let data = Data((0..<length).map { UInt8(($0 * 37 + 11) % 256) })
            XCTAssertEqual(Base64URL.decode(Base64URL.encode(data)), data)
        }
    }
}
