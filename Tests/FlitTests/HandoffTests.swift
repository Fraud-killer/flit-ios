import XCTest
@testable import Flit

/// FLIT's hand-off endpoint, answering from a script.
final class HandoffServer: Transport {
    var replies: [(Int, [String: Any])]
    private(set) var sent: [[String: Any]] = []
    private(set) var urls: [URL] = []

    init(_ replies: [(Int, [String: Any])]) { self.replies = replies }

    func post(_ body: Data, to url: URL) async throws -> (Int, Data) {
        sent.append((try JSONSerialization.jsonObject(with: body)) as! [String: Any])
        urls.append(url)
        let (status, data) = replies.removeFirst()
        let payload: [String: Any] = status == 200
            ? ["data": data, "errors": []]
            : ["data": NSNull(), "errors": [["context": data]]]
        return (status, try JSONSerialization.data(withJSONObject: payload))
    }
}

final class HandoffTests: XCTestCase {
    let api = URL(string: "https://api.example.test")!

    func testItReadsTheTokenFromTheLink() {
        XCTAssertEqual(FlitHandoff.token(in: URL(string: "https://shop.example/approve#flit_handoff=ch_1.secret")!), "ch_1.secret")
        XCTAssertNil(FlitHandoff.token(in: URL(string: "https://shop.example/approve")!))
    }

    func testOpeningGivesTheSessionAndThePayout() async throws {
        let server = HandoffServer([(200, [
            "method": "passkey", "then": "liveness",
            "session": ["options": ["challenge": "AQID"], "display": ["amount": "5000.00"]],
        ])])

        let opened = try await HandoffClient(transport: server, api: api).open(token: "ch_1.secret")

        XCTAssertEqual(server.urls[0].absoluteString, "https://api.example.test/api/v1/handoff")
        XCTAssertEqual(server.sent[0]["action"] as? String, "open")
        XCTAssertEqual(opened.method, "passkey")
        XCTAssertEqual(opened.then, "liveness")
        XCTAssertEqual(opened.display?["amount"] as? String, "5000.00")
    }

    func testAnAnswerCanLeadToAFaceCheck() async throws {
        let server = HandoffServer([(200, ["next": [
            "id": "ch_2", "method": "liveness", "session": ["capture_token": "ch_2.x"],
        ]])])

        let reply = try await HandoffClient(transport: server, api: api).answer(token: "ch_1.secret", response: "{}")

        XCTAssertEqual(server.sent[0]["response"] as? String, "{}")
        XCTAssertEqual(reply.next?.id, "ch_2")
        XCTAssertEqual(reply.next?.session["capture_token"] as? String, "ch_2.x")
        XCTAssertFalse(reply.done)
    }

    func testRetryAndDone() async throws {
        let server = HandoffServer([(200, ["retry": true]), (200, ["done": true])])
        let client = HandoffClient(transport: server, api: api)

        let first = try await client.answer(token: "t.s", response: "{}")
        let second = try await client.answer(token: "t.s", response: "{}")

        XCTAssertTrue(first.retry)
        XCTAssertTrue(second.done)
    }

    func testAUsedLinkSaysSo() async {
        let server = HandoffServer([(409, ["reason": "already_opened"])])

        do {
            _ = try await HandoffClient(transport: server, api: api).open(token: "t.s")
            XCTFail("expected a refusal")
        } catch {
            XCTAssertEqual(error as? FlitHandoffError, .refused("already_opened"))
        }
    }
}
