// Finishing a step-up on the customer's phone, from a QR code.
//
// The merchant's computer shows a QR code for a link to the merchant's own
// domain, with a one-time token after `#flit_handoff=`. With the link as a
// universal link, the app opens it; otherwise the merchant's web page does.
// In the app:
//
//     guard let token = FlitHandoff.token(in: url) else { return }
//     let opened = try await FlitHandoff.open(token: token)
//     show(opened.display)                       // what the customer approves
//     if opened.method == "passkey" {
//         var reply = try await FlitHandoff.answer(token: token,
//             response: try await FlitPasskeys.assert(session: opened.session, anchor: window))
//         // reply.retry: ask again; reply.next: run the face check with
//         // Flit.liveness(session: reply.next!.session, ...); reply.done: finished
//     } else {
//         try await Flit.liveness(session: opened.session, key: "flit_pk_...", frames: camera) { _, _ in }
//     }
//
// Then tell the customer to go back to their computer. The app never learns
// the verdict; the merchant's server does.

import Foundation

public enum FlitHandoffError: Error, Equatable {
    /// FLIT could not be reached, or did not answer in time.
    case unreachable(String)
    /// FLIT refused. `reason` is its code, such as `already_opened` (the
    /// link was used), `invalid_token` or `not_open` (the step-up is over).
    case refused(String)
}

public struct FlitHandoffOpened {
    /// "passkey" or "liveness".
    public let method: String
    /// "liveness" when a face check follows the passkey.
    public let then: String?
    /// For FlitPasskeys.assert or Flit.liveness.
    public let session: [String: Any]
    /// The payout being approved: amount, currency, recipient.
    public var display: [String: Any]? { session["display"] as? [String: Any] }
}

public struct FlitHandoffReply {
    /// Finished on this phone.
    public let done: Bool
    /// The passkey did not pass, and may be tried again.
    public let retry: Bool
    /// The face check to run next.
    public let next: (id: String, method: String, session: [String: Any])?
}

public enum FlitHandoff {
    /// The hand-off token in a link the app was opened with, or nil.
    public static func token(in url: URL) -> String? {
        guard let fragment = URLComponents(url: url, resolvingAgainstBaseURL: false)?.fragment else { return nil }
        var parts = URLComponents()
        parts.query = fragment
        return parts.queryItems?.first(where: { $0.name == "flit_handoff" })?.value.flatMap { $0.isEmpty ? nil : $0 }
    }

    /// Claim the hand-off: once. A second open is refused (`already_opened`).
    public static func open(token: String, api: URL = Flit.defaultAPI, timeout: TimeInterval = 10) async throws -> FlitHandoffOpened {
        try await HandoffClient(transport: URLSessionTransport(timeout: timeout), api: api).open(token: token)
    }

    /// Answer the passkey with what FlitPasskeys.assert returned.
    public static func answer(token: String, response: String, api: URL = Flit.defaultAPI, timeout: TimeInterval = 10) async throws -> FlitHandoffReply {
        try await HandoffClient(transport: URLSessionTransport(timeout: timeout), api: api).answer(token: token, response: response)
    }
}

struct HandoffClient {
    let transport: Transport
    let api: URL

    func open(token: String) async throws -> FlitHandoffOpened {
        let data = try await post(["token": token, "action": "open"])
        guard let method = data["method"] as? String, let session = data["session"] as? [String: Any] else {
            throw FlitHandoffError.refused("invalid_reply")
        }
        return FlitHandoffOpened(method: method, then: data["then"] as? String, session: session)
    }

    func answer(token: String, response: String) async throws -> FlitHandoffReply {
        let data = try await post(["token": token, "action": "answer", "response": response])
        var next: (id: String, method: String, session: [String: Any])?
        if let following = data["next"] as? [String: Any],
           let id = following["id"] as? String, let method = following["method"] as? String,
           let session = following["session"] as? [String: Any] {
            next = (id, method, session)
        }
        return FlitHandoffReply(done: data["done"] as? Bool == true, retry: data["retry"] as? Bool == true, next: next)
    }

    private func post(_ body: [String: Any]) async throws -> [String: Any] {
        guard let url = URL(string: "/api/v1/handoff", relativeTo: api)?.absoluteURL else {
            throw FlitHandoffError.unreachable("invalid api")
        }
        let payload = try JSONSerialization.data(withJSONObject: body)
        let status: Int, data: Data
        do {
            (status, data) = try await transport.post(payload, to: url)
        } catch {
            throw FlitHandoffError.unreachable("\(error)")
        }
        let reply = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        guard (200..<300).contains(status) else {
            let errors = reply?["errors"] as? [[String: Any]]
            let reason = (errors?.first?["context"] as? [String: Any])?["reason"] as? String
            throw FlitHandoffError.refused(reason ?? "HTTP \(status)")
        }
        return reply?["data"] as? [String: Any] ?? [:]
    }
}
