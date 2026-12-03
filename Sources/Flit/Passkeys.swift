// Passkeys on iOS: add one for a customer, and answer a passkey step-up.
//
// FLIT's server builds the options and checks the result. This runs the
// device's half with Apple's passkey API: the phone asks for Face ID, Touch
// ID or the passcode, and the private key never leaves it.
//
//     // Adding one: `options` from your server (POST .../passkeys/registrations)
//     let credential = try await FlitPasskeys.register(options: options, anchor: view.window!)
//     // send `credential` to your server, which finishes the registration
//
//     // A step-up: `session` from the decision's challenge
//     let response = try await FlitPasskeys.assert(session: session, anchor: view.window!)
//     // send `response` to your server, which verifies the challenge
//
// Your app needs the Associated Domains entitlement `webcredentials:<rp_id>`,
// and your domain must serve /.well-known/apple-app-site-association listing
// the app. Passkeys need iOS 16 or macOS 13.

import Foundation
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

public enum FlitPasskeyError: Error, Equatable {
    /// The options are not what FLIT sends; `field` says which part.
    case invalidOptions(field: String)
    /// The customer dismissed the prompt or it timed out. Offer another way.
    case cancelled
    /// The device or OS could not run it: no passkey for this app, or no support.
    case failed(String)
}

// MARK: - The JSON FLIT sends and expects, independent of any device

enum Base64URL {
    static func decode(_ text: String) -> Data? {
        var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        return Data(base64Encoded: base64)
    }

    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

struct RegistrationOptions: Equatable {
    let rpId: String
    let challenge: Data
    let userId: Data
    let userName: String
    let excluded: [Data]

    init(_ json: [String: Any]) throws {
        guard let rp = json["rp"] as? [String: Any], let rpId = rp["id"] as? String, !rpId.isEmpty
        else { throw FlitPasskeyError.invalidOptions(field: "rp.id") }
        guard let challenge = (json["challenge"] as? String).flatMap(Base64URL.decode), !challenge.isEmpty
        else { throw FlitPasskeyError.invalidOptions(field: "challenge") }
        guard let user = json["user"] as? [String: Any],
              let userId = (user["id"] as? String).flatMap(Base64URL.decode),
              let userName = user["name"] as? String
        else { throw FlitPasskeyError.invalidOptions(field: "user") }

        self.rpId = rpId
        self.challenge = challenge
        self.userId = userId
        self.userName = userName
        self.excluded = descriptors(json["excludeCredentials"])
    }
}

struct AssertionOptions: Equatable {
    let rpId: String
    let challenge: Data
    let allowed: [Data]

    /// From a challenge's `session`, which carries the options under `options`.
    init(session: [String: Any]) throws {
        guard let json = session["options"] as? [String: Any]
        else { throw FlitPasskeyError.invalidOptions(field: "options") }
        guard let rpId = json["rpId"] as? String, !rpId.isEmpty
        else { throw FlitPasskeyError.invalidOptions(field: "rpId") }
        guard let challenge = (json["challenge"] as? String).flatMap(Base64URL.decode), !challenge.isEmpty
        else { throw FlitPasskeyError.invalidOptions(field: "challenge") }

        self.rpId = rpId
        self.challenge = challenge
        self.allowed = descriptors(json["allowCredentials"])
    }
}

private func descriptors(_ value: Any?) -> [Data] {
    ((value as? [[String: Any]]) ?? []).compactMap { ($0["id"] as? String).flatMap(Base64URL.decode) }
}

enum PasskeyJSON {
    /// A new credential, the way FLIT's finish endpoint takes it.
    static func registration(credentialID: Data, clientDataJSON: Data, attestationObject: Data) -> [String: Any] {
        let id = Base64URL.encode(credentialID)
        return [
            "id": id,
            "rawId": id,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": [
                "clientDataJSON": Base64URL.encode(clientDataJSON),
                "attestationObject": Base64URL.encode(attestationObject),
                "transports": ["internal", "hybrid"],
            ],
            "clientExtensionResults": [String: Any](),
        ]
    }

    /// A signed answer, as the JSON string verify takes for `response`.
    static func assertion(
        credentialID: Data, clientDataJSON: Data, authenticatorData: Data, signature: Data, userHandle: Data?
    ) -> String {
        let id = Base64URL.encode(credentialID)
        var response: [String: Any] = [
            "clientDataJSON": Base64URL.encode(clientDataJSON),
            "authenticatorData": Base64URL.encode(authenticatorData),
            "signature": Base64URL.encode(signature),
        ]
        if let userHandle = userHandle, !userHandle.isEmpty {
            response["userHandle"] = Base64URL.encode(userHandle)
        }
        let body: [String: Any] = [
            "id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
            "response": response, "clientExtensionResults": [String: Any](),
        ]
        let data = (try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])) ?? Data()
        return String(data: data, encoding: .utf8) ?? ""
    }
}

// MARK: - Running it on the device

#if canImport(AuthenticationServices)

@available(iOS 16.0, macOS 13.0, *)
public enum FlitPasskeys {
    /// Add a passkey. Returns the credential for your server to send to
    /// POST .../passkeys/registrations/{registration_id} as `credential`.
    @MainActor
    public static func register(options: [String: Any], anchor: ASPresentationAnchor) async throws -> [String: Any] {
        let parsed = try RegistrationOptions(options)
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: parsed.rpId)
        let request = provider.createCredentialRegistrationRequest(
            challenge: parsed.challenge, name: parsed.userName, userID: parsed.userId
        )
        request.userVerificationPreference = .required
        if #available(iOS 17.4, macOS 14.4, *) {
            request.excludedCredentials = parsed.excluded.map {
                ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0)
            }
        }

        let authorization = try await Ceremony(anchor: anchor).run(request)
        guard let made = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration,
              let attestation = made.rawAttestationObject
        else { throw FlitPasskeyError.failed("The device returned no passkey") }

        return PasskeyJSON.registration(
            credentialID: made.credentialID, clientDataJSON: made.rawClientDataJSON, attestationObject: attestation
        )
    }

    /// Answer a passkey step-up. Returns the string for your server to send
    /// as `response` when it verifies the challenge. The app never learns
    /// whether it passed.
    @MainActor
    public static func assert(session: [String: Any], anchor: ASPresentationAnchor) async throws -> String {
        let parsed = try AssertionOptions(session: session)
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: parsed.rpId)
        let request = provider.createCredentialAssertionRequest(challenge: parsed.challenge)
        request.userVerificationPreference = .required
        request.allowedCredentials = parsed.allowed.map {
            ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0)
        }

        let authorization = try await Ceremony(anchor: anchor).run(request)
        guard let signed = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion
        else { throw FlitPasskeyError.failed("The device returned no signature") }

        return PasskeyJSON.assertion(
            credentialID: signed.credentialID, clientDataJSON: signed.rawClientDataJSON,
            authenticatorData: signed.rawAuthenticatorData, signature: signed.signature,
            userHandle: signed.userID
        )
    }
}

/// One passkey prompt, turned into a single awaited answer.
@available(iOS 16.0, macOS 13.0, *)
@MainActor
final class Ceremony: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private let anchor: ASPresentationAnchor
    private var continuation: CheckedContinuation<ASAuthorization, Error>?

    init(anchor: ASPresentationAnchor) {
        self.anchor = anchor
    }

    func run(_ request: ASAuthorizationRequest) async throws -> ASAuthorization {
        try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            controller.performRequests()
        }
    }

    nonisolated func authorizationController(
        controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        MainActor.assumeIsolated { finish(.success(authorization)) }
    }

    nonisolated func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        let mapped: Error
        if let failure = error as? ASAuthorizationError, failure.code == .canceled {
            mapped = FlitPasskeyError.cancelled
        } else {
            mapped = FlitPasskeyError.failed(error.localizedDescription)
        }
        MainActor.assumeIsolated { finish(.failure(mapped)) }
    }

    nonisolated func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        MainActor.assumeIsolated { anchor }
    }

    private func finish(_ result: Result<ASAuthorization, Error>) {
        continuation?.resume(with: result)
        continuation = nil
    }
}

#endif
