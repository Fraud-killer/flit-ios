# Flit for iOS

FLIT's iOS SDK. It collects what your app can say about the device, exchanges it for a short-lived **visit token**, and your server attaches that token to the event it asks FLIT about.

Swift, no dependencies, iOS 13 and later.

## Install

In Xcode: File → Add Package Dependencies, and enter `https://github.com/Fraud-killer/flit-ios`. Or in `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/Fraud-killer/flit-ios", from: "0.4.0"),
],
targets: [
    .target(name: "YourApp", dependencies: [.product(name: "Flit", package: "flit-ios")]),
]
```

## Use

Collect just before the moment you want judged: a login, a password reset, a payout.

```swift
import Flit

func visitToken() async -> String? {
    do {
        return try await Flit.collect(key: "flit_pk_…").token
    } catch {
        // Never stop a customer because collection failed. FLIT still
        // decides without a token, with less to go on.
        return nil
    }
}
```

Send the token to your own server with the request, and your server passes it on:

```json
{ "id": "login_1001", "client_id": "user_42", "action": "login",
  "ip_address": "…", "user_agent": "…", "visit_token": "<the token>" }
```

The key is your application's collection key, `collect_key` in the answer to signing up. It is safe to ship in an app; it authorises nothing. A token lasts 30 minutes.

## Passkeys

For applications with FLIT passkey step-ups set up (iOS 16+):

```swift
// Adding one: `options` from your server (POST .../passkeys/registrations)
let credential = try await FlitPasskeys.register(options: options, anchor: view.window!)  // send to your server to finish
// A step-up: the decision's challenge `session`
let response = try await FlitPasskeys.assert(session: session, anchor: view.window!)      // send to your server to verify
```

Give the app the Associated Domains entitlement `webcredentials:<rp_id>`, and
serve `/.well-known/apple-app-site-association` on your `rp_id` listing it.
The app signs as `https://<rp_id>`, which must be in your policy's passkey
`origins`. `FlitPasskeyError.cancelled` means the customer dismissed the prompt.

## Liveness (beta)

For applications using FLIT's built-in liveness check. Add the `FlitLiveness`
library beside `Flit`: it holds the front camera, so an app that only
collects signals never links it. Add `NSCameraUsageDescription` to the app's
Info.plist.

```swift
import FlitLiveness

let camera = try await FlitCamera.start()               // asks for the camera if need be
camera.previewLayer.frame = preview.bounds
preview.layer.addSublayer(camera.previewLayer)

// `session` is the decision's challenge `session`, from your server
try await Flit.liveness(session: session, key: "flit_pk_…", frames: camera) { prompt, context in
    show(prompt)   // center, left, right, up, closer ("left" is the person's own left), then done
}
camera.stop()
// Your server hears the verdict by webhook, or when it verifies the challenge.
```

With your app named in FLIT's attestation settings (the App Attest
capability, your team id and bundle id), every step's frames are signed with
the app's App Attest key, the same key `Flit.collect(key:attest:)` uses, and
the result is `assurance: attested`. Without it, the result is `web`, the same
as from a browser. `FlitLivenessError.refused(reason)` carries FLIT's reason,
such as `reference_required`.

## Finishing a step-up on a phone

The merchant's computer shows a QR code for your hand-off link, with a
one-time token after `#flit_handoff=`. Make the link a universal link and the
app opens it:

```swift
guard let token = FlitHandoff.token(in: url) else { return }
let opened = try await FlitHandoff.open(token: token)   // once only
show(opened.display)                                    // what the customer approves
if opened.method == "passkey" {
    let reply = try await FlitHandoff.answer(token: token,
        response: try await FlitPasskeys.assert(session: opened.session, anchor: window))
    // reply.retry: ask again; reply.next: run Flit.liveness with reply.next!.session
} else {
    try await Flit.liveness(session: opened.session, key: "flit_pk_...", frames: camera) { prompt, _ in show(prompt) }
}
```

`FlitHandoffError.refused("already_opened")` means the link was already used.

## What it sends

Coarse values and hashes, and nothing that names the owner:

| Signal | What it is |
|---|---|
| `os_version`, `model` | "17.5.1", "iPhone16,1". The hardware identifier, not the name the owner gave the phone. |
| `install_id` | Apple's vendor identifier **hashed together with your bundle id** on the device. FLIT cannot turn it back into the vendor id, or link it to another of your apps. |
| `screen`, `cpu_count`, `memory_mb` | Width, height and scale; processor count; memory. |
| `languages`, `timezone`, `utc_offset_minutes` | The phone's settings. |
| `integrity` | What the SDK noticed: `jailbroken`, `emulator`, `debugger`, `hooking`, `screen_captured`. |

It does not read the advertising identifier, contacts, photos, location, the clipboard or the device's name, and asks for no permission. It needs no entry in your privacy manifest beyond what your own app already declares for the vendor identifier.

FLIT's name for the device is kept in the Keychain, so the device is recognised after your app is deleted and installed again.

## What the integrity flags are worth

They are your app's own observations. A real jailbroken phone or an emulator reports itself, which is most of what you will meet. A modified copy of your app can report whatever it likes. Treat them as evidence FLIT weighs with everything else, not as proof. Proof is the next section.

## Attestation

Apple's App Attest proves a request came from your unmodified app on a genuine device.

1. Add the **App Attest** capability to your app target in Xcode.
2. Tell FLIT your team id and bundle ids (the console, or `attestation.ios` on the policy endpoint).
3. Ask for it:

```swift
let visit = try await Flit.collect(key: "flit_pk_…", attest: true)
```

The first collection of an install creates a key in the Secure Enclave and has Apple attest it, which calls Apple once. Every collection after signs with that key. The SDK keeps the key's identifier in the Keychain, replaces a key that did not survive a reinstall, and attests again if FLIT has no record of it.

It costs one extra request to FLIT per collection. It never fails a collection: on a Mac, in most app extensions, or with Apple out of reach, the visit is collected without a proof and FLIT records that.

`visit.attestation` is what FLIT made of it: `"verified"`, `"failed"`, `"absent"` or `"unchecked"`. Use it for logs while setting up, and decide nothing on it in the app. A build run from Xcode is a *development* build, which FLIT accepts only if your application's settings say `"environment": "development"`.

The checks behind this pass against attestations Apple really issued. This SDK's own attestation path has not yet run on a physical iPhone.

## Your server's `user_agent`

Send the user agent your server received from the app as usual. An app's is its networking library's (`MyBank/3.1 CFNetwork/…`), which FLIT would otherwise read as a script. The visit token is what tells FLIT it is your app.

## Tests

```bash
swift test
```

## Licence

MIT. See [LICENSE](LICENSE).
