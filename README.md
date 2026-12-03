# Flit for iOS

FLIT's iOS SDK. It collects what your app can say about the device, exchanges it for a short-lived **visit token**, and your server attaches that token to the event it asks FLIT about.

Swift, no dependencies, iOS 13 and later.

## Install

In Xcode: File → Add Package Dependencies, and enter `https://github.com/Fraud-killer/flit-ios`. Or in `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/Fraud-killer/flit-ios", from: "0.1.0"),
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

They are your app's own observations. A real jailbroken phone or an emulator reports itself, which is most of what you will meet. A modified copy of your app can report whatever it likes. Treat them as evidence FLIT weighs with everything else, not as proof. Apple's App Attest is what proves a request came from your unmodified app, and this SDK does not use it yet.

## Your server's `user_agent`

Send the user agent your server received from the app as usual. An app's is its networking library's (`MyBank/3.1 CFNetwork/…`), which FLIT would otherwise read as a script. The visit token is what tells FLIT it is your app.

## Tests

```bash
swift test
```

## Licence

MIT. See [LICENSE](LICENSE).
