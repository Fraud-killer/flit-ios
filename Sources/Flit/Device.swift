import Foundation
#if canImport(UIKit)
import UIKit
#endif
#if canImport(Darwin)
import Darwin
import MachO
#endif

/// What the SDK asks the phone. A protocol so tests can answer for it.
protocol Device {
    var osVersion: String { get }
    var model: String { get }
    var vendorId: String? { get }
    var app: [String: String]? { get }
    var languages: [String] { get }
    var timeZone: TimeZone { get }
    var now: Date { get }
    var cpuCount: Int { get }
    var memoryMegabytes: Int { get }
    var screen: [String: Double]? { get }
    var integrity: [String: Bool] { get }
}

struct SystemDevice: Device {
    var osVersion: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
    }

    /// The hardware identifier, such as "iPhone16,1". Not the name the
    /// owner gave the phone.
    var model: String {
        if let simulated = ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"] { return simulated }
        var size = 0
        sysctlbyname("hw.machine", nil, &size, nil, 0)
        guard size > 0 else { return "unknown" }
        var machine = [CChar](repeating: 0, count: size)
        sysctlbyname("hw.machine", &machine, &size, nil, 0)
        return String(cString: machine)
    }

    var vendorId: String? {
        #if canImport(UIKit) && !os(watchOS)
        return UIDevice.current.identifierForVendor?.uuidString
        #else
        return nil
        #endif
    }

    var app: [String: String]? {
        guard let id = Bundle.main.bundleIdentifier else { return nil }
        var app = ["id": id]
        let info = Bundle.main.infoDictionary
        if let version = info?["CFBundleShortVersionString"] as? String { app["version"] = version }
        if let build = info?["CFBundleVersion"] as? String { app["build"] = build }
        return app
    }

    var languages: [String] { Locale.preferredLanguages }
    var timeZone: TimeZone { TimeZone.current }
    var now: Date { Date() }
    var cpuCount: Int { ProcessInfo.processInfo.processorCount }
    var memoryMegabytes: Int { Int(ProcessInfo.processInfo.physicalMemory / 1_048_576) }

    var screen: [String: Double]? {
        #if canImport(UIKit) && !os(watchOS)
        let bounds = UIScreen.main.bounds
        return [
            "width": Double(min(bounds.width, bounds.height)),
            "height": Double(max(bounds.width, bounds.height)),
            "pixel_ratio": Double(UIScreen.main.scale),
        ]
        #else
        return nil
        #endif
    }

    /// What the SDK noticed about the device. Each is the app's own
    /// observation: a signal for FLIT to weigh, not proof. A modified app
    /// can report whatever it likes, and a careful attacker hides all of it.
    var integrity: [String: Bool] {
        [
            "jailbroken": Integrity.jailbroken,
            "emulator": Integrity.simulator,
            "debugger": Integrity.debuggerAttached,
            "hooking": Integrity.hookingLibraryLoaded,
            "screen_captured": Integrity.screenCaptured,
        ]
    }
}

enum Integrity {
    static var simulator: Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }

    /// Files and abilities an unmodified iPhone does not have.
    static var jailbroken: Bool {
        #if os(iOS) && !targetEnvironment(simulator)
        let traces = [
            "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
            "/Library/MobileSubstrate/MobileSubstrate.dylib", "/usr/sbin/sshd", "/usr/bin/ssh",
            "/etc/apt", "/private/var/lib/apt", "/var/jb", "/bin/bash",
        ]
        if traces.contains(where: { FileManager.default.fileExists(atPath: $0) }) { return true }

        // An app in its sandbox cannot write here.
        let probe = "/private/flit-\(UUID().uuidString)"
        if (try? "x".write(toFile: probe, atomically: true, encoding: .utf8)) != nil {
            try? FileManager.default.removeItem(atPath: probe)
            return true
        }
        return false
        #else
        return false
        #endif
    }

    /// Whether a debugger is attached to this process.
    static var debuggerAttached: Bool {
        #if canImport(Darwin)
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var name: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        guard sysctl(&name, UInt32(name.count), &info, &size, nil, 0) == 0 else { return false }
        return (info.kp_proc.p_flag & P_TRACED) != 0
        #else
        return false
        #endif
    }

    /// Whether a known instrumentation library is loaded into the app.
    static var hookingLibraryLoaded: Bool {
        #if canImport(Darwin)
        let known = ["frida", "cynject", "libcycript", "mobilesubstrate", "substrate", "sslkillswitch", "substitute"]
        for index in 0..<_dyld_image_count() {
            guard let raw = _dyld_get_image_name(index) else { continue }
            let name = String(cString: raw).lowercased()
            if known.contains(where: { name.contains($0) }) { return true }
        }
        #endif
        return false
    }

    /// Whether the screen is being recorded or mirrored right now.
    static var screenCaptured: Bool {
        #if canImport(UIKit) && !os(watchOS)
        return UIScreen.main.isCaptured
        #else
        return false
        #endif
    }
}
