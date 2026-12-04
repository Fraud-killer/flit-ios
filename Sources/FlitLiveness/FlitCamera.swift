// The front camera, for FLIT's built-in liveness check.
//
//     import FlitLiveness
//     let camera = try await FlitCamera.start()
//     camera.previewLayer.frame = preview.bounds
//     preview.layer.addSublayer(camera.previewLayer)
//     try await Flit.liveness(session: session, key: "flit_pk_...", frames: camera) { prompt, _ in show(prompt) }
//     camera.stop()
//
// A separate library from Flit, so an app that only collects signals never
// links the camera. Your app needs NSCameraUsageDescription in Info.plist.
//
// Frames are upright and unmirrored, as the camera sees the person. The
// preview layer is mirrored, as people expect to see themselves; FLIT reads
// the frames, not the preview.

@_exported import Flit
import Foundation

#if os(iOS)
@preconcurrency import AVFoundation
import CoreImage
import ImageIO

// Its mutable state is only touched on `queue`.
public final class FlitCamera: NSObject, FlitFrameSource, AVCaptureVideoDataOutputSampleBufferDelegate, @unchecked Sendable {
    public enum Failure: Error, Equatable {
        /// The person refused the camera, or a profile forbids it.
        case notAllowed
        /// There is no front camera, or it could not be opened.
        case unavailable
        /// No frame arrived in time.
        case noFrame
    }

    public let previewLayer: AVCaptureVideoPreviewLayer
    private let session: AVCaptureSession
    private let queue = DispatchQueue(label: "com.agentflit.liveness.camera")
    private let context = CIContext()
    private let width: CGFloat
    private let quality: CGFloat
    // Read and written on `queue` only.
    private var waiting: [UUID: CheckedContinuation<Data, Error>] = [:]

    /// Ask for the camera if need be, and start the front camera.
    ///
    /// - Parameters:
    ///   - width: Frames are scaled to this width before they are sent.
    ///   - quality: JPEG quality, 0 to 1.
    public static func start(width: CGFloat = 480, quality: CGFloat = 0.8) async throws -> FlitCamera {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: break
        case .notDetermined:
            guard await AVCaptureDevice.requestAccess(for: .video) else { throw Failure.notAllowed }
        default: throw Failure.notAllowed
        }

        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .front),
              let input = try? AVCaptureDeviceInput(device: device)
        else { throw Failure.unavailable }

        let session = AVCaptureSession()
        session.beginConfiguration()
        session.sessionPreset = .vga640x480
        let output = AVCaptureVideoDataOutput()
        output.alwaysDiscardsLateVideoFrames = true
        output.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA]
        guard session.canAddInput(input), session.canAddOutput(output) else {
            session.commitConfiguration()
            throw Failure.unavailable
        }
        session.addInput(input)
        session.addOutput(output)

        if let connection = output.connection(with: .video) {
            if #available(iOS 17.0, *) {
                if connection.isVideoRotationAngleSupported(90) { connection.videoRotationAngle = 90 }
            } else if connection.isVideoOrientationSupported {
                connection.videoOrientation = .portrait
            }
            if connection.isVideoMirroringSupported {
                connection.automaticallyAdjustsVideoMirroring = false
                connection.isVideoMirrored = false
            }
        }
        session.commitConfiguration()

        let camera = FlitCamera(session: session, width: width, quality: quality)
        output.setSampleBufferDelegate(camera, queue: camera.queue)
        await withCheckedContinuation { done in
            camera.queue.async {
                session.startRunning()
                done.resume()
            }
        }
        return camera
    }

    private init(session: AVCaptureSession, width: CGFloat, quality: CGFloat) {
        self.session = session
        self.width = width
        self.quality = quality
        self.previewLayer = AVCaptureVideoPreviewLayer(session: session)
        self.previewLayer.videoGravity = .resizeAspectFill
        super.init()
    }

    public func stop() {
        queue.async {
            self.session.stopRunning()
            let left = self.waiting
            self.waiting = [:]
            left.values.forEach { $0.resume(throwing: Failure.noFrame) }
        }
    }

    /// The next frame the camera delivers, as a JPEG.
    public func grab() async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                guard self.session.isRunning else { return continuation.resume(throwing: Failure.unavailable) }
                let id = UUID()
                self.waiting[id] = continuation
                self.queue.asyncAfter(deadline: .now() + 2) {
                    self.waiting.removeValue(forKey: id)?.resume(throwing: Failure.noFrame)
                }
            }
        }
    }

    public func captureOutput(_ output: AVCaptureOutput, didOutput buffer: CMSampleBuffer, from connection: AVCaptureConnection) {
        guard !waiting.isEmpty, let pixels = CMSampleBufferGetImageBuffer(buffer) else { return }
        var image = CIImage(cvPixelBuffer: pixels)
        let scale = width / image.extent.width
        if scale < 1 { image = image.transformed(by: CGAffineTransform(scaleX: scale, y: scale)) }

        let space = CGColorSpace(name: CGColorSpace.sRGB) ?? CGColorSpaceCreateDeviceRGB()
        let options = [CIImageRepresentationOption(rawValue: kCGImageDestinationLossyCompressionQuality as String): quality]
        guard let jpeg = context.jpegRepresentation(of: image, colorSpace: space, options: options) else { return }

        let served = waiting
        waiting = [:]
        served.values.forEach { $0.resume(returning: jpeg) }
    }
}

#endif
