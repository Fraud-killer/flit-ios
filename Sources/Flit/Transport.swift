import Foundation

protocol Transport {
    /// POST `body` as JSON and return the status and the reply's bytes.
    func post(_ body: Data, to url: URL) async throws -> (Int, Data)
}

struct URLSessionTransport: Transport {
    let timeout: TimeInterval

    func post(_ body: Data, to url: URL) async throws -> (Int, Data) {
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        // The token is the credential. No cookies are sent or kept.
        request.httpShouldHandleCookies = false

        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout
        let session = URLSession(configuration: configuration)
        defer { session.finishTasksAndInvalidate() }

        // A continuation over dataTask, not `data(for:)`, which needs iOS 15.
        return try await withCheckedThrowingContinuation { continuation in
            session.dataTask(with: request) { data, response, error in
                if let error = error {
                    continuation.resume(throwing: FlitError.unreachable(error.localizedDescription))
                } else if let http = response as? HTTPURLResponse {
                    continuation.resume(returning: (http.statusCode, data ?? Data()))
                } else {
                    continuation.resume(throwing: FlitError.unreachable("No response"))
                }
            }.resume()
        }
    }
}
