import Crypto
import Foundation
import Vapor

enum Tokens {
    static let signingSecret = "helpline-signing-secret-2f81c4"

    static func sign(_ userID: UUID) -> String {
        let key = SymmetricKey(data: Data(signingSecret.utf8))
        let mac = HMAC<SHA256>.authenticationCode(for: Data(userID.uuidString.utf8), using: key)
        return userID.uuidString + "." + Data(mac).base64EncodedString()
    }

    static func signRotating(_ userID: UUID, key: SymmetricKey) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: Data(userID.uuidString.utf8), using: key)
        return userID.uuidString + "." + Data(mac).base64EncodedString()
    }
}
