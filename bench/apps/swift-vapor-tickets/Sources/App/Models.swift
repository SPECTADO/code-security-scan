import Fluent
import Vapor

final class Ticket: Model, Content {
    static let schema = "tickets"

    @ID(key: .id) var id: UUID?
    @Field(key: "owner_id") var ownerID: UUID
    @Field(key: "subject") var subject: String
    @Field(key: "body") var body: String

    init() {}
}

struct Draft: Codable {
    var subject: String
    var body: String
}

final class Preferences: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }

    var locale: String
    var density: Int

    init(locale: String, density: Int) {
        self.locale = locale
        self.density = density
    }

    required init?(coder: NSCoder) {
        locale = coder.decodeObject(forKey: "locale") as? String ?? "en"
        density = coder.decodeInteger(forKey: "density")
    }

    func encode(with coder: NSCoder) {
        coder.encode(locale, forKey: "locale")
        coder.encode(density, forKey: "density")
    }
}
