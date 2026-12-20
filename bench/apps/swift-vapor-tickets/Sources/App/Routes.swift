import Fluent
import FluentSQL
import Vapor

struct Principal: Authenticatable {
    let userID: UUID
}

func routes(_ app: Application) throws {
    let tickets = app.grouped("tickets")
    tickets.get("search", use: searchTickets)
    tickets.get("titles", use: listTitles)
    tickets.get(":id", use: showTicket)
    tickets.get("mine", ":id", use: showOwnTicket)

    let assets = app.grouped("assets")
    assets.get("file", use: assetFile)
    assets.get("bundled", use: bundledAsset)

    app.post("preferences", "restore", use: restorePreferences)
    app.post("link-preview", use: linkPreview)
    app.post("preferences", "import", use: importPreferences)
    app.post("link-preview", "registered", use: linkPreviewRegistered)
}

func searchTickets(_ req: Request) async throws -> [String] {
    guard let sql = req.db as? SQLDatabase else { throw Abort(.internalServerError) }
    let term = req.query[String.self, at: "q"] ?? ""
    let rows = try await sql.raw("SELECT subject FROM tickets WHERE subject ILIKE '%\(unsafeRaw: term)%'").all()
    return try rows.map { try $0.decode(column: "subject", as: String.self) }
}

func listTitles(_ req: Request) async throws -> [String] {
    guard let sql = req.db as? SQLDatabase else { throw Abort(.internalServerError) }
    let term = req.query[String.self, at: "q"] ?? ""
    let rows = try await sql.raw("SELECT subject FROM tickets WHERE subject ILIKE \(bind: "%" + term + "%")").all()
    return try rows.map { try $0.decode(column: "subject", as: String.self) }
}

func showTicket(_ req: Request) async throws -> Ticket {
    guard let ticket = try await Ticket.find(req.parameters.get("id"), on: req.db) else {
        throw Abort(.notFound)
    }
    return ticket
}

func showOwnTicket(_ req: Request) async throws -> Ticket {
    let principal = try req.auth.require(Principal.self)
    guard let ticket = try await Ticket.query(on: req.db)
        .filter(\.$id == req.parameters.get("id", as: UUID.self))
        .filter(\.$ownerID == principal.userID)
        .first()
    else {
        throw Abort(.notFound)
    }
    return ticket
}

func assetFile(_ req: Request) async throws -> Response {
    let name = req.query[String.self, at: "name"] ?? ""
    return req.fileio.streamFile(at: req.application.directory.publicDirectory + "uploads/" + name)
}

func bundledAsset(_ req: Request) async throws -> Response {
    let name = req.query[String.self, at: "name"] ?? ""
    guard !name.contains("/"), !name.contains(".."), !name.hasPrefix(".") else {
        throw Abort(.badRequest)
    }
    return req.fileio.streamFile(at: req.application.directory.publicDirectory + "uploads/" + name)
}

func restorePreferences(_ req: Request) async throws -> String {
    let data = Data(buffer: req.body.data ?? ByteBuffer())
    let object = try NSKeyedUnarchiver.unarchiveTopLevelObjectWithData(data)
    return String(describing: object)
}

func linkPreview(_ req: Request) async throws -> String {
    let target = try req.content.get(String.self, at: "url")
    let response = try await req.client.get(URI(string: target))
    return response.body.map { String(buffer: $0) } ?? ""
}

func importPreferences(_ req: Request) async throws -> String {
    let data = Data(buffer: req.body.data ?? ByteBuffer())
    guard let prefs = try NSKeyedUnarchiver.unarchivedObject(ofClass: Preferences.self, from: data) else {
        throw Abort(.badRequest)
    }
    return prefs.locale
}

let previewHosts: Set<String> = ["images.helpline.example", "files.helpline.example"]

func linkPreviewRegistered(_ req: Request) async throws -> String {
    let target = try req.content.get(String.self, at: "url")
    guard let url = URL(string: target), url.scheme == "https", let host = url.host, previewHosts.contains(host) else {
        throw Abort(.badRequest)
    }
    let response = try await req.client.get(URI(string: url.absoluteString))
    return response.body.map { String(buffer: $0) } ?? ""
}
