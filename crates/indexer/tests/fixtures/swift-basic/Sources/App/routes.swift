import Vapor

func routes(_ app: Application) throws {
    app.get("hello") { req -> String in
        return Greeter().greet(name: "world")
    }
    app.post("users", use: createUser)
}

func createUser(req: Request) async throws -> String {
    let task = Process()
    task.launchPath = "/bin/sh"
    return "ok"
}
