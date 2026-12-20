import Vapor

let app = Application()
try routes(app)
try app.run()
