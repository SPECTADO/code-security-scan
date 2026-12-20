package app

import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.routing.*
import java.sql.DriverManager

fun main() {
    val url = System.getenv("DATABASE_URL") ?: "jdbc:postgresql://localhost/bookings"
    val connection = DriverManager.getConnection(url)
    embeddedServer(Netty, port = 8080) {
        routing {
            bookingRoutes(BookingStore(connection))
            documentRoutes(System.getenv("DOC_ROOT") ?: "/var/bookings/docs")
            importRoutes()
        }
    }.start(wait = true)
}
