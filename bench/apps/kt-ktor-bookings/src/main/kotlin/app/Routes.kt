package app

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.io.ByteArrayInputStream
import java.io.File
import java.io.ObjectInputStream
import java.util.Base64
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

fun Route.bookingRoutes(store: BookingStore) {
    get("/bookings") {
        val name = call.request.queryParameters["guest"].orEmpty()
        call.respond(store.findByGuestName(name).map { "${it.id}:${it.room}" })
    }
    get("/rooms/{room}/bookings") {
        call.respond(store.findByRoom(call.parameters["room"].orEmpty()).map { "${it.id}:${it.nights}" })
    }
    get("/bookings/{id}") {
        val booking = store.byId(call.parameters["id"]?.toLongOrNull() ?: 0)
        if (booking == null) call.respond(HttpStatusCode.NotFound) else call.respond("${booking.room}:${booking.nights}")
    }
    get("/guests/{guest}/bookings/{id}") {
        val guest = call.parameters["guest"]?.toLongOrNull() ?: 0
        val booking = store.byIdForGuest(call.parameters["id"]?.toLongOrNull() ?: 0, guest)
        if (booking == null) call.respond(HttpStatusCode.NotFound) else call.respond("${booking.room}:${booking.nights}")
    }
}

fun Route.documentRoutes(root: String) {
    get("/documents") {
        val name = call.request.queryParameters["name"].orEmpty()
        val file = File(root, name)
        if (!file.isFile) call.respond(HttpStatusCode.NotFound) else call.respondBytes(file.readBytes())
    }
    get("/documents/shared") {
        val name = call.request.queryParameters["name"].orEmpty()
        val base = File(root).canonicalFile
        val file = File(base, name).canonicalFile
        if (!file.path.startsWith(base.path + File.separator) || !file.isFile) {
            call.respond(HttpStatusCode.NotFound)
        } else {
            call.respondBytes(file.readBytes())
        }
    }
}

fun Route.importRoutes() {
    post("/imports/session") {
        val raw = Base64.getDecoder().decode(call.receiveText())
        val state = ObjectInputStream(ByteArrayInputStream(raw)).readObject()
        call.respond(state.toString())
    }
    post("/imports/session/plain") {
        val pairs = call.receiveText().lines().filter { it.contains('=') }.take(50)
            .associate { it.substringBefore('=').trim() to it.substringAfter('=').trim() }
        call.respond(pairs.keys.sorted().joinToString(","))
    }
    post("/imports/guests") {
        val factory = DocumentBuilderFactory.newInstance()
        val doc = factory.newDocumentBuilder().parse(call.receiveText().byteInputStream())
        call.respond(doc.documentElement.tagName)
    }
    post("/imports/guests/strict") {
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        val doc = factory.newDocumentBuilder().parse(call.receiveText().byteInputStream())
        call.respond(doc.documentElement.tagName)
    }
}
