package com.example

import io.ktor.server.application.*
import io.ktor.server.routing.*

fun main() {
    println("start")
}

fun Application.module() {
    routing {
        get("/health") {
            call.respondText(status())
        }
    }
}

fun status(): String = "ok"
