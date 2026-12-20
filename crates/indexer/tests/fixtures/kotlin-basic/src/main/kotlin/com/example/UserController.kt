package com.example

import org.springframework.web.bind.annotation.*

@RestController
@RequestMapping("/api/users")
class UserController(private val service: UserService) {

    @GetMapping("/{id}")
    fun get(@PathVariable id: String): String {
        return service.find(id)
    }

    @PostMapping
    fun create(@RequestBody name: String): String = service.create(name)
}
