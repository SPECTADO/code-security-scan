package com.example

import java.sql.Connection

class UserService(private val conn: Connection) {
    fun find(id: String): String {
        val st = conn.createStatement()
        st.executeQuery("SELECT * FROM users WHERE id = '$id'")
        return id
    }

    fun create(name: String): String = find(name)
}
