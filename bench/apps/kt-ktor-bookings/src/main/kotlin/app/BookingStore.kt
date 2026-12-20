package app

import java.sql.Connection

data class Booking(val id: Long, val guestId: Long, val room: String, val nights: Int)

class BookingStore(private val db: Connection) {
    fun findByGuestName(name: String): List<Booking> {
        val rs = db.createStatement().executeQuery(
            "SELECT b.id, b.guest_id, b.room, b.nights FROM bookings b " +
                "JOIN guests g ON g.id = b.guest_id WHERE g.name = '" + name + "'"
        )
        val out = mutableListOf<Booking>()
        while (rs.next()) out += Booking(rs.getLong(1), rs.getLong(2), rs.getString(3), rs.getInt(4))
        return out
    }

    fun findByRoom(room: String): List<Booking> {
        val ps = db.prepareStatement(
            "SELECT id, guest_id, room, nights FROM bookings WHERE room = ? ORDER BY id"
        )
        ps.setString(1, room)
        val rs = ps.executeQuery()
        val out = mutableListOf<Booking>()
        while (rs.next()) out += Booking(rs.getLong(1), rs.getLong(2), rs.getString(3), rs.getInt(4))
        return out
    }

    fun byId(id: Long): Booking? {
        val ps = db.prepareStatement("SELECT id, guest_id, room, nights FROM bookings WHERE id = ?")
        ps.setLong(1, id)
        val rs = ps.executeQuery()
        return if (rs.next()) Booking(rs.getLong(1), rs.getLong(2), rs.getString(3), rs.getInt(4)) else null
    }

    fun byIdForGuest(id: Long, guestId: Long): Booking? {
        val ps = db.prepareStatement(
            "SELECT id, guest_id, room, nights FROM bookings WHERE id = ? AND guest_id = ?"
        )
        ps.setLong(1, id)
        ps.setLong(2, guestId)
        val rs = ps.executeQuery()
        return if (rs.next()) Booking(rs.getLong(1), rs.getLong(2), rs.getString(3), rs.getInt(4)) else null
    }
}
