package invoices

import (
	"database/sql"
	"encoding/json"
	"net/http"
)

type Invoice struct {
	ID      int64  `json:"id"`
	OwnerID int64  `json:"owner_id"`
	Amount  int64  `json:"amount"`
	Memo    string `json:"memo"`
}

type Handler struct {
	DB *sql.DB
}

// GetInvoice returns one invoice of the signed-in user.
func (h *Handler) GetInvoice(w http.ResponseWriter, r *http.Request) {
	user := CurrentUser(r)
	if user == nil {
		http.Error(w, "unauthorised", http.StatusUnauthorized)
		return
	}
	var inv Invoice
	err := h.DB.QueryRow("SELECT id, owner_id, amount, memo FROM invoices WHERE id = $1", r.URL.Query().Get("id")).Scan(&inv.ID, &inv.OwnerID, &inv.Amount, &inv.Memo)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(inv)
}
