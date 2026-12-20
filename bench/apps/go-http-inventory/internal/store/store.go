package store

import (
	"database/sql"
	"fmt"
	"strings"
)

type Store struct {
	db *sql.DB
}

func New(db *sql.DB) *Store { return &Store{db: db} }

type Item struct {
	SKU        string `json:"sku"`
	Title      string `json:"title"`
	PriceCents int64  `json:"price_cents"`
}

type Shipment struct {
	ID       int64  `json:"id"`
	TenantID int64  `json:"tenant_id"`
	Status   string `json:"status"`
	Address  string `json:"address"`
}

func scanItems(rows *sql.Rows) ([]Item, error) {
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var it Item
		if err := rows.Scan(&it.SKU, &it.Title, &it.PriceCents); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

func (s *Store) Search(tenant int64, term, sortBy string) ([]Item, error) {
	q := fmt.Sprintf(
		"SELECT sku, title, price_cents FROM items WHERE tenant_id = %d AND title ILIKE '%%%s%%' ORDER BY %s LIMIT 100",
		tenant, term, sortBy,
	)
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	return scanItems(rows)
}

var sortColumns = map[string]string{
	"title": "title",
	"price": "price_cents",
	"sku":   "sku",
}

func (s *Store) List(tenant int64, sortBy string) ([]Item, error) {
	col, ok := sortColumns[sortBy]
	if !ok {
		col = "sku"
	}
	rows, err := s.db.Query(
		"SELECT sku, title, price_cents FROM items WHERE tenant_id = $1 ORDER BY "+col+" LIMIT 100",
		tenant,
	)
	if err != nil {
		return nil, err
	}
	return scanItems(rows)
}

func (s *Store) BySKUs(tenant int64, skus []string) ([]Item, error) {
	holders := make([]string, len(skus))
	args := make([]any, 0, len(skus)+1)
	args = append(args, tenant)
	for i, sku := range skus {
		holders[i] = fmt.Sprintf("$%d", i+2)
		args = append(args, sku)
	}
	rows, err := s.db.Query(
		"SELECT sku, title, price_cents FROM items WHERE tenant_id = $1 AND sku IN ("+strings.Join(holders, ",")+")",
		args...,
	)
	if err != nil {
		return nil, err
	}
	return scanItems(rows)
}

func (s *Store) ShipmentByID(id int64) (*Shipment, error) {
	var sh Shipment
	err := s.db.QueryRow(
		"SELECT id, tenant_id, status, address FROM shipments WHERE id = $1", id,
	).Scan(&sh.ID, &sh.TenantID, &sh.Status, &sh.Address)
	if err != nil {
		return nil, err
	}
	return &sh, nil
}

func (s *Store) ShipmentForTenant(tenant, id int64) (*Shipment, error) {
	var sh Shipment
	err := s.db.QueryRow(
		"SELECT id, tenant_id, status, address FROM shipments WHERE id = $1 AND tenant_id = $2",
		id, tenant,
	).Scan(&sh.ID, &sh.TenantID, &sh.Status, &sh.Address)
	if err != nil {
		return nil, err
	}
	return &sh, nil
}

func (s *Store) PrincipalForKeyHash(hash string) (id, tenant int64, admin bool, err error) {
	err = s.db.QueryRow(
		"SELECT user_id, tenant_id, is_admin FROM api_keys WHERE key_hash = $1", hash,
	).Scan(&id, &tenant, &admin)
	return
}

func (s *Store) Reserve(tenant int64, sku string, qty int64) error {
	_, err := s.db.Exec(
		"UPDATE items SET reserved = reserved + $1 WHERE tenant_id = $2 AND sku = $3",
		qty, tenant, sku,
	)
	return err
}

func (s *Store) ReserveBatch(tenant int64, sku string, qty int64) (bool, error) {
	res, err := s.db.Exec(
		`UPDATE items SET reserved = reserved + $1
		 WHERE tenant_id = $2 AND sku = $3 AND $1 > 0 AND on_hand - reserved >= $1`,
		qty, tenant, sku,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
