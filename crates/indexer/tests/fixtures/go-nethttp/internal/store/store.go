package store

import (
	"database/sql"
	"fmt"
)

// Store is implemented by SQLStore and MemStore.
type Store interface {
	Get(id string) string
}

type SQLStore struct {
	db *sql.DB
}

func NewSQL() *SQLStore {
	return &SQLStore{}
}

func (s *SQLStore) Get(id string) string {
	row := s.db.QueryRow(fmt.Sprintf("SELECT name FROM items WHERE id = '%s'", id))
	var name string
	row.Scan(&name)
	return name
}

type MemStore struct {
	items map[string]string
}

func (m MemStore) Get(id string) string {
	return m.items[id]
}
