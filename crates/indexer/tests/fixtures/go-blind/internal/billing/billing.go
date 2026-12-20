package billing

import (
	"errors"

	"example.com/blind/internal/notify"
)

type Invoice struct {
	ID     string
	Amount int
}

type Service struct {
	sender notify.Sender
	store  map[string]Invoice
}

func New(s notify.Sender) *Service {
	return &Service{sender: s, store: map[string]Invoice{}}
}

func (s *Service) Charge(id string, amount int) error {
	if err := validate(amount); err != nil {
		return err
	}
	inv := Invoice{ID: id, Amount: amount}
	s.store[id] = inv
	return s.sender.Send(id, inv.Summary())
}

func (i Invoice) Summary() string { return i.ID }

func validate(amount int) error {
	if amount <= 0 {
		return errors.New("amount")
	}
	return nil
}
