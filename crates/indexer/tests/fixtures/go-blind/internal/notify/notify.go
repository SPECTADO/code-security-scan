package notify

import "fmt"

type Sender interface {
	Send(to, msg string) error
}

type Email struct{ From string }

func (e *Email) Send(to, msg string) error {
	return e.deliver(fmt.Sprintf("%s->%s: %s", e.From, to, msg))
}

func (e *Email) deliver(raw string) error { return nil }

type Multi []Sender

func (m Multi) Send(to, msg string) error {
	for _, s := range m {
		if err := s.Send(to, msg); err != nil {
			return err
		}
	}
	return nil
}
