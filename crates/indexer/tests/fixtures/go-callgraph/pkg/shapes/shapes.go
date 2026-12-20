package shapes

import (
	"math"

	u "example.com/geo/pkg/util"
)

type Shape interface {
	Area() float64
	Named
}

type Named interface {
	Name() string
}

type base struct {
	label string
}

func (b base) Name() string {
	return u.Clean(b.label)
}

type Circle struct {
	base
	R float64
}

func (c *Circle) Area() float64 {
	return math.Pi * c.R * c.R
}

type Square struct {
	base
	S float64
}

func (s Square) Area() float64 {
	return s.S * s.S
}

// Label has Name only, so it does not implement Shape.
type Label struct{}

func (Label) Name() string { return "label" }

func NewCircle(r float64) *Circle {
	return &Circle{R: r}
}

func Total(shapes []Shape) float64 {
	sum := 0.0
	for _, s := range shapes {
		sum += s.Area()
	}
	return sum
}
