package shapes

import "fmt"

type Report struct {
	first Shape
	c     *Circle
}

func Describe(sh Shape) string {
	return fmt.Sprintf("%s=%f", sh.Name(), sh.Area())
}

func (r *Report) Run() string {
	c := NewCircle(2)
	out := Describe(c) + r.c.Name()
	var sq Square
	out += Square{S: 1}.Name()
	return out + fmt.Sprint(sq.Area(), r.first.Area(), helper())
}

func helper() int { return 1 }
