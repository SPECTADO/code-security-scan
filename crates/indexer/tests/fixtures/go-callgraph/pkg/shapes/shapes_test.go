package shapes

import "testing"

func TestTotal(t *testing.T) {
	if Total([]Shape{NewCircle(1)}) == 0 {
		t.Fatal("zero")
	}
}
