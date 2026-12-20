package util

import "strings"

func Clean(s string) string {
	return strings.TrimSpace(trim(s))
}

func trim(s string) string { return s }
