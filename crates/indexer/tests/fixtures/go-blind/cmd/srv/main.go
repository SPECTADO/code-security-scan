package main

import (
	"net/http"
	"strconv"

	"example.com/blind/internal/billing"
	"example.com/blind/internal/notify"
)

type api struct {
	billing *billing.Service
}

func (a *api) charge(w http.ResponseWriter, r *http.Request) {
	amount, _ := strconv.Atoi(r.FormValue("amount"))
	if err := a.billing.Charge(r.FormValue("id"), amount); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}

func main() {
	svc := billing.New(notify.Multi{&notify.Email{From: "billing"}})
	a := &api{billing: svc}
	http.HandleFunc("POST /charge", a.charge)
	http.ListenAndServe(":8080", nil)
}
