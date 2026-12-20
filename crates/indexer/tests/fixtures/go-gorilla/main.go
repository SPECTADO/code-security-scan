package main

import (
	"net/http"
	"os"

	"github.com/gorilla/mux"
)

func download(w http.ResponseWriter, r *http.Request) {
	f, _ := os.Open("/srv/files/" + mux.Vars(r)["name"])
	defer f.Close()
}

func main() {
	r := mux.NewRouter()
	r.HandleFunc("/files/{name}", download).Methods("GET", "HEAD")
	http.ListenAndServe(":8000", r)
}
