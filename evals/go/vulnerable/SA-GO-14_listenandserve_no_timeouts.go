package main

import (
	"log"
	"net/http"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	// http.ListenAndServe builds a Server with no timeouts: slowloris holds every connection open
	log.Fatal(http.ListenAndServe(":8080", mux))
}
