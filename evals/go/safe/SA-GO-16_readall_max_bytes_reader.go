package main

import (
	"encoding/json"
	"io"
	"net/http"
)

const maxBody = 1 << 20 // 1 MiB

func importHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
