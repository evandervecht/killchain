package main

import (
	"log"
	"net"
	"os"
	"path/filepath"
)

func main() {
	dir := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "app")
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Fatal(err)
	}
	path := filepath.Join(dir, "app.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
