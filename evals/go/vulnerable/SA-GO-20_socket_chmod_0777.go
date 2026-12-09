package main

import (
	"log"
	"net"
	"os"
)

func main() {
	l, err := net.Listen("unix", "/tmp/app.sock")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.Chmod("/tmp/app.sock", 0777); err != nil {
		log.Fatal(err)
	}
	defer l.Close()
}
