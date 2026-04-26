// TCP echo server — handles connections inline (no goroutines).
package main

import (
	"io"
	"log"
	"net"
	"os"
)

func main() {
	port := "8080"
	if len(os.Args) > 1 {
		port = os.Args[1]
	}

	addr := "0.0.0.0:" + port
	log.Printf("Starting TCP echo server on %s (PID %d)", addr, os.Getpid())

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal("Failed to listen:", err)
	}
	defer listener.Close()
	log.Printf("Listening on %s", listener.Addr().String())

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("Accept error: %v", err)
			continue
		}

		remote := conn.RemoteAddr().String()
		log.Printf("New connection from %s", remote)

		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				if err != io.EOF {
					log.Printf("Read error from %s: %v", remote, err)
				}
				break
			}
			if n > 0 {
				if _, err = conn.Write(buf[:n]); err != nil {
					log.Printf("Write error to %s: %v", remote, err)
					break
				}
			}
		}

		conn.Close()
		log.Printf("Connection closed: %s", remote)
	}
}
