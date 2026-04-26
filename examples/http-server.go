package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"
)

// Inline HTTP server — no goroutines after listen.
// net/http.ListenAndServe creates goroutines per connection, which crashes
// when VPP's clib_mem_init has corrupted Go's runtime.stackpool.
// This server handles one connection at a time with manual HTTP parsing.

var requestCount int64

func main() {
	port := "8080"
	if len(os.Args) > 1 {
		port = os.Args[1]
	}

	addr := "0.0.0.0:" + port

	log.Printf("Starting HTTP server on %s", addr)
	log.Printf("PID: %d", os.Getpid())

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

		handleHTTP(conn)
		conn.Close()
	}
}

func handleHTTP(conn net.Conn) {
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	remote := conn.RemoteAddr().String()

	// Read request (up to 8KB header)
	buf := make([]byte, 8192)
	n, err := conn.Read(buf)
	if err != nil {
		if err != io.EOF {
			log.Printf("Read error from %s: %v", remote, err)
		}
		return
	}

	req := string(buf[:n])
	lines := strings.SplitN(req, "\r\n", 2)
	if len(lines) == 0 {
		return
	}

	// Parse request line: "GET /path HTTP/1.1"
	parts := strings.Fields(lines[0])
	method := "?"
	path := "/"
	if len(parts) >= 2 {
		method = parts[0]
		path = parts[1]
	}

	requestCount++
	log.Printf("[%d] %s %s from %s", requestCount, method, path, remote)

	body := fmt.Sprintf(`<!DOCTYPE html>
<html>
<head><title>Go HTTP Server with VPP</title></head>
<body>
    <h1>Hello from Go + VPP!</h1>
    <p>Request #%d</p>
    <p>Method: %s</p>
    <p>Path: %s</p>
    <p>Client: %s</p>
    <p>Time: %s</p>
    <hr>
    <p><i>Served inline (no goroutines) through VPP session layer</i></p>
</body>
</html>
`, requestCount, method, path, remote, time.Now().Format(time.RFC3339))

	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)

	_, err = conn.Write([]byte(resp))
	if err != nil {
		log.Printf("Write error to %s: %v", remote, err)
	}
}
