package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"
)

// Minimal HTTP client — no goroutines.
// Uses raw TCP instead of net/http to avoid goroutine creation,
// which crashes when VPP's clib_mem_init has corrupted Go's runtime.stackpool.

func main() {
	addr := "127.0.0.1:8080"
	path := "/"

	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	if len(os.Args) > 2 {
		path = os.Args[2]
	}

	log.Printf("PID: %d", os.Getpid())
	log.Printf("GET http://%s%s", addr, path)

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		log.Fatal("Failed to connect: ", err)
	}
	defer conn.Close()

	// Send HTTP request
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, addr)
	_, err = conn.Write([]byte(req))
	if err != nil {
		log.Fatal("Write error: ", err)
	}

	// Read response
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var resp []byte
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			resp = append(resp, buf[:n]...)
		}
		if err != nil {
			if err != io.EOF {
				log.Printf("Read error: %v", err)
			}
			break
		}
	}

	if len(resp) == 0 {
		fmt.Println("FAIL: empty response")
		os.Exit(1)
	}

	fmt.Println(string(resp))

	// Check for 200 OK
	if len(resp) > 12 && string(resp[:15]) == "HTTP/1.1 200 OK" {
		fmt.Println("PASS: got 200 OK")
	} else {
		fmt.Println("FAIL: unexpected response")
		os.Exit(1)
	}
}
