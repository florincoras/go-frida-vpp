package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	addr := "127.0.0.1:8080"
	msg := "hello from go-frida-vpp"

	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	if len(os.Args) > 2 {
		msg = strings.Join(os.Args[2:], " ")
	}

	log.Printf("PID: %d", os.Getpid())
	log.Printf("Connecting to %s", addr)

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		log.Fatal("Failed to connect: ", err)
	}
	defer conn.Close()

	log.Printf("Connected (local %s -> remote %s)", conn.LocalAddr(), conn.RemoteAddr())

	// Send
	_, err = conn.Write([]byte(msg))
	if err != nil {
		log.Fatal("Write error: ", err)
	}
	log.Printf("Sent: %s", msg)

	// Read echo
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		log.Fatal("Read error: ", err)
	}

	echo := string(buf[:n])
	log.Printf("Received: %s", echo)

	if echo == msg {
		fmt.Println("PASS: echo matches")
	} else {
		fmt.Println("FAIL: echo mismatch")
		os.Exit(1)
	}
}
