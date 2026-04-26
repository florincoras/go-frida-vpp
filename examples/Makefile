# Makefile for Go example applications

.PHONY: all clean

all: tcp-server tcp-client http-server http-client

tcp-server:
	go build -o tcp-server tcp-server.go

tcp-client:
	go build -o tcp-client tcp-client.go

http-server:
	go build -o http-server http-server.go

http-client:
	go build -o http-client http-client.go

clean:
	rm -f tcp-server tcp-client http-server http-client
