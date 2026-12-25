// A Go program for rda's tests: tags, a method's receiver, a stack check,
// atomics on arm64 (GOARM64 v8.0: LSE when the CPU has it, else a loop),
// durations. Built with Go 1.27 by
//
//	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o goclient goclient.go
//
// The binary holds Go's runtime, under Go's license: go-LICENSE.
package main

import (
	"os"
	"sync"
	"time"
)

type Hello struct {
	ID      string `json:"id"`
	Session uint64 `json:"user,omitempty"`
	Path    string `json:"work_dir" xml:"path"`
	Plain   int
}

type Client struct {
	mu    sync.RWMutex
	hello Hello
	sleep time.Duration
	last  time.Time
}

var sink any

//go:noinline
func (c *Client) Sleep(n int) {
	c.mu.RLock()
	d := c.sleep
	c.mu.RUnlock()
	time.Sleep(time.Second*time.Duration(n) + d)
}

//go:noinline
func (c *Client) Deadline() time.Time {
	return c.last.Add(20 * time.Minute)
}

func main() {
	c := &Client{hello: Hello{ID: os.Args[0]}, sleep: 3 * time.Second, last: time.Now()}
	sink = c.hello
	println(c.Deadline().Unix())
	c.Sleep(len(os.Args))
}
