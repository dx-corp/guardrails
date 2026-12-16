//go:build !linux

// The snapshot boundary requires Linux openat2. Do not fall back to a
// path-based implementation on platforms without those resolution guarantees.
package main

import "log"

func main() {
	log.Fatal("room-semgrep requires Linux with openat2")
}
