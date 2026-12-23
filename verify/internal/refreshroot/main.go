// Command refreshroot rewrites trusted_root.json from the Sigstore
// public-good TUF repository. Maintainers run it from verify/:
//
//	go run ./internal/refreshroot
//
// It uses the network; lacrel-verify itself never does.
package main

import (
	"fmt"
	"os"

	"github.com/sigstore/sigstore-go/pkg/tuf"
)

func main() {
	c, err := tuf.DefaultClient()
	if err != nil {
		fmt.Fprintln(os.Stderr, "refreshroot:", err)
		os.Exit(1)
	}
	data, err := c.GetTarget("trusted_root.json")
	if err != nil {
		fmt.Fprintln(os.Stderr, "refreshroot:", err)
		os.Exit(1)
	}
	if err := os.WriteFile("trusted_root.json", data, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "refreshroot:", err)
		os.Exit(1)
	}
	fmt.Printf("wrote trusted_root.json (%d bytes)\n", len(data))
}
