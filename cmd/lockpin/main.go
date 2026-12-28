// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
)

const version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: lockpin <command> [flags]\n")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Printf("lockpin %s\n", version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(2)
	}
}
