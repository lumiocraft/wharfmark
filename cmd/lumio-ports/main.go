// Command lumio-ports shows what is using a port on Windows, explains ports
// that Windows reserved, and frees ports by ending the program that holds them.
package main

import (
	"fmt"
	"os"

	"github.com/botyoiu852/lumio-ports/internal/portscan"
)

var version = "dev"

func main() {
	o, err := portscan.ParseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "lumio-ports:", err)
		fmt.Fprint(os.Stderr, portscan.Usage)
		os.Exit(2)
	}
	switch {
	case o.Help:
		fmt.Print(portscan.Usage)
		return
	case o.Version:
		fmt.Println("lumio-ports", version)
		return
	}
	os.Exit(platformMain(o))
}
