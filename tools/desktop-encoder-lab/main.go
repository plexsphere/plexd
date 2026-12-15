// Command desktop-encoder-lab measures video and tile encoders for a
// desktop stream on the operating system it runs on, and turns the results
// of all operating systems into the tables of the decision page.
//
//	lab targets -out <file>
//	lab encode  -out <file> [-simd-binary <path>]
//	lab browse  -out <file> -captures <dir>
//	lab report  -results <dir> -page <file> [-check]
//
// Every subcommand writes one line per finished run to stderr.
package main

import (
	"fmt"
	"io"
	"os"
)

// command runs one subcommand with its arguments and returns the exit code.
type command func(args []string, stdout, stderr io.Writer) int

// commands maps a subcommand to its implementation; each subcommand's file
// adds itself from init. encode-one is the child encode starts per run.
var commands = map[string]command{}

// subcommands are the names a user runs, in the order usage prints them.
var subcommands = []string{"targets", "encode", "browse", "report"}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		if cmd, ok := commands[args[0]]; ok {
			return cmd(args[1:], stdout, stderr)
		}
	}
	fmt.Fprintln(stderr, "usage: lab <subcommand> [flags]")
	fmt.Fprintln(stderr, "subcommands:")
	for _, name := range subcommands {
		fmt.Fprintln(stderr, "  "+name)
	}
	return 2
}
