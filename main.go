package main

import (
	"github.com/blechschmidt/cloop/cmd"
	// Before bubbletea's init can query the terminal and wait five seconds
	// for an answer that, under a script's pty, never comes.
	_ "github.com/blechschmidt/cloop/internal/termquery"
)

func main() { cmd.Main() }
