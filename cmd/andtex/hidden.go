package main

import (
	"bufio"
	"os"
	"strings"
)

// readHiddenLine reads one line for the API-key prompt. It does not echo the
// value back in program output (the terminal itself may echo locally).
func readHiddenLine() (string, error) {
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}
