// Package exectest holds the device side of the workload exec protocol for
// tests: Serve runs a script on an exec stream, and the frame helpers write
// the device's replies.
package exectest

import (
	"encoding/json"
	"io"

	"github.com/qdynamicsco/admrl-cli/internal/execproto"
)

// Serve returns a stream handler for the device side of a workload exec
// stream: it reads the START frame, then runs script on the stream.
func Serve(script func(c execproto.StartRequest, rw io.ReadWriter)) func(io.ReadWriter) {
	return func(rw io.ReadWriter) {
		f, err := execproto.Read(rw)
		if err != nil || f.Type != execproto.TypeStart {
			return
		}
		var st execproto.StartRequest
		if json.Unmarshal(f.Payload, &st) != nil {
			return
		}
		script(st, rw)
	}
}

func Started(rw io.Writer, tty bool) {
	b, _ := json.Marshal(execproto.Started{V: 1, Container: "default-workload", Shell: "/bin/ash", TTY: tty})
	_ = execproto.Write(rw, execproto.TypeStarted, b)
}

func Exit(rw io.Writer, code, sig int) {
	b, _ := json.Marshal(execproto.Exit{Code: code, Signal: sig})
	_ = execproto.Write(rw, execproto.TypeExit, b)
}

func ErrFrame(rw io.Writer, code, msg string) {
	b, _ := json.Marshal(execproto.Error{Code: code, Message: msg})
	_ = execproto.Write(rw, execproto.TypeError, b)
}
