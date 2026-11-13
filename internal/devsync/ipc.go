package devsync

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/execclient"
)

// ErrNoDaemon means nothing listens on the session socket.
var ErrNoDaemon = errors.New("no developer-session daemon is running")

// ReplyError is a failure reported by the daemon; Exit is the exit status the
// command should use.
type ReplyError struct {
	Msg  string
	Exit int
}

func (e *ReplyError) Error() string { return e.Msg }

func dialDaemon(sock string) (net.Conn, error) {
	c, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return nil, ErrNoDaemon
	}
	return c, nil
}

// readReplies reads reply lines until the Done reply, passing events on.
func readReplies(br *bufio.Reader, onEvent func(Event)) (Reply, error) {
	for {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return Reply{}, io.ErrUnexpectedEOF
		}
		var r Reply
		if err := json.Unmarshal(line, &r); err != nil {
			return Reply{}, err
		}
		if r.Event != nil && onEvent != nil {
			onEvent(*r.Event)
		}
		if r.Done {
			if r.Err != "" {
				return r, &ReplyError{Msg: r.Err, Exit: r.Exit}
			}
			return r, nil
		}
	}
}

// Ask sends one request to the daemon and returns its final reply. Events
// that arrive first are passed to onEvent. ctx ends the wait.
func Ask(ctx context.Context, sock string, req Request, onEvent func(Event)) (Reply, error) {
	c, err := dialDaemon(sock)
	if err != nil {
		return Reply{}, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return Reply{}, err
	}
	r, err := readReplies(bufio.NewReader(c), onEvent)
	if err != nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	return r, err
}

// AskRun asks the daemon to flush pending changes and start a command; the
// connection then carries the exec frames, handled by execclient with p.
func AskRun(ctx context.Context, sock string, req Request, onEvent func(Event), p execclient.Params) (execclient.Result, error) {
	c, err := dialDaemon(sock)
	if err != nil {
		return execclient.Result{}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	req.Op = "run"
	if err := json.NewEncoder(c).Encode(req); err != nil {
		_ = c.Close()
		return execclient.Result{}, err
	}
	br := bufio.NewReader(c)
	if _, err := readReplies(br, onEvent); err != nil {
		_ = c.Close()
		return execclient.Result{}, err
	}
	p.Begin = func(io.Writer) error { return nil }
	return execclient.Run(ctx, &rwc{Reader: br, Conn: c}, p)
}

// Watch streams the daemon's events to onEvent until ctx ends or the daemon
// goes away.
func Watch(ctx context.Context, sock string, onEvent func(Event)) error {
	c, err := dialDaemon(sock)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if err := json.NewEncoder(c).Encode(Request{Op: "watch"}); err != nil {
		return err
	}
	_, err = readReplies(bufio.NewReader(c), onEvent)
	if ctx.Err() != nil {
		return nil
	}
	return err
}
