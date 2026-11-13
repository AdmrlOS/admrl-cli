package cli

import (
	"context"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/qdynamicsco/admrl-cli/internal/devsync"
	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
)

// cpDest is <device>:<volume>[/<path>]; the volume name excludes slashes and
// backslashes so a Windows path like C:\x never parses as a destination.
var cpDest = regexp.MustCompile(`^([^:/\\\s]+):([A-Za-z0-9._-]+)(/.*)?$`)

// cpCmd implements `admrl cp`: upload local files and directories into a
// configured volume of a device over a workload-files session. Files go into
// <path> as with cp into a directory; nothing already on the volume is
// deleted.
func (e *Env) cpCmd(ctx context.Context, f *devFlags, maxSize int64, pos []string) error {
	if f.relay && f.direct {
		return usageErr("--relay and --direct are mutually exclusive")
	}
	m := cpDest.FindStringSubmatch(pos[len(pos)-1])
	if m == nil {
		return usageErr("the last argument must be <device>:<volume>[/<path>] (download is not supported yet)")
	}
	device, volume, sub := m[1], m[2], strings.Trim(m[3], "/")
	for _, el := range strings.Split(sub, "/") {
		if el == ".." {
			return usageErr("%q: .. is not allowed in the destination path", sub)
		}
	}
	sub = path.Clean("/" + sub)[1:]
	locals := pos[:len(pos)-1]
	for _, l := range locals {
		if _, err := os.Stat(l); err != nil {
			return err
		}
	}
	out := e.newDevOut(f)
	tree, err := devsync.BuildUploadTree(locals, sub, devsync.WalkOptions{MaxFileSize: maxSize,
		Warn: func(s string) { out.event(devsync.Event{Event: "warning", Message: s}) }})
	if err != nil {
		return err
	}
	if len(tree.Entries) == 0 {
		return fmt.Errorf("nothing to upload")
	}
	t := e.newDevTransport(ctx, f, device, "files")
	if err := t.open(ctx); err != nil {
		return err
	}
	defer t.close()
	mount := "volume:" + volume
	c := devsync.NewClient(devsync.Config{
		Dial: t.dial, Events: out.event,
		Hello: wire.Hello{Session: t.sessionID(), Mode: wire.ModeFiles, UserHint: currentUser(), Mounts: []wire.HelloMount{{Dest: mount}}},
	})
	defer c.Close()
	if _, err := c.Connect(ctx); err != nil {
		return devExit(err)
	}
	res, err := c.Sync(ctx, mount, tree, "")
	if err != nil {
		return devExit(err)
	}
	_, _ = c.End(ctx, false)
	for _, oe := range res.Errors {
		fmt.Fprintf(e.stderr, e.name()+": %s: %s %s\n", oe.Path, oe.Code, oe.Msg)
	}
	if f.json {
		out.event(devsync.Event{Event: "cp", Mount: mount, Files: res.Files, Bytes: res.Bytes, Need: len(res.Errors)})
	} else {
		fmt.Fprintf(e.stderr, "uploaded %d file(s), %d byte(s) to %s:%s\n", res.Files, res.Bytes, device, volume)
	}
	if len(res.Errors) > 0 {
		return errSilent{code: 1}
	}
	return nil
}
