package cli

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/documents"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/spf13/cobra"
)

// dumpSections is the backend's fixed section list, in dump order.
var dumpSections = []string{"document", "specifications", "systemServices", "usb", "volumes",
	"images", "services", "diagnose", "probe", "memtest", "bootReasons", "configurationHistory", "updateState",
	"versionInfo", "edgewire", "progress"}

type dumpFlags struct {
	sections    stringList
	file        string
	live, probe bool
}

// query builds the dump request's query string.
func (f *dumpFlags) query() url.Values {
	q := url.Values{}
	if len(f.sections) > 0 {
		q.Set("sections", strings.Join(f.sections, ","))
	}
	for k, on := range map[string]bool{"live": f.live, "probe": f.probe || slices.Contains(f.sections, "probe")} {
		if on {
			q.Set(k, "1")
		}
	}
	return q
}

func (e *Env) dumpCmd() *cobra.Command {
	var df docFlags
	var f dumpFlags
	return e.deviceVerb("dump", "dump everything the platform knows about a resource", "dump a device's full state as one document",
		lines("Collects the device document, specifications, services, ports, USB, volumes, images, diagnosis,",
			"memtest, boot reasons, configuration history, update state, EdgeWire and progress into one",
			"YAML or JSON document for support and offline analysis. Secrets are shown as hmac: fingerprints",
			"and platform internals as sealed: values; neither is readable.",
			"",
			"Prints a summary to stderr when sections are unavailable. Exits 0 when the document section",
			"was collected, 1 otherwise. Sections: "+strings.Join(dumpSections, ", ")+"."),
		lines("  admrl dump device edge-1 -f edge-1.yaml", "  admrl dump device edge-1 --section document --section usb -o json",
			"  admrl dump device edge-1 --live --probe"),
		posArgs(1, 1, "id|name"), "device <id|name> [--section s] [--live] [--probe] [-o yaml|json] [-f file]",
		func(c *cobra.Command) {
			df.bind(c.Flags(), flagsDoc)
			c.Flags().StringVarP(&df.output, "output", "o", "", "output: yaml|json (default yaml)")
			c.Flags().StringVarP(&f.file, "file", "f", "", "write to `file` (mode 0600) instead of stdout")
			c.Flags().Var(&f.sections, "section", "only this section (see above); repeatable")
			c.Flags().BoolVar(&f.live, "live", false, "ask the device now for sections that support it")
			c.Flags().BoolVar(&f.probe, "probe", false, "also run the diagnostics probe (adds up to 60s)")
			enum(c, "output", "yaml", "json")
			enum(c, "section", dumpSections...)
		},
		func(cmd *cobra.Command, a []string) error {
			q := f.query()
			if e.cfg.DumpQuery != nil {
				e.cfg.DumpQuery(cmd, q)
			}
			return e.dump(cmd.Context(), &df, &f, q, a[0])
		},
		e.completeArgs("devices"))
}

func (e *Env) dump(ctx context.Context, df *docFlags, f *dumpFlags, q url.Values, dev string) error {
	switch df.output {
	case "", "yaml", "json":
	default:
		return usageErr("unknown output format %q (want yaml or json)", df.output)
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", dev)
	if err != nil {
		return err
	}
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: "/v1/devices/" + url.PathEscape(id) + "/dump",
		Query: q, Timeout: 90 * time.Second})
	if err != nil {
		return docAPIError(err, "dump device "+dev)
	}
	m, err := documents.DecodeJSON(api.Unwrap(resp.Body))
	if err != nil {
		return fmt.Errorf("decode dump: %w", err)
	}
	if f.file == "" {
		err = e.printValue(m, df.output)
	} else {
		err = e.dumpToFile(m, df.output, f.file)
	}
	if err != nil {
		return err
	}
	return e.dumpStatus(m, len(f.sections) == 0 || slices.Contains(f.sections, "document"))
}

// dumpToFile renders v like printValue but into path (0600, created or truncated).
func (e *Env) dumpToFile(v any, format, path string) error {
	var buf bytes.Buffer
	saved := e.stdout
	e.stdout = &buf
	err := e.printValue(v, format)
	e.stdout = saved
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	fmt.Fprintln(e.stderr, "wrote "+path)
	return nil
}

// dumpStatus prints the unavailable-sections summary and maps it to the exit code.
func (e *Env) dumpStatus(m map[string]any, wantDoc bool) error {
	secs, _ := m["sections"].(map[string]any)
	var bad []string
	docOK := false
	for name, v := range secs {
		s, _ := v.(map[string]any)
		if msg := str(s, "error"); msg != "" {
			bad = append(bad, name+" ("+msg+")")
		} else if name == "document" {
			docOK = true
		}
	}
	if len(bad) > 0 {
		order := map[string]int{}
		if md, ok := m["metadata"].(map[string]any); ok {
			if l, ok := md["sections"].([]any); ok {
				for i, n := range l {
					order[fmt.Sprint(n)] = i
				}
			}
		}
		sort.Slice(bad, func(i, j int) bool {
			a, b := strings.Fields(bad[i])[0], strings.Fields(bad[j])[0]
			if order[a] != order[b] {
				return order[a] < order[b]
			}
			return a < b
		})
		fmt.Fprintf(e.stderr, e.name()+": %d of %d sections unavailable: %s\n", len(bad), len(secs), strings.Join(bad, ", "))
	}
	if wantDoc && !docOK {
		return errSilent{code: exitError}
	}
	return nil
}
