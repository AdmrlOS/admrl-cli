package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"github.com/spf13/cobra"
)

// Microcontroller WASM modules of the current organisation. A module is a
// WASM program compiled ahead of time for one board;
// the API reads its target from the module itself and
// renders it, signed, to the organisation's microcontrollers whose
// configuration's image equals its source ref.

const mcuModulesPath = "/v1/mcu/modules"

// mcuMaxModuleBytes is the API's limit (mcu.MaxModuleBytes there).
const mcuMaxModuleBytes = 4 << 20

// mcuUploadTimeout bounds one upload: up to 4 MiB on a slow uplink.
const mcuUploadTimeout = 2 * time.Minute

type mcuModule struct {
	OrganisationID string `json:"organisationId"`
	SHA256         string `json:"sha256"`
	Size           int64  `json:"size"`
	AOTTarget      string `json:"aotTarget"`
	SourceRef      string `json:"sourceRef"`
	CreatedAt      string `json:"createdAt"`
}

type mcuFlags struct {
	df   docFlags
	json bool
	ref  string
}

func (f *mcuFlags) bind(c *cobra.Command) {
	f.df.bind(c.Flags(), flagsDoc)
	c.Flags().BoolVar(&f.json, "json", false, "print JSON")
}

func (e *Env) mcuGroup() *cobra.Command {
	var uf, lf mcuFlags
	upload := &cobra.Command{
		Use:   "upload FILE.aot --ref SOURCE_REF [--json]",
		Short: "upload a compiled WASM module for the organisation's microcontrollers",
		Long: lines("Uploads a WASM module compiled ahead of time for one board (at most 4 MiB). The API reads the",
			"board target from the compiled module and refuses a module without one. A configuration of the",
			"organisation whose image is SOURCE_REF then runs this build on its microcontrollers of that target.",
			"Uploading again for the same source ref and target replaces the build. Needs permission to edit",
			"configurations."),
		Example: lines("  admrl mcu upload build/door.s3.aot --ref door-controller",
			"  admrl mcu upload build/door.c3.aot --ref door-controller --json"),
		Args: posArgs(1, 1, "file"),
		RunE: func(cmd *cobra.Command, a []string) error { return e.mcuUpload(cmd.Context(), &uf, a[0]) },
	}
	uf.bind(upload)
	upload.Flags().StringVar(&uf.ref, "ref", "", "the configuration image this module is the build of (`SOURCE_REF`, required)")

	list := &cobra.Command{
		Use:   "list [--json]",
		Short: "list the organisation's uploaded WASM modules",
		Long:  "One row per module, newest first: its source ref, board target, sha256, size and upload time.",
		Example: lines("  admrl mcu list",
			"  admrl mcu list --json"),
		Args: posArgs(0, 0),
		RunE: func(cmd *cobra.Command, _ []string) error { return e.mcuList(cmd.Context(), &lf) },
	}
	lf.bind(list)

	g := group("mcu", "compiled WASM modules for microcontrollers (upload, list)", "",
		lines("  admrl mcu upload build/door.s3.aot --ref door-controller", "  admrl mcu list"),
		upload, list)
	// Not in help or completion until microcontroller delivery is released: the API answers 404 while its
	// MCU_MODULES_ENABLED is off (production today). The command itself works where the API has it on.
	g.Hidden = true
	return g
}

// mcuModuleFile reads a module after the checks the API would refuse it for
// anyway, so a wrong file fails before anything is sent.
func mcuModuleFile(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", inert(path), err)
	}
	switch {
	case !st.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", inert(path))
	case st.Size() == 0:
		return nil, fmt.Errorf("%s is empty", inert(path))
	case st.Size() > mcuMaxModuleBytes:
		return nil, fmt.Errorf("%s is %d bytes; a module is at most %d bytes (4 MiB)", inert(path), st.Size(), mcuMaxModuleBytes)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- the file the user named
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", inert(path), err)
	}
	if len(b) > mcuMaxModuleBytes {
		return nil, fmt.Errorf("%s is %d bytes; a module is at most %d bytes (4 MiB)", inert(path), len(b), mcuMaxModuleBytes)
	}
	return b, nil
}

func (e *Env) mcuUpload(ctx context.Context, f *mcuFlags, path string) error {
	ref := strings.TrimSpace(f.ref)
	if ref == "" {
		return usageErr("--ref SOURCE_REF is required: the configuration image this module is the build of")
	}
	body, err := mcuModuleFile(path)
	if err != nil {
		return err
	}
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	if err := mw.WriteField("sourceRef", ref); err != nil {
		return err
	}
	fw, err := mw.CreateFormFile("file", filepath.Base(path))
	if err != nil {
		return err
	}
	if _, err := fw.Write(body); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}
	c, err := e.docClient(&f.df)
	if err != nil {
		return err
	}
	what := "upload " + filepath.Base(path)
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: mcuModulesPath, Body: form.Bytes(), ContentType: mw.FormDataContentType(), Timeout: mcuUploadTimeout})
	if err != nil {
		return mcuAPIError(err, what)
	}
	raw := json.RawMessage(api.Unwrap(resp.Body))
	if f.json {
		return printRawJSON(e, raw)
	}
	var m mcuModule
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("unexpected answer: %w", err)
	}
	fmt.Fprintf(e.stdout, "Uploaded %s\n", inert(filepath.Base(path)))
	writeRow(e.stdout, "sha256", m.SHA256)
	writeRow(e.stdout, "size", strconv.FormatInt(m.Size, 10))
	writeRow(e.stdout, "target", m.AOTTarget)
	writeRow(e.stdout, "sourceRef", m.SourceRef)
	return nil
}

func (e *Env) mcuList(ctx context.Context, f *mcuFlags) error {
	c, err := e.docClient(&f.df)
	if err != nil {
		return err
	}
	var raw json.RawMessage
	if err := ctlDo(ctx, c, http.MethodGet, mcuModulesPath, nil, nil, &raw); err != nil {
		return mcuAPIError(err, "list modules")
	}
	if f.json {
		return printRawJSON(e, raw)
	}
	var mods []mcuModule
	if err := json.Unmarshal(raw, &mods); err != nil {
		return fmt.Errorf("unexpected answer: %w", err)
	}
	if len(mods) == 0 {
		fmt.Fprintf(e.stdout, "No modules. Upload one with '%s mcu upload FILE.aot --ref SOURCE_REF'.\n", e.name())
		return nil
	}
	t := [][]string{{"SOURCE REF", "TARGET", "SHA256", "SIZE", "UPLOADED"}}
	for _, m := range mods {
		sha := m.SHA256
		if len(sha) > 12 {
			sha = sha[:12]
		}
		t = append(t, dashed(inertAll([]string{m.SourceRef, m.AOTTarget, sha, strconv.FormatInt(m.Size, 10), m.CreatedAt})))
	}
	return ui.Table(e.stdout, 2, t, nil)
}

// mcuAPIError words the answers specific to modules and leaves the rest to
// the shared mapping (the API's 400 names what is wrong with the module).
func mcuAPIError(err error, what string) error {
	var ae *api.Error
	if errors.As(err, &ae) {
		switch ae.Status {
		case http.StatusRequestEntityTooLarge:
			return fmt.Errorf("%s: the module is larger than the API accepts (4 MiB)", what)
		case http.StatusServiceUnavailable:
			return fmt.Errorf("%s: module storage is not available on this platform: %w", what, ae)
		}
	}
	return docAPIError(err, what)
}
