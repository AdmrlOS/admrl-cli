package boardsdk

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/qdynamicsco/admrl-core/api/updates"
)

// Check is one rule of a validation report.
type Check struct {
	Rule    string `json:"rule"`
	Status  string `json:"status"` // pass | fail | warn
	Message string `json:"message"`
	Node    string `json:"node,omitempty"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
}

// Report is the SDK validator's report (the dashboard's V1..V11
// ValidationReport).
type Report struct {
	CompiledAt    string            `json:"compiled_at"`
	Compiler      string            `json:"compiler"`
	Checks        []Check           `json:"checks"`
	Drivers       []json.RawMessage `json:"drivers"`
	DTBSizeBytes  int64             `json:"dtb_size_bytes"`
	HeadroomBytes int64             `json:"headroom_bytes"`
	MaxDTBBytes   int64             `json:"max_dtb_bytes"`
}

// Headroom is the free space board_finalize.py leaves in a DTB (dtc -p 65536).
const Headroom = 64 << 10

// FailReport is a report from compiler with one failing check, for failures
// that happen before (or instead of) the SDK validator.
func FailReport(compiler, rule, message string) json.RawMessage {
	r := Report{
		CompiledAt: time.Now().UTC().Format(time.RFC3339), Compiler: compiler,
		Checks:  []Check{{Rule: rule, Status: "fail", Message: message}},
		Drivers: []json.RawMessage{}, HeadroomBytes: Headroom, MaxDTBBytes: updates.MaxBoardDTBSize,
	}
	b, _ := json.Marshal(r) // #nosec G104 -- a struct of strings and ints always marshals
	return b
}

// ReportFails reports whether a validator report holds a failing check. An
// unreadable or empty report counts as failing: the caller never signs on it.
func ReportFails(raw json.RawMessage) bool {
	var r struct {
		Checks []struct {
			Status string `json:"status"`
		} `json:"checks"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := d.Decode(&r); err != nil || len(r.Checks) == 0 {
		return true
	}
	for _, c := range r.Checks {
		if c.Status != "pass" && c.Status != "warn" {
			return true
		}
	}
	return false
}

// LookPython is the interpreter the SDK scripts run with: $BOARD_PYTHON,
// else python3 on PATH, as an absolute path.
func LookPython() (string, error) {
	p := os.Getenv("BOARD_PYTHON")
	if p == "" {
		var err error
		if p, err = exec.LookPath("python3"); err != nil {
			return "", errors.New("python3 not found")
		}
	}
	return filepath.Abs(p)
}
