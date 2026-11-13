package gitignore

import (
	"bufio"
	"os"
	"strings"
)

// ReadFile parses the ignore file at path into patterns whose domain is the
// directory path elements it sits in (domain, root-relative). A missing file
// yields no patterns. This replaces go-git's billy based reader.
func ReadFile(path string, domain []string) ([]Pattern, error) {
	f, err := os.Open(path) // #nosec G304 -- path chosen by the caller within the synced tree
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var ps []Pattern
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		s := sc.Text()
		if !strings.HasPrefix(s, "#") && len(strings.TrimSpace(s)) > 0 {
			ps = append(ps, ParsePattern(s, domain))
		}
	}
	return ps, sc.Err()
}
