package cli

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/spf13/cobra"
)

// completeTimeout bounds one dynamic completion; tests shorten it.
var completeTimeout = 2 * time.Second

func (e *Env) completionCmd() *cobra.Command {
	shell := func(name, short, long string, gen func(*cobra.Command, io.Writer) error) *cobra.Command {
		return &cobra.Command{
			Use: name, Short: short, Long: long, Example: "  admrl completion " + name,
			Annotations: map[string]string{annNoStore: "1"},
			Args:        posArgs(0, 0),
			RunE: func(cmd *cobra.Command, _ []string) error {
				return gen(cmd.Root(), e.stdout)
			},
		}
	}
	bash := shell("bash", "generate the bash completion script", lines(
		"Needs the bash-completion package. Load it for the current session with:",
		"",
		"  source <(admrl completion bash)",
		"",
		"Install it once:",
		"",
		"  Linux:  admrl completion bash > /etc/bash_completion.d/admrl",
		"  macOS:  admrl completion bash > $(brew --prefix)/etc/bash_completion.d/admrl"),
		func(r *cobra.Command, w io.Writer) error { return r.GenBashCompletionV2(w, true) })
	zsh := shell("zsh", "generate the zsh completion script", lines(
		"Load it for the current session with:",
		"",
		"  source <(admrl completion zsh)",
		"",
		"Install it once, in a directory on your fpath (then start a new shell):",
		"",
		"  admrl completion zsh > \"${fpath[1]}/_admrl\"",
		"",
		"If completion is not enabled in your shell yet, run this once first:",
		"",
		"  echo \"autoload -U compinit; compinit\" >> ~/.zshrc",
		"",
		"zsh treats an unquoted ? as a glob: type admrl get '?' to ask for help."),
		func(r *cobra.Command, w io.Writer) error { return r.GenZshCompletion(w) })
	fish := shell("fish", "generate the fish completion script", lines(
		"Load it for the current session with:",
		"",
		"  admrl completion fish | source",
		"",
		"Install it once:",
		"",
		"  admrl completion fish > ~/.config/fish/completions/admrl.fish"),
		func(r *cobra.Command, w io.Writer) error { return r.GenFishCompletion(w, true) })
	ps := shell("powershell", "generate the PowerShell completion script", lines(
		"Load it for the current session with:",
		"",
		"  admrl completion powershell | Out-String | Invoke-Expression",
		"",
		"Install it once by adding that line to your PowerShell profile ($PROFILE)."),
		func(r *cobra.Command, w io.Writer) error { return r.GenPowerShellCompletionWithDesc(w) })
	return group("completion", "generate shell completion scripts",
		"Completes commands, flags, flag values and, when you are signed in, device, fleet,\n"+
			"configuration and rollout names. Completion never starts a sign-in and never caches anything.",
		lines("  source <(admrl completion bash)", "  source <(admrl completion zsh)", "  admrl completion fish | source"),
		bash, zsh, fish, ps)
}

// quiet returns a copy of the env that can only use the stored login: no
// prompts, no output.
func (e *Env) quiet(ctx context.Context) *Env {
	q := *e
	q.noLogin = true
	q.stdin, q.stdout, q.stderr = nil, io.Discard, io.Discard
	q.ctx = ctx
	return &q
}

// names lists the names (with ids as the description) of plural that start
// with prefix. Any failure yields no candidates.
func (e *Env) names(cmd *cobra.Command, plural, prefix string) []cobra.Completion {
	ctx, cancel := context.WithTimeout(context.Background(), completeTimeout)
	defer cancel()
	q := e.quiet(ctx)
	if q.needStore() != nil {
		return nil
	}
	df := docFlags{noLogin: true}
	for flag, dst := range map[string]*string{"api": &df.api, "org": &df.org} {
		if f := cmd.Flags().Lookup(flag); f != nil {
			*dst = f.Value.String()
		}
	}
	c, err := q.docClient(&df)
	if err != nil {
		return nil
	}
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: "/v1/" + plural, Query: url.Values{"limit": {"100"}, "search": {prefix}}})
	if err != nil {
		return nil
	}
	items, _, err := listItems(resp.Body)
	if err != nil {
		return nil
	}
	var out []cobra.Completion
	for _, it := range items {
		if n := str(it, "name"); n != "" && strings.HasPrefix(n, prefix) {
			out = append(out, cobra.CompletionWithDesc(n, str(it, "id")))
		}
	}
	return out
}

// completeArgs completes the first argument with resource names.
func (e *Env) completeArgs(plural string) cobra.CompletionFunc {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
		if len(args) > 0 || plural == "organisations" {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return e.names(cmd, plural, toComplete), cobra.ShellCompDirectiveNoFileComp
	}
}

// completeNamesFlag completes a flag whose value is a resource name.
func (e *Env) completeNamesFlag(plural string) cobra.CompletionFunc {
	return func(cmd *cobra.Command, _ []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
		return e.names(cmd, plural, toComplete), cobra.ShellCompDirectiveNoFileComp
	}
}

// completeDeviceThen completes a device name, then fixed words.
func (e *Env) completeDeviceThen(words ...string) cobra.CompletionFunc {
	devices := e.completeArgs("devices")
	return func(cmd *cobra.Command, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
		if len(args) == 1 {
			return words, cobra.ShellCompDirectiveNoFileComp
		}
		return devices(cmd, args, toComplete)
	}
}
