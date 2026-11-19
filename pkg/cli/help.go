package cli

import (
	"fmt"
	"strings"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"github.com/spf13/cobra"
)

const rootLong = `admrl - Admiral command-line tool

Manage Admiral devices, fleets, configurations and rollouts, and reach devices with a
workload shell, exec, file copy and port forwarding.

Signed out, expired or revoked? Commands that need the login start the sign-in themselves
(prompt on stderr, browser opened, then they carry on) when a terminal is available; without
one they fail and tell you to run 'admrl login'.`

// rootExamples are the examples of the root help.
func (e *Env) rootExamples() string {
	return lines(
		"  admrl login",
		"  admrl get devices -l site=lab -o wide",
		"  admrl diagnose device edge-1",
		"  admrl shell edge-1",
		"  admrl exec edge-1 -it -- sh                 -i keep stdin open, -t allocate a terminal",
		"  tar c . | admrl exec edge-1 -i -- tar x -C /data",
		"  admrl rollout create -f fleet.yaml --watch")
}

// rootFooter is printed after the examples of the root help only.
func rootFooter() string {
	return `Environment:
  ADMRL_API              API URL (default ` + api.DefaultBaseURL + `)
  ADMRL_CONFIG_DIR       where the login is stored
  ADMRL_LAN_DIR          where offline (rescue LAN) credentials are stored (default <config dir>/lan)
  ADMRL_ORG              organisation for document commands
  EDITOR, VISUAL         editor for admrl edit
  NO_COLOR               disable colour (--color always overrides it)
  ADMRL_DEBUG=1          verbose transport logging (same as -v) and raw error details
  ADMRL_NO_AUTO_LOGIN=1  never start a sign-in inline (also --no-login); errors instead
  ADMRL_ONBOARD_TOKEN    one-time onboard token for admrl onboard (ADMRL_API_URL: its API)

Exit codes:
  0 ok, 1 error, 2 usage, 3 conflict, 130 interrupted.
  shell, exec, dev run: the command's own code, 128+N when killed by signal N, 127 when the
  container has no shell, 125 for any other failure of the session itself.
  dev: 3 device busy, 4 session expired.

Getting help:
  admrl <command> --help, admrl help <command> [<subcommand>] and -h work everywhere.
  A trailing ? lists what can come next: admrl get ?  (zsh treats an unquoted ? as a glob:
  quote it, admrl get '?'). Press Tab for completion: admrl completion --help.`
}

// helpFunc prints the help of cmd: Usage, Commands or Subcommands, Flags,
// Global flags and Examples.
func (e *Env) helpFunc(cmd *cobra.Command, _ []string) {
	w := cmd.OutOrStdout()
	st := ui.For(w, e.color)
	heading := func(s string) { fmt.Fprintln(w, st.Bold(s)) }

	if t := strings.TrimSpace(cmd.Long); t != "" {
		fmt.Fprintln(w, t)
	} else if cmd.Short != "" {
		fmt.Fprintln(w, cmd.Short)
	}
	fmt.Fprintln(w)

	heading("Usage:")
	switch {
	case cmd.HasAvailableSubCommands() && cmd.Annotations[annNoStore] != "":
		fmt.Fprintf(w, "  %s <command> [flags]\n", cmd.CommandPath())
	case cmd.HasAvailableSubCommands():
		fmt.Fprintf(w, "  %s\n  %s <command> [flags]\n", cmd.UseLine(), cmd.CommandPath())
	default:
		fmt.Fprintf(w, "  %s\n", cmd.UseLine())
	}

	if subs := available(cmd); len(subs) > 0 {
		fmt.Fprintln(w)
		width := 0
		for _, s := range subs {
			width = max(width, len(s.Name()))
		}
		indent := "  "
		if !cmd.HasParent() {
			indent = "    "
		}
		list := func(cs []*cobra.Command) {
			for _, s := range cs {
				fmt.Fprintf(w, "%s%s%s  %s\n", indent, st.Bold(s.Name()), strings.Repeat(" ", width-len(s.Name())), s.Short)
			}
		}
		if cmd.HasParent() {
			heading("Subcommands:")
			list(subs)
		} else {
			heading("Commands:")
			for i, g := range cmd.Groups() {
				var in []*cobra.Command
				for _, s := range subs {
					if s.GroupID == g.ID {
						in = append(in, s)
					}
				}
				if len(in) == 0 {
					continue
				}
				if i > 0 {
					fmt.Fprintln(w)
				}
				fmt.Fprintln(w, " ", st.Dim(g.Title))
				list(in)
			}
		}
	}

	if len(cmd.Aliases) > 0 {
		fmt.Fprintln(w)
		heading("Aliases:")
		fmt.Fprintf(w, "  %s\n", strings.Join(append([]string{cmd.Name()}, cmd.Aliases...), ", "))
	}
	if f := strings.TrimRight(cmd.LocalNonPersistentFlags().FlagUsages(), "\n"); f != "" {
		fmt.Fprintln(w)
		heading("Flags:")
		fmt.Fprintln(w, f)
	}
	if f := strings.TrimRight(cmd.InheritedFlags().FlagUsages(), "\n"); f != "" {
		fmt.Fprintln(w)
		heading("Global flags:")
		fmt.Fprintln(w, f)
	} else if !cmd.HasParent() {
		fmt.Fprintln(w)
		heading("Global flags:")
		fmt.Fprintln(w, strings.TrimRight(cmd.PersistentFlags().FlagUsages(), "\n"))
	}
	if ex := strings.TrimRight(cmd.Example, "\n"); ex != "" {
		fmt.Fprintln(w)
		heading("Examples:")
		fmt.Fprintln(w, ex)
	}
	if !cmd.HasParent() {
		fmt.Fprintln(w)
		fmt.Fprintln(w, rename(rootFooter(), e.name()))
	}
	if cmd.HasAvailableSubCommands() {
		fmt.Fprintln(w)
		fmt.Fprintln(w, st.Dim(fmt.Sprintf("Use \"%s <command> --help\" for details on a command.", cmd.CommandPath())))
	}
}

// available lists the visible subcommands in declaration order.
func available(cmd *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	for _, s := range cmd.Commands() {
		if s.IsAvailableCommand() {
			out = append(out, s)
		}
	}
	return out
}

// helpCmd is `admrl help [command...]`, which works for nested paths.
func (e *Env) helpCmd(root *cobra.Command) *cobra.Command {
	return &cobra.Command{
		Use: "help [command]", Short: "help about any command",
		Example:     "  admrl help rollout status",
		Annotations: map[string]string{annNoStore: "1"},
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
			target, _, err := root.Find(args)
			if err != nil || target == nil {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			var out []cobra.Completion
			for _, s := range available(target) {
				out = append(out, cobra.CompletionWithDesc(s.Name(), s.Short))
			}
			return out, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			target, rest, err := cmd.Root().Find(args)
			if err != nil {
				return err
			}
			if len(rest) > 0 && target.HasSubCommands() {
				return unknownCommand(target, rest[0])
			}
			return target.Help()
		},
	}
}
