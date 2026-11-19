package cli

import (
	"strings"

	"github.com/qdynamicsco/admrl-cli/internal/devsync"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// execNotes is the shared help text of shell and exec.
const execNotes = `<device> is a device name or UUID; names are looked up in the current organisation
(--org, ADMRL_ORG or 'admrl use-org'). Needs the workload_exec permission, and remote access
enabled on the fleet.

-t is the default with no command when stdin and stdout are terminals.
--service: the service of a multi-service workload; required when the workload has more than
one (the error lists them, exit 2).

Exit codes: the command's own, 128+N when killed by signal N, 127 when the container has no
shell, 125 for any other failure of the session itself.
Ctrl-C reaches the remote process; without a terminal INT/TERM/HUP are forwarded.

` + lanNote

func (e *Env) shellCmd() *cobra.Command {
	var f execFlags
	c := &cobra.Command{
		Use:         "shell <device>",
		Short:       "interactive shell in the device's workload container",
		Long:        "Opens an interactive shell in the device's running workload container.\n\n" + execNotes,
		Example:     lines("  admrl shell edge-1", "  admrl shell edge-1 --service web"),
		Annotations: map[string]string{annPassthrough: "1"},
		Args: func(cmd *cobra.Command, args []string) error {
			if _, command := commandAfterDash(cmd, args); len(command) > 0 {
				return usageErr("admrl shell takes no command: use admrl exec <device> -- <command>")
			}
			return posArgs(1, 1, "device")(cmd, args)
		},
		RunE:              func(cmd *cobra.Command, a []string) error { return e.shell(cmd, &f, a[0]) },
		ValidArgsFunction: e.completeArgs("devices"),
	}
	f.bind(c.Flags())
	return c
}

func (e *Env) execCmdTree() *cobra.Command {
	var f execFlags
	c := &cobra.Command{
		Use:   "exec <device> [flags] [-- command args...]",
		Short: "run a command in the device's workload container",
		Long: "Runs one command in the device's workload container; its stdout, stderr and exit code pass\n" +
			"through. Without a command it opens a shell, like 'admrl shell'.\n\n" + execNotes,
		Example: lines(
			"  admrl exec edge-1 -- ls -l /data          one command; stdout/stderr/exit code pass through",
			"  admrl exec edge-1 --service db -- psql    in the db service of a multi-service workload",
			"  admrl exec edge-1 -it -- sh               -i keep stdin open, -t allocate a terminal",
			"  admrl exec 6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f --lan only -- uptime   over the local network, no API",
			"  tar c . | admrl exec edge-1 -i -- tar x -C /data"),
		Annotations: map[string]string{annPassthrough: "1"},
		Args:        deviceThenCommand("admrl exec"),
		RunE: func(cmd *cobra.Command, a []string) error {
			pos, command := commandAfterDash(cmd, a)
			return e.execCmd(cmd, &f, pos[0], command)
		},
		ValidArgsFunction: e.completeArgs("devices"),
	}
	f.bind(c.Flags())
	bindIT(c.Flags(), &f.stdinOn, &f.ttyOn, "allocate a terminal (default when stdin and stdout are terminals and no command is given)")
	return c
}

func (e *Env) cpCmd2() *cobra.Command {
	var f devFlags
	var maxSize int64
	c := &cobra.Command{
		Use:   "cp <local-path>... <device>:<volume>[/<path>]",
		Short: "upload files into a configured volume",
		Long: "Uploads local files and directories into a configured volume of a device over a workload-files\n" +
			"session. Files go into <path> as with cp into a directory; nothing already on the volume is\n" +
			"deleted. Needs workload_exec. Download is not supported yet.\n\n" + lanNote,
		Example: lines("  admrl cp ./config.yaml ./certs edge-1:data/etc    upload into the \"data\" volume under etc/",
			"  admrl cp ./fix.conf 6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f:data --lan only   over the local network, no API"),
		Args: posArgs(2, -1, "local-path", "device:volume"),
		RunE: func(cmd *cobra.Command, a []string) error { return e.cpCmd(cmd.Context(), &f, maxSize, a) },
	}
	f.bind(c.Flags())
	c.Flags().Int64Var(&maxSize, "max-file-size", devsync.DefaultMaxFileSize, "refuse files larger than this many bytes")
	return c
}

// ---- dev ----

func (e *Env) devGroup() *cobra.Command {
	startUse := "start <device> <local>:<dest>..."
	start := func(use string, hidden bool) *cobra.Command {
		var f startFlags
		c := &cobra.Command{
			Use:   use,
			Short: "hold the device on a dev rootfs and keep syncing a tree into it",
			Long: lines(
				"Holds the device on a dev rootfs, syncs each <local> directory to <dest> in the workload",
				"and keeps syncing as files change, in a background daemon.",
				"",
				"Ignore rules: .git/, .gitignore files, then .admrlignore at the mount root.",
				"",
				"A multi-service workload needs --service <name>: one service is held at a time and the",
				"others keep running. 'dev run', 'dev sync' and 'dev end' follow the session's service.",
				"",
				devNotes),
			Example: lines(
				"  admrl dev start edge-1 ./out:/opt/app",
				"  admrl dev start edge-1 ./out:/opt/app --service web   multi-service workload: hold one service",
				"  admrl dev start edge-1 ./out:/opt/app --image registry.example.com/app:dev --restart signal=HUP",
				"  admrl dev start edge-1 ./out:/opt/app --ttl 8h --keep"),
			Hidden: hidden,
			Args:   posArgs(2, -1, "device", "local:dest"),
			RunE: func(cmd *cobra.Command, a []string) error {
				if err := f.finish(a); err != nil {
					return err
				}
				if hidden {
					return e.devDaemon(cmd.Context(), &f)
				}
				return e.devStart(cmd.Context(), &f, daemonArgs(cmd.Flags(), a))
			},
			ValidArgsFunction: e.completeArgs("devices"),
		}
		f.bind(c.Flags())
		enum(c, "restart", "never", "on-change", "signal=HUP")
		return c
	}
	var rf devRunFlags
	run := &cobra.Command{
		Use:   "run <device> [flags] [-- command args...]",
		Short: "flush pending changes, then run a command in the workload",
		Long: "Syncs pending changes, then runs the command in the workload; its exit code passes through.\n" +
			"Without a command and with a terminal it opens a shell.\n\n" + devNotes,
		Example: lines(
			"  admrl dev run edge-1 -- ./app --selftest",
			"  admrl dev run edge-1 --restart --signal HUP -- ./reload",
			"  admrl dev run edge-1 -it --no-sync"),
		Annotations: map[string]string{annPassthrough: "1"},
		Args:        deviceThenCommand("admrl dev run"),
		RunE: func(cmd *cobra.Command, a []string) error {
			pos, command := commandAfterDash(cmd, a)
			return e.devRun(cmd.Context(), &rf, pos[0], command)
		},
		ValidArgsFunction: e.completeArgs("devices"),
	}
	rf.bind(run.Flags())
	enum(run, "signal", "HUP", "INT", "TERM", "USR1", "USR2")

	simple := func(use, short string, extra func(*cobra.Command, *devFlags), fn func(*cobra.Command, *devFlags, []string) error, args cobra.PositionalArgs, example string) *cobra.Command {
		var f devFlags
		c := &cobra.Command{
			Use: use, Short: short, Example: example, Args: args,
			RunE:              func(cmd *cobra.Command, a []string) error { return fn(cmd, &f, a) },
			ValidArgsFunction: e.completeArgs("devices"),
		}
		f.bind(c.Flags())
		if extra != nil {
			extra(c, &f)
		}
		return c
	}
	var apply, noApply bool
	sync := simple("sync <device>", "sync once, then exit", nil,
		func(cmd *cobra.Command, f *devFlags, a []string) error { return e.devSync(cmd.Context(), f, a[0]) },
		posArgs(1, 1, "device"), "  admrl dev sync edge-1")
	watch := simple("watch <device>", "stream sync events (syncs in the foreground when there is no daemon)", nil,
		func(cmd *cobra.Command, f *devFlags, a []string) error { return e.devWatch(cmd.Context(), f, a[0]) },
		posArgs(1, 1, "device"), "  admrl dev watch edge-1 --json")
	status := simple("status [<device>]", "show developer sessions on this machine", nil,
		func(cmd *cobra.Command, f *devFlags, a []string) error { return e.devStatus(cmd.Context(), f, a) },
		posArgs(0, 1, "device"), "  admrl dev status\n  admrl dev status edge-1 --json")
	end := simple("end <device>", "release the device (the workload returns to its production image)",
		func(c *cobra.Command, _ *devFlags) {
			c.Flags().BoolVar(&apply, "apply", false, "release the configuration parked during the session (the default)")
			c.Flags().BoolVar(&noApply, "no-apply", false, "restore the configuration that was current before the session instead")
		},
		func(cmd *cobra.Command, f *devFlags, a []string) error {
			return e.devEnd(cmd.Context(), f, apply, noApply, a[0])
		},
		posArgs(1, 1, "device"), "  admrl dev end edge-1\n  admrl dev end edge-1 --no-apply")

	return group("dev", "developer session: sync a local tree into the workload and run commands",
		"Needs workload_dev; the fleet must allow developer sessions. 'dev start' holds the device on a dev\n"+
			"rootfs and keeps a local tree synced into the workload; 'dev run' runs commands there; 'dev end'\n"+
			"releases the device and the workload returns to its production image.\n\n"+
			"Ignore rules: .git/, .gitignore files, then .admrl"+"ignore at the mount root.\n"+
			"--json prints one JSON event per line on stdout.\n\n"+devNotes,
		lines(
			"  admrl dev start edge-1 ./out:/opt/app     hold the device on a dev rootfs, sync ./out to /opt/app, keep syncing",
			"  admrl dev run edge-1 -- ./app --selftest  flush pending changes, run in the workload; exit code passes through",
			"  admrl dev end edge-1                      release the device (the workload returns to its production image)"),
		start(startUse, false), run, sync, watch, status, end, start("_daemon <device> <local>:<dest>...", true))
}

// daemonArgs rebuilds the command line the background daemon is started
// with: the flags that were set, then the positional arguments.
func daemonArgs(fs *pflag.FlagSet, pos []string) []string {
	var out []string
	fs.Visit(func(f *pflag.Flag) {
		if f.Name != "help" && f.Name != "color" { // the daemon writes to a log, not a terminal
			out = append(out, "--"+f.Name+"="+f.Value.String())
		}
	})
	return append(out, pos...)
}

// ---- edgewire ----

func (e *Env) edgewireGroup() *cobra.Command {
	endpoint := func(mode, use, short, long, example string, args cobra.PositionalArgs) *cobra.Command {
		var f edgewireFlags
		c := &cobra.Command{
			Use: use, Short: short, Long: long, Example: example, Args: args,
			RunE:              func(cmd *cobra.Command, a []string) error { return e.edgewireOpen(cmd.Context(), mode, &f, a) },
			ValidArgsFunction: e.completeArgs("devices"),
		}
		f.bind(c.Flags())
		enum(c, "priority", "low", "normal", "high")
		enum(c, "cc", "bbr", "cubic")
		enum(c, "liveness", "fast", "economy")
		enum(c, "preset", "default", "low-latency", "bulk", "fast", "economy")
		return c
	}
	forward := endpoint("forward", "forward <device> <target> <listen>",
		"forward a local port or unix socket to a device target",
		lines("Listens on the CLI machine and forwards each connection to a named target of the device's",
			"workload (a name from Configuration.spec.edgewire.services, not a host port), one stream per",
			"connection. <listen> is a TCP address such as 127.0.0.1:8080 or a unix socket path."),
		lines("  admrl edgewire forward edge-1 web 127.0.0.1:8080", "  admrl edgewire forward edge-1 web 127.0.0.1:0 --direct"),
		posArgs(3, 3, "device", "target", "listen"))
	stdio := endpoint("stdio", "stdio <device> <target>",
		"pipe stdin and stdout to a device target",
		"Pipes stdin and stdout to a named target of the device's workload; ProxyCommand style.",
		"  ssh -o ProxyCommand='admrl edgewire stdio edge-1 ssh' user@edge-1",
		posArgs(2, 2, "device", "target"))

	var tf tokenFlags
	token := &cobra.Command{
		Use:   "token",
		Short: "print an EdgeWire token for other programs (shown once)",
		Long: "Prints an EdgeWire token (admrl_ew_...; default lifetime 1h, maximum 24h) for programs other than\n" +
			"the CLI. It is shown once and not cached; forward and stdio exchange and cache their own.",
		Example: lines("  admrl edgewire token --ttl 1h --device edge-1 --target web", "  admrl edgewire token revoke <id>"),
		Args:    posArgs(0, 0),
		RunE:    func(cmd *cobra.Command, _ []string) error { return e.edgewireToken(cmd.Context(), &tf) },
	}
	tf.bind(token.Flags())
	var rdf docFlags
	revoke := &cobra.Command{
		Use: "revoke <id>", Short: "revoke an EdgeWire token by the id printed with it",
		Example: "  admrl edgewire token revoke <id>",
		Args:    posArgs(1, 1, "id"),
		RunE:    func(cmd *cobra.Command, a []string) error { return e.edgewireRevoke(cmd.Context(), &rdf, a[0]) },
	}
	rdf.bind(revoke.Flags(), flagsDoc)
	token.AddCommand(revoke)

	return group("edgewire", "forward ports and print tokens over EdgeWire",
		strings.Join([]string{
			"Forward local ports or pipe stdio to named targets of a device's workload over EdgeWire (direct",
			"when possible, otherwise relayed through the mesh), and print tokens for other programs.",
			"Customer forward and stdio need a signed workload-forward grant."}, "\n"),
		lines("  admrl edgewire forward edge-1 web 127.0.0.1:8080", "  admrl edgewire token --ttl 1h"),
		forward, stdio, token)
}
