package cli

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"github.com/qdynamicsco/admrl-cli/pkg/version"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Command annotations.
const (
	annPassthrough = "passthrough" // handles INT/TERM/HUP itself (shell, exec, dev run)
	annNoStore     = "nostore"     // does not read or write the login
)

// Root command groups.
const (
	grpSession = "session"
	grpDevices = "devices"
	grpRollout = "rollouts"
	grpAccess  = "access"
	grpOther   = "other"
)

func init() { cobra.EnableCommandSorting = false }

// newRoot builds the whole command tree for one invocation.
func (e *Env) newRoot() *cobra.Command {
	root := &cobra.Command{
		Use:                        e.name(),
		Short:                      "Admiral command-line tool",
		Long:                       rootLong,
		Example:                    e.rootExamples(),
		SilenceUsage:               true,
		SilenceErrors:              true,
		SuggestionsMinimumDistance: 2,
		Args:                       groupArgs,
		PersistentPreRunE:          e.preRun,
		Annotations:                map[string]string{annNoStore: "1"},
		CompletionOptions:          cobra.CompletionOptions{DisableDefaultCmd: true},
		RunE: func(cmd *cobra.Command, args []string) error {
			if v, _ := cmd.Flags().GetBool("version"); v {
				fmt.Fprintln(e.stdout, rename(version.String(), e.name()))
				return nil
			}
			return groupRun(cmd, args)
		},
	}
	root.SetOut(e.stdout)
	root.SetErr(e.stderr)
	root.SetIn(e.stdin)
	root.SetFlagErrorFunc(flagError)
	root.SetHelpFunc(e.helpFunc)
	root.SetUsageFunc(func(cmd *cobra.Command) error { e.helpFunc(cmd, nil); return nil })
	root.PersistentFlags().String("color", "auto", "colour output: auto, always or never")
	root.Flags().BoolP("version", "V", false, "print the version and exit")
	mustRegister(root, "color", enumValues("auto", "always", "never"))

	root.AddGroup(
		&cobra.Group{ID: grpSession, Title: "Session:"},
		&cobra.Group{ID: grpDevices, Title: "Devices and fleets:"},
		&cobra.Group{ID: grpRollout, Title: "Rollouts:"},
		&cobra.Group{ID: grpAccess, Title: "Access:"},
		&cobra.Group{ID: grpOther, Title: "Other:"},
	)
	add := func(group string, cmds ...*cobra.Command) {
		for _, c := range cmds {
			c.GroupID = group
			root.AddCommand(c)
		}
	}
	add(grpSession, e.loginCmd(), e.whoamiCmd(), e.logoutCmd(), e.useOrgCmd())
	add(grpDevices, e.getCmd(), e.editCmd(), e.applyCmd(), e.diffCmd(), e.moveCmd(), e.overrideCmd(),
		e.watchCmd(), e.diagnoseCmd(), e.dumpCmd(), e.stateCmd(), e.probeCmd(), e.rollbackCmd2(), e.deviceCmd(), e.onboardCmd(), e.buildCmd(), e.boardGroup(), e.localGroup(), e.claimCmd(),
		e.duplicateGroup("fleets", "fleet", e.bootloaderGroup(), e.fleetAttestationGroup()), e.duplicateGroup("configurations", "configuration"), e.mcuGroup())
	add(grpRollout, e.rolloutCmd())
	add(grpAccess, e.shellCmd(), e.execCmdTree(), e.cpCmd2(), e.devGroup(), e.edgewireGroup(), e.rescueGroup(), e.controlGroup(), e.approveGroup(), e.secretGroup(), e.registryGroup())
	add(grpOther, e.completionCmd(), e.versionCmd(), e.helpCmd(root))
	for _, extra := range extraCommands {
		root.AddCommand(extra(e))
	}
	if e.cfg.Extend != nil {
		e.cfg.Extend(e, root)
	}
	finishTree(root)
	if n := e.name(); n != "admrl" {
		renameTree(root, n)
	}
	return root
}

// progName matches the program name in help text, but not in ".admrl",
// "x-admrl" or "admrl-cli"; "_admrl" (the zsh function file) is kept.
var progName = regexp.MustCompile(`(^|[^\w.-])(_?)admrl($|[^\w-])`)

// rename replaces the program name in s.
func rename(s, name string) string {
	for range 2 { // matches cannot overlap: "admrl admrl" needs a second pass
		s = progName.ReplaceAllString(s, "${1}${2}"+name+"${3}")
	}
	return s
}

// renameTree puts name in the help text of every command.
func renameTree(c *cobra.Command, name string) {
	c.Long, c.Example = rename(c.Long, name), rename(c.Example, name)
	c.Flags().VisitAll(func(f *pflag.Flag) { f.Usage = rename(f.Usage, name) })
	for _, s := range c.Commands() {
		renameTree(s, name)
	}
}

// finishTree gives every flag a sensible completion and every command a
// consistent -h.
func finishTree(c *cobra.Command) {
	c.SuggestionsMinimumDistance = 2
	c.InitDefaultHelpFlag()
	if f := c.Flags().Lookup("help"); f != nil {
		f.Usage = "show help for this command"
	}
	c.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Value.Type() == "bool" || f.Name == "help" || f.Name == "filename" || f.Name == "ignore-file" {
			return
		}
		_ = c.RegisterFlagCompletionFunc(f.Name, cobra.NoFileCompletions) // keeps an enum registered earlier
	})
	for _, s := range c.Commands() {
		finishTree(s)
	}
}

func mustRegister(c *cobra.Command, flag string, fn cobra.CompletionFunc) {
	if err := c.RegisterFlagCompletionFunc(flag, fn); err != nil {
		panic(err)
	}
}

func enumValues(vals ...string) cobra.CompletionFunc {
	return func(*cobra.Command, []string, string) ([]cobra.Completion, cobra.ShellCompDirective) {
		return vals, cobra.ShellCompDirectiveNoFileComp
	}
}

// enum completes the values of a flag.
func enum(c *cobra.Command, flag string, vals ...string) {
	mustRegister(c, flag, enumValues(vals...))
}

// preRun applies --color and opens the credentials store for commands that
// use the login.
func (e *Env) preRun(cmd *cobra.Command, _ []string) error {
	if f := cmd.Flag("color"); f != nil {
		m, err := ui.ParseMode(f.Value.String())
		if err != nil {
			return &cmdError{cmd: cmd, msg: err.Error()}
		}
		e.color = m
	}
	if cmd.Annotations[annNoStore] == "" && !strings.HasPrefix(cmd.Name(), "__") {
		return e.needStore()
	}
	return nil
}

// ---- helpers shared by the command definitions ----

// groupArgs and groupRun give a command with subcommands "help on enter":
// no argument prints its help, an unknown subcommand is an error.
func groupArgs(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return unknownCommand(cmd, args[0])
	}
	return nil
}

func groupRun(cmd *cobra.Command, _ []string) error { return cmd.Help() }

func group(use, short, long, example string, subs ...*cobra.Command) *cobra.Command {
	c := &cobra.Command{
		Use: use, Short: short, Long: long, Example: example,
		Args: groupArgs, RunE: groupRun,
		Annotations: map[string]string{annNoStore: "1"},
	}
	c.AddCommand(subs...)
	return c
}

// posArgs requires min and allows at most max (negative: any number)
// positional arguments; names are the placeholders, in order, used in the
// error message.
func posArgs(min, max int, names ...string) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) < min {
			return missingArg(cmd, names[len(args)])
		}
		if max >= 0 && len(args) > max {
			return extraArg(cmd, args[max])
		}
		return nil
	}
}

// commandAfterDash splits `<device> [flags] -- command...`: the arguments
// before the dash and the command after it.
func commandAfterDash(cmd *cobra.Command, args []string) (pos, command []string) {
	if d := cmd.ArgsLenAtDash(); d >= 0 {
		return args[:d], args[d:]
	}
	return args, nil
}

// deviceThenCommand validates `<device> [-- command...]` for exec and dev run.
func deviceThenCommand(path string) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		pos, _ := commandAfterDash(cmd, args)
		switch {
		case len(pos) == 0:
			return missingArg(cmd, "device")
		case len(pos) > 1:
			return usageErr("put the command after --: %s %s [flags] -- %s", path, pos[0], strings.Join(pos[1:], " "))
		}
		return nil
	}
}

func lines(s ...string) string { return strings.Join(s, "\n") }

// ---- session ----

func (e *Env) loginCmd() *cobra.Command {
	var apiFlag, orgFlag string
	var noBrowser bool
	c := &cobra.Command{
		Use:   "login",
		Short: "sign in through the portal",
		Long: lines(
			"Sign in with the portal: prints a link and a code, opens the approval page when a",
			"terminal is available, and stores a token valid for 24 hours with mode 0600 in your",
			"user config directory (ADMRL_CONFIG_DIR overrides it).",
			"",
			"Signed out, expired or revoked? Commands that need the login start the sign-in",
			"themselves (prompt on stderr, browser opened, then they carry on) when a terminal",
			"is available; without one they fail and tell you to run 'admrl login'. Turn that",
			"off with --no-login or ADMRL_NO_AUTO_LOGIN=1."),
		Example: lines(
			"  admrl login",
			"  admrl login --no-browser",
			"  admrl login --api https://api.example.com --org 6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"),
		Args: posArgs(0, 0),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return e.login(cmd.Context(), apiFlag, orgFlag, noBrowser)
		},
	}
	c.Flags().StringVar(&apiFlag, "api", "", "API `URL` (default $ADMRL_API, then "+api.DefaultBaseURL+")")
	c.Flags().StringVar(&orgFlag, "org", "", "default organisation `id` for document commands")
	c.Flags().BoolVar(&noBrowser, "no-browser", false, "print the approval URL without opening a browser")
	return c
}

func (e *Env) whoamiCmd() *cobra.Command {
	return &cobra.Command{
		Use: "whoami", Short: "show the signed-in user", Example: "  admrl whoami",
		Args: posArgs(0, 0),
		RunE: func(cmd *cobra.Command, _ []string) error { return e.whoami(cmd.Context()) },
	}
}

func (e *Env) logoutCmd() *cobra.Command {
	return &cobra.Command{
		Use: "logout", Short: "sign out (revokes the token)", Example: "  admrl logout",
		Args: posArgs(0, 0),
		RunE: func(cmd *cobra.Command, _ []string) error { return e.logout(cmd.Context()) },
	}
}

func (e *Env) useOrgCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "use-org [<org-id>]",
		Short: "show or set the organisation for document commands",
		Long: "Without an argument, prints the saved organisation. With one, saves it as the default\n" +
			"for get, edit, apply and the other document commands (override with --org or ADMRL_ORG).",
		Example: lines("  admrl use-org", "  admrl use-org 6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"),
		Args:    posArgs(0, 1, "org-id"),
		RunE:    func(_ *cobra.Command, args []string) error { return e.useOrg(args) },
	}
}

func (e *Env) versionCmd() *cobra.Command {
	return &cobra.Command{
		Use: "version", Short: "print the version, commit and build details",
		Long:        "Prints the version, commit, build date, Go version and platform. 'admrl --version' prints one line.",
		Example:     "  admrl version",
		Annotations: map[string]string{annNoStore: "1"},
		Args:        posArgs(0, 0),
		RunE: func(*cobra.Command, []string) error {
			_, err := fmt.Fprint(e.stdout, rename(version.Long(), e.name()))
			return err
		},
	}
}

// ---- devices, fleets, configurations (documents) ----

// A resource word and its aliases, as documents.Resource accepts them.
type noun struct {
	one, many             string
	oneAliases, manyAlias []string
}

var docNouns = []noun{
	{"device", "devices", []string{"dev"}, []string{"devs"}},
	{"fleet", "fleets", nil, nil},
	{"configuration", "configurations", []string{"config", "cfg"}, []string{"configs"}},
}

var orgAliases = []string{"organisations", "organization", "organizations", "org", "orgs"}

func (e *Env) getCmd() *cobra.Command {
	mk := func(use, short, plural string, list bool, aliases []string) *cobra.Command {
		var df docFlags
		var selectors stringList
		min, max := 1, 1
		names := []string{"id|name"}
		if list {
			min = 0
		}
		if plural == "organisations" {
			min, max, names = 0, 1, []string{"id"} // a singleton: the id only has to match the current organisation
		}
		c := &cobra.Command{
			Use: use, Short: short, Aliases: aliases,
			Args: posArgs(min, max, names...),
			RunE: func(cmd *cobra.Command, args []string) error {
				return e.get(cmd.Context(), &df, selectors, plural, args)
			},
			ValidArgsFunction: e.completeArgs(plural),
		}
		df.bind(c.Flags(), flagsDoc)
		c.Flags().StringVarP(&df.output, "output", "o", "", "output: wide|yaml|json (lists), yaml|json (one)")
		if list {
			c.Flags().VarP(&selectors, "selector", "l", "label selector k=v[,k=v] (repeatable)")
			enum(c, "output", "wide", "yaml", "json")
		} else if plural == "configurations" {
			c.Flags().Lookup("output").Usage = "output: yaml|json (the document) or compose (a docker-compose.yml)"
			c.Flags().IntVar(&df.version, "version", 0, "with -o compose: the version `N` to export (default latest)")
			enum(c, "output", "yaml", "json", "compose")
		} else {
			enum(c, "output", "yaml", "json")
		}
		return c
	}
	var subs []*cobra.Command
	for _, n := range docNouns {
		many := mk(n.many+" [<id|name>]", "list "+n.many, n.many, true, n.manyAlias)
		many.Example = lines(
			"  admrl get "+n.many,
			"  admrl get "+n.many+" -l site=lab -o wide",
			"  admrl get "+n.many+" -o json")
		many.Long = "Lists " + n.many + " in the current organisation. -l filters by label (repeatable); -o wide adds columns, -o yaml|json prints the full documents."
		one := mk(n.one+" <id|name>", "show one "+n.one+" document", n.many, false, n.oneAliases)
		one.Example = lines("  admrl get "+n.one+" <id|name>", "  admrl get "+n.one+" <id|name> -o json")
		if n.one == "configuration" {
			one.Long = lines(
				"Prints the configuration document. -o compose prints a version as a docker-compose.yml instead:",
				"Admiral-only settings (EdgeWire, signature policy, options, desired state, registry credentials)",
				"are kept under x-admrl, so the file is the whole configuration and applies back with",
				"'admrl apply --compose -f FILE --configuration <name>'. --version N picks the version (default",
				"latest). Warnings, for example environment values that look like credentials, go to stderr.")
			one.Example = lines(one.Example,
				"  admrl get configuration shop -o compose > shop.yml",
				"  admrl get configuration shop -o compose --version 4")
		}
		subs = append(subs, many, one)
	}
	org := mk("organisation", "show the organisation document", "organisations", false, orgAliases)
	org.Long = "Prints the organisation document of the current organisation (spec.policy is the device policy)."
	org.Example = "  admrl get organisation -o yaml"
	subs = append(subs, org)
	return group("get", "list or show devices, fleets, configurations and the organisation",
		"Lists resources, or prints one resource's document. Names are looked up in the current\n"+
			"organisation (--org, ADMRL_ORG or 'admrl use-org'); a UUID needs no lookup.",
		lines("  admrl get devices", "  admrl get devices -l site=lab -o wide", "  admrl get device edge-1 -o yaml", "  admrl get fleets"),
		subs...)
}

func (e *Env) editCmd() *cobra.Command {
	var subs []*cobra.Command
	mk := func(use, short, plural string, aliases []string) *cobra.Command {
		var df docFlags
		var yes bool
		var hf *heldFlags
		args := posArgs(1, 1, "id|name")
		if plural == "organisations" {
			args = posArgs(0, 1, "id")
		}
		c := &cobra.Command{
			Use: use, Short: short, Aliases: aliases, Args: args,
			Example: "  admrl edit " + use,
			RunE: func(cmd *cobra.Command, a []string) error {
				return e.edit(cmd.Context(), &df, hf, yes, plural, a)
			},
			ValidArgsFunction: e.completeArgs(plural),
		}
		df.bind(c.Flags(), flagsDoc)
		c.Flags().BoolVar(&yes, "yes", false, "apply without the confirmation prompt")
		hf = e.bindHeld(c)
		return c
	}
	for _, n := range docNouns {
		subs = append(subs, mk(n.one+" <id|name>", "edit a "+n.one+" document in your editor", n.many,
			append(append([]string{n.many}, n.oneAliases...), n.manyAlias...)))
	}
	subs = append(subs, mk("organisation", "edit the organisation document in your editor", "organisations", orgAliases))
	return group("edit", "edit a document in your editor, preview the change, then apply it",
		"Opens the document in $VISUAL or $EDITOR (default vi), shows the server's preview of the\n"+
			"change and asks before applying it. An empty file or no change cancels. status is read-only.",
		lines("  admrl edit device edge-1", "  admrl edit fleet prod --yes", "  admrl edit organisation"), subs...)
}

// fileFlag adds -f/--filename and returns its target.
func fileFlag(c *cobra.Command, file *string) {
	c.Flags().StringVarP(file, "filename", "f", "", "file with one or more documents, or - for stdin")
}

func (e *Env) applyCmd() *cobra.Command {
	var df docFlags
	var o composeOpts
	var compose bool
	var hf *heldFlags
	c := &cobra.Command{
		Use:   "apply -f <file|-> [--compose [--name <name> | --configuration <id|name>]]",
		Short: "apply documents from a file or stdin, or a docker-compose file",
		Long: "Updates each Device, Fleet, Configuration or Organisation document in the file by id or name.\n" +
			"Exits 3 when a document changed under you since its resourceVersion.\n\n" +
			"--compose reads a docker-compose.yml instead and creates or updates a configuration from it.\n" +
			"The server translates the file; warnings are printed, and any error (with its compose path)\n" +
			"stops the command before anything changes.\n\n" +
			"  create   --name <name> (or the file's top-level name:) that does not exist yet creates it.\n" +
			"  update   --configuration <id|name>, a --name that exists, or the configuration id in the file's\n" +
			"           x-admrl.configuration (a file written by 'admrl get configuration -o compose') updates it.\n" +
			"           The file is checked first: warnings, Admiral-only settings kept from the base version\n" +
			"           (a file without x-admrl keeps edgewire, options and the like), and the diff. Then it asks\n" +
			"           before saving a new version; --yes saves without asking, --dry-run stops after the check.\n\n" +
			"The base version is --base N, else the version in the file's x-admrl.configuration, else the\n" +
			"current one (--base latest forces that). When someone saved a newer version in the meantime the\n" +
			"command exits 3, says who and when, and prints the command to overwrite or to start over.\n\n" +
			"--profiles enables compose profiles (services with other profiles are left out). The server does\n" +
			"not read files next to your compose file; --resolve does that on your machine first: ${VAR}\n" +
			"from the shell and .env, include:, extends:, env_file: (inlined into environment) and relative\n" +
			"file binds (./mosquitto.conf:/etc/mosquitto/mosquitto.conf, inlined as managed config files,\n" +
			"at most 256 KiB of UTF-8 text each). Directory binds become empty named volumes on the server.",
		Example: lines("  admrl apply -f fleet.yaml", "  admrl apply -f fleet.yaml --dry-run", "  cat fleet.yaml | admrl apply -f -",
			"  admrl apply --compose -f docker-compose.yml --name shop",
			"  admrl apply --compose -f docker-compose.yml --name shop --dry-run --org <id>",
			"  admrl get configuration shop -o compose > shop.yml   # edit shop.yml, then:",
			"  admrl apply --compose -f shop.yml --configuration shop",
			"  admrl apply --compose -f shop.yml --configuration shop --dry-run",
			"  admrl apply --compose -f shop.yml --configuration shop --yes --base latest",
			"  admrl apply --compose -f docker-compose.yml --name shop --resolve --profiles debug"),
		Args: posArgs(0, 0),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.file == "" {
				return usageErr("usage: admrl apply -f <file|-> [--dry-run]   or   admrl apply --compose -f <file|-> [--name <name> | --configuration <id|name>]")
			}
			if compose {
				return e.applyCompose(cmd.Context(), &df, &o)
			}
			for _, f := range []string{"name", "configuration", "base", "profiles", "resolve", "yes", "reason"} {
				// --yes with --yes-config: sign a held push without asking.
				if cmd.Flags().Changed(f) && (f != "yes" || !hf.yesConfig) {
					return usageErr("--%s only applies with --compose", f)
				}
			}
			return e.apply(cmd.Context(), &df, hf, o.file, o.dry)
		},
	}
	df.bind(c.Flags(), flagsDoc)
	fileFlag(c, &o.file)
	c.Flags().BoolVar(&o.dry, "dry-run", false, "show the server's render diff (with --compose: the check against the base version), change nothing")
	c.Flags().BoolVar(&compose, "compose", false, "treat the file as a docker-compose.yml and create or update a configuration from it")
	c.Flags().StringVar(&o.name, "name", "", "configuration `name` to create, or update when it exists (with --compose)")
	c.Flags().StringVar(&o.configuration, "configuration", "", "update this existing configuration (with --compose; a name or an id)")
	c.Flags().StringVar(&o.base, "base", "", "version the file is based on: `N` or latest (with --compose; default: the file's x-admrl.configuration, else latest)")
	c.Flags().StringSliceVar(&o.profiles, "profiles", nil, "compose profiles to enable, comma separated or repeated (with --compose)")
	c.Flags().BoolVar(&o.resolve, "resolve", false, "read .env, include, extends, env_file and file binds from disk before uploading (with --compose)")
	c.Flags().BoolVar(&o.yes, "yes", false, "save an update without asking (with --compose)")
	c.Flags().StringVar(&o.reason, "reason", "", "change `text` recorded on the new version (with --compose)")
	c.Flags().SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		if name == "profile" {
			name = "profiles"
		}
		return pflag.NormalizedName(name)
	})
	hf = e.bindHeld(c)
	mustRegister(c, "configuration", e.completeNamesFlag("configurations"))
	mustRegister(c, "base", enumValues("latest"))
	return c
}

func (e *Env) diffCmd() *cobra.Command {
	var df docFlags
	var file string
	c := &cobra.Command{
		Use:     "diff -f <file|->",
		Short:   "show what applying a file would change",
		Example: lines("  admrl diff -f fleet.yaml", "  cat fleet.yaml | admrl diff -f -"),
		Args:    posArgs(0, 0),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if file == "" {
				return usageErr("usage: admrl diff -f <file|->")
			}
			return e.diff(cmd.Context(), &df, file)
		},
	}
	df.bind(c.Flags(), flagsDoc)
	fileFlag(c, &file)
	return c
}

var deviceAliases = []string{"devices", "dev", "devs"}

// deviceVerb builds `admrl <verb> device <id|name> ...`, the shape of the
// per-device commands. bind adds the flags; run receives the device.
func (e *Env) deviceVerb(verb, groupShort, short, long, example string, args cobra.PositionalArgs, use string,
	bind func(*cobra.Command), run func(cmd *cobra.Command, args []string) error, completion cobra.CompletionFunc) *cobra.Command {
	sub := &cobra.Command{
		Use: use, Short: short, Long: long, Example: example, Aliases: deviceAliases,
		Args: args, RunE: run, ValidArgsFunction: completion,
	}
	if bind != nil {
		bind(sub)
	}
	return group(verb, groupShort, "", example, sub)
}

func (e *Env) moveCmd() *cobra.Command {
	var df docFlags
	var fleet string
	var acks []string
	var hf *heldFlags
	return e.deviceVerb("move", "move a device to another fleet", "move a device to another fleet",
		lines("A move that installs an older OS release or weakens the device's security can be refused.",
			"The refusal lists what the device loses and the --acknowledge value that makes the move."),
		"  admrl move device edge-1 --fleet prod", posArgs(1, 1, "id|name"), "device <id|name> --fleet <id|name>",
		func(c *cobra.Command) {
			df.bind(c.Flags(), flagsDoc)
			c.Flags().StringVar(&fleet, "fleet", "", "target fleet `id|name` (required)")
			mustRegister(c, "fleet", e.completeNamesFlag("fleets"))
			c.Flags().StringSliceVar(&acks, "acknowledge", nil, "accept a loss the move was refused for: os_downgrade, security_downgrade")
			hf = e.bindHeld(c)
		},
		func(cmd *cobra.Command, a []string) error {
			return e.move(cmd.Context(), &df, hf, fleet, acks, a[0])
		},
		e.completeArgs("devices"))
}

func (e *Env) overrideCmd() *cobra.Command {
	var df docFlags
	var sets, unsets stringList
	var expires time.Duration
	var clear bool
	var hf *heldFlags
	return e.deviceVerb("override", "set or clear a sparse override on a device", "set or clear a device override",
		lines("Sends a sparse merge patch: only the fields you give change, and options individually.",
			"Unmentioned fields inherit from the configuration.",
			"",
			"--reset returns a field to its configuration value rather than emptying it; use",
			"--set env.NAME= for a blank value. --clear removes the whole override and its expiry.",
			"",
			"In a multi-service workload address a service as services.<name>.: environment is",
			"services.<name>.env.NAME, other fields services.<name>.image, services.<name>.tty and so on."),
		lines("  admrl override device edge-1 --set env.LOG_LEVEL=debug",
			"  admrl override device edge-1 --set options.exposeDBus=true --expires 2h",
			"  admrl override device edge-1 --set services.web.environment.LOG_LEVEL=debug",
			"  admrl override device edge-1 --reset environment.LOG_LEVEL --reset image",
			"  admrl override device edge-1 --clear"),
		posArgs(1, 1, "id|name"), "device <id|name> [--set k=v...] [--reset path...] [--expires 2h] | --clear",
		func(c *cobra.Command) {
			df.bind(c.Flags(), flagsDoc)
			c.Flags().Var(&sets, "set", "sparse key=value override (env.NAME=v, services.web.env.NAME=v, options.exposeDBus=true, image=...); repeatable; env.NAME= empties a variable")
			c.Flags().Var(&unsets, "reset", "return a path to its configuration value (environment.NAME, options.exposeDBus, image); repeatable")
			c.Flags().Var(&unsets, "unset", "deprecated alias for --reset (inherits, not a blank env value)")
			_ = c.Flags().MarkHidden("unset")
			c.Flags().DurationVar(&expires, "expires", 0, "drop the override after this long (e.g. 2h)")
			c.Flags().BoolVar(&clear, "clear", false, "remove the whole override")
			hf = e.bindHeld(c)
		},
		func(cmd *cobra.Command, a []string) error {
			return e.override(cmd.Context(), &df, hf, sets, unsets, expires, clear, a[0])
		},
		e.completeArgs("devices"))
}

func (e *Env) watchCmd() *cobra.Command {
	var df docFlags
	return e.deviceVerb("watch", "stream changes of a device", "stream condition, workload and progress changes",
		"Streams the device's condition, workload and progress changes until Ctrl-C. A multi-service\n"+
			"workload prints the set state (RUNNING, CRASHING, DEGRADED, ...) and one line per service\n"+
			"when its state, health, restart count or exit code changes.",
		"  admrl watch device edge-1", posArgs(1, 1, "id|name"), "device <id|name>",
		func(c *cobra.Command) { df.bind(c.Flags(), flagsDoc) },
		func(cmd *cobra.Command, a []string) error { return e.watch(cmd.Context(), &df, a[0]) },
		e.completeArgs("devices"))
}

func (e *Env) diagnoseCmd() *cobra.Command {
	var df docFlags
	return e.deviceVerb("diagnose", "show a device's verdict and issues", "verdict and issues",
		"Prints whether the device is online, its workload state, health and the issues found.",
		"  admrl diagnose device edge-1\n  admrl diagnose device edge-1 -o json", posArgs(1, 1, "id|name"), "device <id|name>",
		func(c *cobra.Command) {
			df.bind(c.Flags(), flagsDoc)
			c.Flags().StringVarP(&df.output, "output", "o", "", "output: yaml|json")
			enum(c, "output", "yaml", "json")
		},
		func(cmd *cobra.Command, a []string) error { return e.diagnose(cmd.Context(), &df, a[0]) },
		e.completeArgs("devices"))
}

func (e *Env) stateCmd() *cobra.Command {
	var df docFlags
	var live bool
	return e.deviceVerb("state", "show a device's reported state", "print the device state",
		"Prints the last state the device reported; --live asks the device now.",
		"  admrl state device edge-1\n  admrl state device edge-1 --live -o json", posArgs(1, 1, "id|name"), "device <id|name> [--live]",
		func(c *cobra.Command) {
			df.bind(c.Flags(), flagsDoc)
			c.Flags().StringVarP(&df.output, "output", "o", "", "output: yaml|json")
			c.Flags().BoolVar(&live, "live", false, "ask the device now instead of the last stored state")
			enum(c, "output", "yaml", "json")
		},
		func(cmd *cobra.Command, a []string) error { return e.state(cmd.Context(), &df, live, a[0]) },
		e.completeArgs("devices"))
}

func (e *Env) probeCmd() *cobra.Command {
	var df docFlags
	var sections stringList
	var timeout time.Duration
	return e.deviceVerb("probe", "run diagnostics on a device", "run the device-side diagnostics probe",
		"Asks the device to run its diagnostics now and prints each section's findings.",
		"  admrl probe device edge-1\n  admrl probe device edge-1 --section network --timeout 30s", posArgs(1, 1, "id|name"),
		"device <id|name> [--section s] [--timeout 20s]",
		func(c *cobra.Command) {
			df.bind(c.Flags(), flagsDoc)
			c.Flags().StringVarP(&df.output, "output", "o", "", "output: yaml|json")
			c.Flags().Var(&sections, "section", "only this section (network, time, storage, ...); repeatable")
			c.Flags().DurationVar(&timeout, "timeout", 0, "device-side probe budget (default 20s, max 60s)")
			enum(c, "output", "yaml", "json")
			enum(c, "section", "network", "time", "storage")
		},
		func(cmd *cobra.Command, a []string) error {
			return e.probe(cmd.Context(), &df, sections, timeout, a[0])
		},
		e.completeArgs("devices"))
}

func (e *Env) rollbackCmd2() *cobra.Command {
	var df docFlags
	var to string
	var yes, force bool
	var hf *heldFlags
	return e.deviceVerb("rollback", "switch a device back to its other A/B slot or previous agent", "roll back one device",
		lines("system switches back to the other A/B slot (the device restarts); agent returns to the",
			"previous agent binary (the agent restarts). Without --to the device's own rollback target",
			"is used. To roll back a whole fleet, use 'admrl rollout create --rollback'."),
		"  admrl rollback device edge-1 system\n  admrl rollback device edge-1 agent --to 1.4.2 --yes",
		posArgs(2, 2, "id|name", "system|agent"), "device <id|name> system|agent [--to VERSION] [--force] [--yes]",
		func(c *cobra.Command) {
			df.bind(c.Flags(), flagsDoc)
			c.Flags().StringVar(&to, "to", "", "version to land on (default: what the device reports as its rollback target)")
			c.Flags().BoolVar(&force, "force", false, "roll back even while the workload holds updates (for example a robot on a mission)")
			c.Flags().BoolVar(&yes, "yes", false, "do not ask for confirmation")
			hf = e.bindHeld(c)
		},
		func(cmd *cobra.Command, a []string) error {
			return e.rollbackCmd(cmd.Context(), &df, hf, to, force, yes, a[0], a[1])
		},
		e.completeDeviceThen("system", "agent"))
}

func (e *Env) duplicateGroup(plural, alias string, more ...*cobra.Command) *cobra.Command {
	var f dupFlags
	word := singular(plural)
	sub := &cobra.Command{
		Use:   "duplicate <id|name> --name N",
		Short: "copy a " + word + " under a new name",
		Example: lines(
			"  admrl "+plural+" duplicate prod --name prod-copy",
			"  admrl "+plural+" duplicate prod --name prod-copy --description 'for testing' -o json"),
		Args:              posArgs(1, 1, "id|name"),
		RunE:              func(cmd *cobra.Command, a []string) error { return e.duplicateCmd(cmd.Context(), plural, &f, a[0]) },
		ValidArgsFunction: e.completeArgs(plural),
	}
	f.bind(sub.Flags())
	enum(sub, "output", "yaml", "json")
	verbs := "duplicate"
	for _, m := range more {
		verbs += ", " + m.Name()
	}
	g := group(plural, "work with "+plural+" ("+verbs+")", "", "  admrl "+plural+" duplicate <id|name> --name N", append([]*cobra.Command{sub}, more...)...)
	g.Aliases = []string{alias}
	return g
}

// ---- rollouts ----

func (e *Env) rolloutCmd() *cobra.Command {
	var cf rolloutCreateFlags
	create := &cobra.Command{
		Use:   "create -f <file|->",
		Short: "start a rollout of a fleet's configuration, or a fleet rollback",
		Long: lines(
			"Rolls the configuration pinned in each Fleet document (spec.configuration {id, version})",
			"out to the fleet's devices in stages: --canary devices first, then up to --max-in-flight at",
			"a time, pausing when too many fail or get stuck.",
			"",
			"--soak keeps the converged canary running for a while before the rest follow. Each --gate",
			"names an alert rule: if it fires on a canary device during the soak the rollout pauses, and",
			"'admrl rollout resume' accepts what fired and continues. Gates need --soak.",
			"",
			"With --rollback system|agent the fleet's devices are rolled back instead (system: the other",
			"A/B slot; agent: the previous agent binary) and no spec.configuration is needed."),
		Example: lines(
			"  admrl rollout create -f fleet.yaml --canary 1 --max-in-flight 50 --max-unavailable 2",
			"  admrl rollout create -f fleet.yaml --failure-threshold 0.1 --progress-deadline 30m --watch",
			"  admrl rollout create -f fleet.yaml --soak 15m --gate <alert-rule-id> --watch",
			"  admrl rollout create -f fleet.yaml --dry-run",
			"  admrl rollout create -f fleet.yaml --rollback system --to 1.4.2"),
		Args: posArgs(0, 0),
		RunE: func(cmd *cobra.Command, _ []string) error { return e.rolloutCreate(cmd.Context(), &cf) },
	}
	cf.bind(create.Flags())
	enum(create, "rollback", "system", "agent")
	enum(create, "on-gate-failure", "pause", "rollback")

	var sf rolloutStatusFlags
	status := &cobra.Command{
		Use: "status <id|name>", Aliases: []string{"get"},
		Short:   "show a rollout and its devices",
		Example: "  admrl rollout status upgrade-1\n  admrl rollout status upgrade-1 --watch\n  admrl rollout status upgrade-1 -o json",
		Args:    posArgs(1, 1, "id|name"),
		RunE: func(cmd *cobra.Command, a []string) error {
			return e.rolloutStatus(cmd.Context(), &sf, a[0])
		},
		ValidArgsFunction: e.completeArgs("rollouts"),
	}
	sf.bind(status.Flags())
	enum(status, "output", "yaml", "json")
	sf.hf = e.bindHeld(status)

	action := func(name, short string) *cobra.Command {
		var af rolloutActionFlags
		c := &cobra.Command{
			Use: name + " <id|name>", Short: short,
			Example: "  admrl rollout " + name + " upgrade-1",
			Args:    posArgs(1, 1, "id|name"),
			RunE: func(cmd *cobra.Command, a []string) error {
				return e.rolloutAction(cmd.Context(), name, &af, a[0])
			},
			ValidArgsFunction: e.completeArgs("rollouts"),
		}
		af.bind(c.Flags())
		return c
	}
	g := group("rollout", "create, watch and control rollouts",
		"A rollout moves a fleet to a configuration version in stages and can be paused, resumed,\ncancelled or rolled back.",
		lines("  admrl rollout create -f fleet.yaml --canary 1 --watch", "  admrl rollout status upgrade-1 --watch", "  admrl rollout pause upgrade-1"),
		create, status,
		action("pause", "pause a running rollout"),
		action("resume", "resume a paused rollout"),
		action("cancel", "stop admitting devices to a rollout"),
		action("rollback", "return every admitted device to its previous configuration"))
	g.Aliases = []string{"rollouts"}
	return g
}
