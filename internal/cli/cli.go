// Package cli implements the vpnsplit command line.
package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/UniQlow17/vpnsplit/internal/config"
	"github.com/UniQlow17/vpnsplit/internal/netif"
	"github.com/UniQlow17/vpnsplit/internal/router"
	"github.com/UniQlow17/vpnsplit/internal/tui"
)

const usage = `vpnsplit - corp traffic through the corp VPN, chosen sites past every VPN, the rest through the home VPN

  vpnsplit [menu] [--no-resize] [--no-tray]  interactive menu (default); keys: digit = run the item, ? help, q quit.
                                 The window is enlarged to fit the menu where the terminal allows it
                                 (classic Windows console, xterm, iTerm2, Terminal.app) and put back
                                 at the end; --no-resize or VPNSPLIT_NO_RESIZE=1 leaves it alone.
                                 Windows: the program logo in the notification area, with a grey, green or red badge (switch, show window, exit),
                                 key m hides a classic console window into it; --no-tray or VPNSPLIT_NO_TRAY=1 switches it off
  vpnsplit list                  show network adapters and the VPN clients behind them
  vpnsplit init                  choose corp / home VPN (default: detect automatically)
  vpnsplit add <cidr|ip|domain|mask|AS>...   send these to the corp VPN
                                 (AS49675 = every network the AS announces, from RIPE)
  vpnsplit add --direct <cidr|ip|domain|mask>...  send these past every VPN (Wi-Fi/Ethernet)
  vpnsplit add --home <cidr|ip|domain>...         send these into the home VPN (when the rest goes direct; masks are ignored)
  vpnsplit remove [--direct|--home] <cidr|ip|domain|mask>...
  vpnsplit rules                 show current rules
  vpnsplit import <file>         add the rules of a rules file (from export or someone else)
  vpnsplit export [file]         write the rules as a rules file (stdout by default)
  vpnsplit set <key> <value>     corp | home (auto, client or adapter name),
                                 corp-dns | corp-gateway ("none" clears),
                                 rest (home = through the home VPN, direct = past every VPN,
                                 keep = as the VPN client set it up), split-dns (yes/no, ...),
                                 home-default (old name: yes = rest home, no = rest keep)
  vpnsplit apply                 add routes and leave them in place (needs admin/root)
  vpnsplit watch                 keep routes in sync when VPNs connect, switch or disconnect;
                                 routes stay after Ctrl+C
  vpnsplit run                   like watch, but a session: everything is removed when it ends
                                 (SIGINT/SIGTERM/SIGHUP, console closed), or by the next start
                                 if it was killed; for scripts and services
  vpnsplit recover               finish what a run that was killed left: remove its routes, rules and DNS
                                 entries from the journal and compare with the state before that run;
                                 applies nothing, leaves apply/watch routes alone (needs admin/root)
  vpnsplit install-recover [--remove]
                                 install (or remove) the job that runs "vpnsplit recover" at every start
                                 of the computer: a Task Scheduler task (SYSTEM), a systemd unit, a
                                 LaunchDaemon. Done only by this command, never on its own. The program
                                 and all of its directories must be closed to ordinary users (Program
                                 Files, /usr/local/bin owned by root), else nothing is installed
  vpnsplit install-desktop [--remove]
                                 install (or remove) the desktop icon of the current user: vpnsplit.app
                                 in ~/Applications on macOS, a .desktop file and an icon on Linux.
                                 Windows already carries the icon in vpnsplit.exe. No admin rights
  vpnsplit status                show what is connected and what vpnsplit added
  vpnsplit diff                  show how routes, rules and DNS entries differ from the state
                                 before vpnsplit started, and whose each difference is
  vpnsplit reset [--purge] [--force]
                                 remove ALL routes added by this tool and restore original
                                 routing (--purge also deletes config.json; --force removes
                                 the journal's routes even if it thinks the computer was
                                 restarted since)
  vpnsplit version

Only routes created by vpnsplit are ever touched; the system default route
and the VPN clients' own routes are never modified.`

// Run executes the command line and returns the process exit code.
func Run(args []string, version string) int {
	if err := run(args, version); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

func run(args []string, version string) error {
	cmd, rest := "menu", []string(nil)
	if len(args) > 0 {
		cmd, rest = args[0], args[1:]
	}
	if len(args) > 0 && (args[0] == "--no-resize" || args[0] == "--no-tray") { // the menu is the default command
		cmd, rest = "menu", args
	}
	switch cmd {
	case "menu":
		opts, err := parseMenu(rest)
		if err != nil {
			return err
		}
		relaunched, err := relaunchMenuElevated(rest)
		if err != nil {
			return err
		}
		if relaunched {
			return nil
		}
		return tui.Run(opts)
	case "list":
		return cmdList(os.Stdout)
	case "init":
		return cmdInit(os.Stdin, os.Stdout)
	case "add", "remove":
		return cmdRules(cmd, rest)
	case "rules":
		return cmdRulesShow()
	case "import":
		return cmdImport(rest)
	case "export":
		return cmdExport(rest)
	case "set":
		return cmdSet(rest)
	case "apply":
		return needAdmin(cmdApply)
	case "watch":
		return needAdmin(func() error { return cmdSync(config.ModePersistent) })
	case "run":
		return needAdmin(func() error { return cmdSync(config.ModeSession) })
	case "recover":
		return needAdmin(func() error { return cmdRecover(os.Stdout) })
	case "install-recover":
		return needAdmin(func() error { return cmdInstallRecover(rest, os.Stdout) })
	case "install-desktop":
		return cmdInstallDesktop(rest, version, os.Stdout)
	case "status":
		return cmdStatus()
	case "diff":
		return cmdDiff(os.Stdout)
	case "reset":
		o, err := parseReset(rest)
		if err != nil {
			return err
		}
		return needAdmin(func() error { return cmdReset(router.NewManager(), o, os.Stdout) })
	case "version", "--version", "-v":
		fmt.Println("vpnsplit", version)
		return nil
	case "help", "--help", "-h":
		fmt.Println(usage)
		return nil
	default:
		fmt.Println(usage)
		return fmt.Errorf("unknown command %q", cmd)
	}
}

// loadConfig loads the config and tells about every value dropped as invalid.
func loadConfig() (*config.Config, error) {
	cfg, warns, err := config.LoadChecked()
	printWarnings(warns)
	return cfg, err
}

func printWarnings(warns []string) {
	for _, w := range warns {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
}

func needAdmin(f func() error) error {
	if !router.IsPrivileged() {
		return fmt.Errorf("administrator rights required: %s", router.PrivHint)
	}
	return f()
}

func cmdList(w io.Writer) error {
	ifs, err := netif.List()
	if err != nil {
		return err
	}
	for _, i := range ifs {
		state := "down"
		if i.Up {
			state = "up"
		}
		fmt.Fprintf(w, "%-12s %-5s %-9s %-20s %-16s %s\n", i.Name, state, i.Kind, i.Provider, strings.Join(i.Addrs, ","), i.Desc)
	}
	fmt.Fprintln(w, "\nkind: corp? = corporate VPN, vpn = other tunnel; the client name is detected from the app behind the adapter")
	if !router.IsPrivileged() {
		fmt.Fprintln(w, "tip: some VPN clients are recognised reliably only with admin rights (", router.PrivHint, ")")
	}
	return nil
}

// selector is what gets saved for an adapter: the VPN client name when it is
// known (it survives reconnects onto another adapter), else the adapter name.
func selector(i netif.Info) string {
	if i.Provider != "" {
		return i.Provider
	}
	return i.Name
}

func cmdInit(r io.Reader, w io.Writer) error {
	ifs, err := netif.List()
	if err != nil {
		return err
	}
	var vpns []netif.Info
	for _, i := range ifs {
		if i.Connected() && (i.Kind == netif.KindCorp || i.Kind == netif.KindVPN) {
			vpns = append(vpns, i)
		}
	}
	in := bufio.NewReader(r)
	pick := func(title string, hint netif.Kind) (string, error) {
		fmt.Fprintf(w, "\n%s\n", title)
		fmt.Fprintf(w, "    0) auto: detect the connected VPN every time (recommended)\n")
		for n, i := range vpns {
			mark := " "
			if i.Kind == hint {
				mark = "*"
			}
			fmt.Fprintf(w, " %s %2d) %-28s %s\n", mark, n+1, i.Label(), strings.Join(i.Addrs, ","))
		}
		fmt.Fprint(w, "number, VPN client or adapter name [0]: ")
		line, _ := in.ReadString('\n')
		line = strings.TrimSpace(line)
		if n, e := strconv.Atoi(line); e == nil && n >= 1 && n <= len(vpns) {
			return selector(vpns[n-1]), nil
		}
		if line == "" || line == "0" {
			return netif.Auto, nil
		}
		return line, nil
	}
	cfg, err := loadConfig()
	if err != nil {
		cfg = config.New()
	}
	if cfg.Corp, err = pick("CORPORATE VPN, * = looks corporate:", netif.KindCorp); err != nil {
		return err
	}
	if cfg.Home, err = pick("HOME VPN, * = looks like a home VPN:", netif.KindVPN); err != nil {
		return err
	}
	if cfg.Corp == cfg.Home && !netif.IsAuto(cfg.Corp) {
		return fmt.Errorf("corp and home VPN must differ")
	}
	if err := config.Save(cfg); err != nil {
		return err
	}
	fmt.Fprintln(w, "\nsaved. Next: vpnsplit add 10.0.0.0/8 corp.example.com ; vpnsplit add --direct bank.example.ru ; sudo vpnsplit apply")
	return nil
}

func cmdRules(op string, items []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	kind := config.DestCorp
	for len(items) > 0 && (items[0] == "--direct" || items[0] == "--home") {
		kind = strings.TrimPrefix(items[0], "--")
		items = items[1:]
	}
	if len(items) == 0 {
		return fmt.Errorf("usage: vpnsplit %s [--direct|--home] <cidr|ip|domain>...", op)
	}
	if op == "add" && !slices.Contains(cfg.Kinds(), kind) {
		return fmt.Errorf("--%s rules have no meaning while the rest of the traffic is set to %q (%s); change it first: vpnsplit set rest <home|direct|keep>",
			kind, cfg.Rest, restWhy(cfg.Rest, kind))
	}
	nets, domains := cfg.ListsOf(kind)
	for _, it := range items {
		isNet, v, err := config.NormalizeRule(it)
		if err != nil {
			return err
		}
		list := domains
		if isNet {
			list = nets
		}
		if op == "add" {
			*list = config.AddUnique(*list, v)
		} else {
			var found bool
			if *list, found = config.RemoveVal(*list, v); !found {
				fmt.Printf("%s: not in rules\n", v)
			}
		}
	}
	if err := config.Save(cfg); err != nil {
		return err
	}
	fmt.Println("saved. Run `vpnsplit apply` to activate (watch and the menu's auto mode pick it up by themselves).")
	return nil
}

// restWhy says why a kind of rules does not matter with a setting of the rest.
func restWhy(rest, kind string) string {
	switch {
	case rest == config.RestDirect && kind == config.DestDirect:
		return "everything else goes direct anyway"
	case rest == config.RestHome && kind == config.DestHome:
		return "everything else goes into the home VPN anyway"
	}
	return "not applicable"
}

func cmdRulesShow() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	fmt.Printf("rest of the traffic: %s\n", config.RestLabel(cfg.Rest, false))
	for _, k := range cfg.Kinds() {
		nets, domains := cfg.ListsOf(k)
		fmt.Printf("%-7s networks: %s\n", k, strings.Join(*nets, ", "))
		fmt.Printf("%-7s domains:  %s\n", k, strings.Join(*domains, ", "))
	}
	for _, k := range []string{config.DestDirect, config.DestHome} {
		if nets, domains := cfg.ListsOf(k); !slices.Contains(cfg.Kinds(), k) && len(*nets)+len(*domains) > 0 {
			fmt.Printf("(%d %s rules are kept but not applied with this setting of the rest)\n", len(*nets)+len(*domains), k)
		}
	}
	return nil
}

func cmdImport(a []string) error {
	if len(a) != 1 {
		return fmt.Errorf("usage: vpnsplit import <file>")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(a[0])
	if err != nil {
		return err
	}
	added, errs := cfg.ImportRules(string(b))
	for _, e := range errs {
		fmt.Println("  skipped:", e)
	}
	if err := config.Save(cfg); err != nil {
		return err
	}
	fmt.Printf("imported %d new rules. Run `vpnsplit apply` to activate (watch and the menu's auto mode pick it up by themselves).\n", added)
	return nil
}

func cmdExport(a []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if len(a) == 0 {
		fmt.Print(cfg.ExportRules())
		return nil
	}
	return config.WriteUserFile(a[0], []byte(cfg.ExportRules()))
}

func cmdSet(a []string) error {
	if len(a) != 2 {
		return fmt.Errorf("usage: vpnsplit set <corp|home|corp-dns|corp-gateway|rest|split-dns|home-default> <value>")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	val := a[1]
	if val == "none" {
		val = ""
	}
	switch a[0] {
	case "corp", "home":
		if val != "" && !config.ValidIface(val) {
			return fmt.Errorf("invalid %s value %q", a[0], val)
		}
		if a[0] == "corp" {
			cfg.Corp = val
		} else {
			cfg.Home = val
		}
	case "corp-dns", "corp-gateway":
		if val != "" {
			ip, err := config.ParseIPv4(val)
			if err != nil {
				return fmt.Errorf("%s: %w", a[0], err)
			}
			val = ip
		}
		if a[0] == "corp-dns" {
			cfg.CorpDNS = val
		} else {
			cfg.CorpGateway = val
		}
	case "rest":
		r, err := config.ParseRest(a[1])
		if err != nil {
			return err
		}
		cfg.Rest = r
	case "home-default", "split-dns":
		b, err := config.ParseBool(a[1])
		if err != nil {
			return fmt.Errorf("%s: %w", a[0], err)
		}
		if a[0] == "home-default" {
			cfg.Rest = config.RestKeep
			if b {
				cfg.Rest = config.RestHome
			}
		} else {
			cfg.SplitDNS = b
		}
	default:
		return fmt.Errorf("unknown key %q", a[0])
	}
	if err := config.Save(cfg); err != nil {
		return err
	}
	if a[0] == "rest" || a[0] == "home-default" {
		fmt.Printf("rest of the traffic: %s. Rules that matter now: %s\n", config.RestLabel(cfg.Rest, false), strings.Join(cfg.Kinds(), ", "))
	}
	return nil
}

func cmdStatus() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	e := router.Detect(cfg)
	line := func(role, sel string, ok bool, i netif.Info) {
		got := "not connected"
		if ok {
			got = i.Label()
		}
		fmt.Printf("%s: %-14s -> %s\n", role, sel, got)
	}
	line("corp", cfg.Corp, e.CorpOK, e.Corp)
	if e.HomeProxy {
		fmt.Println("home: auto -> Windows system proxy")
	} else {
		line("home", cfg.Home, e.HomeOK, e.Home)
	}
	if e.GWOK {
		fmt.Printf("direct: %s via %s\n", e.GW.Iface, e.GW.Router)
	} else {
		fmt.Println("direct: no Wi-Fi/Ethernet gateway found")
	}
	fmt.Printf("corp-dns=%q corp-gateway=%q rest=%s split-dns=%v\n", cfg.CorpDNS, cfg.CorpGateway, cfg.Rest, cfg.SplitDNS)
	if lvl, text := router.V6Status(cfg, e); lvl == router.V6Leaks {
		fmt.Println("!!! " + text)
	} else if lvl == router.V6Info {
		fmt.Println(text)
	}
	st, warns, jstatus := config.LoadStateStatus()
	printWarnings(warns)
	if n := config.LegacyNote(false); n != "" {
		printWarnings([]string{n})
	}
	printDiagnostics(os.Stdout, router.Diagnose(cfg, e, st))
	switch jstatus {
	case config.JournalDenied:
		fmt.Printf("journal of applied routes: available only with administrator rights (%s); what is applied is unknown\n", router.PrivHint)
		return nil
	case config.JournalUnreadable:
		fmt.Println("journal of applied routes: cannot be read (see the warnings above); what is applied is unknown")
		return nil
	}
	printOwner(os.Stdout, st)
	if e.ProxyApplied(st) {
		fmt.Println("Windows proxy bypass rules are applied")
	}
	printLastSession(os.Stdout)
	fmt.Printf("routes owned by vpnsplit: %d\n", len(st.Routes))
	for _, r := range st.Routes {
		fmt.Printf("  %-18s -> %-6s %s\n", r.Dest, r.Via, r.Iface)
	}
	for _, r := range st.Rules {
		fmt.Printf("  rule: lookup %d pref %d\n", r.Table, r.Pref)
	}
	for _, p := range st.Resolvers {
		fmt.Printf("  dns file %s\n", p)
	}
	if apply, _ := router.Sync(cfg, e, st); apply && !st.Empty() {
		fmt.Println("connections or rules changed since the last apply: run apply again (or use watch)")
	}
	return nil
}

// parseReset reads the flags of `reset`.
func parseReset(args []string) (resetOpts, error) {
	var o resetOpts
	for _, a := range args {
		switch a {
		case "--purge":
			o.purge = true
		case "--force":
			o.force = true
		default:
			return o, fmt.Errorf("usage: vpnsplit reset [--purge] [--force] (unknown argument %q)", a)
		}
	}
	return o, nil
}

// printDiagnostics lists what the diagnostics found around the setup: one line
// per finding with its level and code, and what to do about it.
func printDiagnostics(w io.Writer, list []router.Diag) {
	if len(list) == 0 {
		return
	}
	fmt.Fprintf(w, "diagnostics: %s\n", router.DiagSummary(list, false))
	for _, d := range list {
		fmt.Fprintf(w, "  [%s] %s: %s\n", d.Level, d.Code, d.Text(false))
		if a := d.Advice(false); a != "" {
			fmt.Fprintf(w, "      -> %s\n", a)
		}
	}
}
