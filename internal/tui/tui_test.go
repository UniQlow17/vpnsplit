package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/UniQlow17/vpnsplit/internal/config"
	"github.com/UniQlow17/vpnsplit/internal/netif"
	"github.com/UniQlow17/vpnsplit/internal/router"
	"github.com/UniQlow17/vpnsplit/internal/termsize"
)

func TestConsoleResizePublishesChangedDimensions(t *testing.T) {
	m := testModel()
	m.width, m.height = 100, 30
	size := termsize.Size{Cols: 74, Rows: 19}
	m.consoleSize = func() (termsize.Size, bool) { return size, true }
	next, cmd := m.Update(tickMsg(time.Now()))
	m = next.(model)
	batch, ok := cmd().(tea.BatchMsg)
	if !ok || len(batch) != 2 {
		t.Fatal("resize must be delivered along with the next tick")
	}
	msg, ok := batch[1]().(tea.WindowSizeMsg)
	if !ok || msg.Width != size.Cols || msg.Height != size.Rows {
		t.Fatalf("resize message = %+v", msg)
	}
	next, _ = m.Update(msg)
	m = next.(model)
	_, cmd = m.Update(tickMsg(time.Now()))
	if _, ok := cmd().(tickMsg); !ok {
		t.Fatal("unchanged dimensions should only schedule the next tick")
	}
}

func TestHomeProxyStatus(t *testing.T) {
	m := testModel()
	m.on = true
	m.routes = 0
	m.env.HomeOK = false
	m.env.Ifs = nil
	m.diags = []router.Diag{{Code: "PROXY_ON", Level: router.DiagWarn}}
	for _, check := range []struct{ frame, want string }{
		{m.diagram(), "прокси, нужен TUN"},
		{strings.Join(m.compactDiagram(), "\n"), "прокси, нужен TUN"},
		{strings.Join(m.statusRows(), "\n"), "ждёт TUN"},
		{strings.Join(m.statusLines(), "\n"), "системный прокси включён"},
	} {
		if !strings.Contains(ansi.Strip(check.frame), check.want) {
			t.Errorf("expected %q in %q", check.want, ansi.Strip(check.frame))
		}
	}
	m.env.HomeOK = true
	if strings.Contains(ansi.Strip(m.diagram()), "нужен TUN") {
		t.Fatal("a connected HOME adapter must take precedence")
	}
	m.env.HomeOK, m.env.HomeProxy = false, true
	scheme := ansi.Strip(m.diagram())
	if !strings.Contains(scheme, "системный прокси") || strings.Contains(scheme, "нужен TUN") {
		t.Fatalf("detected HOME proxy was not displayed: %q", scheme)
	}
}

func isolateSelectorConfig(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for _, key := range []string{"APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "HOME", "USERPROFILE"} {
		t.Setenv(key, dir)
	}
}

func TestAutoSelectionPersistsAcrossRefreshAndRestart(t *testing.T) {
	isolateSelectorConfig(t)
	m := testModel()
	m.sc = scPick
	stale := *m.cfg
	if err := config.Save(m.cfg); err != nil {
		t.Fatal(err)
	}
	m.choose(netif.Auto)
	saved, err := config.Load()
	if err != nil || saved.Corp != netif.Auto || saved.Home != "home0" {
		t.Fatalf("first selection not persisted: %+v %v", saved, err)
	}
	// A status read from before the save arrives between the two choices.
	updated, cmd := m.update(statusMsg{cfg: &stale})
	m = updated.(model)
	if cmd == nil || m.cfg.Corp != netif.Auto || m.pickStep != 1 {
		t.Fatal("stale refresh replaced saved auto selection")
	}
	m.choose(netif.Auto)
	saved, err = config.Load()
	if err != nil || saved.Corp != netif.Auto || saved.Home != netif.Auto {
		t.Fatalf("restart lost auto: %+v %v", saved, err)
	}
	// A later save of unrelated settings must retain the selectors.
	saved.SplitDNS = !saved.SplitDNS
	if err := config.Save(saved); err != nil {
		t.Fatal(err)
	}
	reloaded, err := config.Load()
	if err != nil || reloaded.Corp != netif.Auto || reloaded.Home != netif.Auto {
		t.Fatalf("unrelated save lost auto: %+v %v", reloaded, err)
	}
}

func TestSelectionSaveFailureKeepsChoiceAndShowsError(t *testing.T) {
	isolateSelectorConfig(t)
	dir, err := config.Dir()
	if err != nil {
		t.Fatal(err)
	}
	// A directory at the destination makes atomic replacement fail.
	if err := os.Mkdir(filepath.Join(dir, "config.json"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, step := range []int{0, 1} {
		m := testModel()
		m.sc, m.pickStep = scPick, step
		m.choose(netif.Auto)
		if m.cfg.Corp != "corp0" || m.cfg.Home != "home0" || m.pickStep != step || m.sc != scPick || m.configGeneration != 0 {
			t.Fatal("failed save accepted selection")
		}
		if !strings.Contains(m.flash, "Ошибка сохранения") {
			t.Fatalf("save error hidden: %q", m.flash)
		}
	}
}

func testModel() model {
	return model{
		cfg:   &config.Config{Corp: "corp0", Home: "home0", Networks: []string{"10.0.0.0/8"}, Domains: []string{"a.example.com"}},
		ifs:   []netif.Info{{Name: "home0", Up: true, Kind: netif.KindVPN}},
		input: newInput(),
	}
}

// Every screen must render, and the menu must show the hint of the selected item.
func TestViewAllScreens(t *testing.T) {
	for _, sc := range []screen{scMenu, scBusy, scResult, scConfirm, scPick, scRules, scAdvanced, scHelp, scDiag} {
		m := testModel()
		m.sc = sc
		if v := m.View(); v == "" {
			t.Errorf("screen %d rendered nothing", sc)
		}
	}
	for i, it := range menuItems {
		m := testModel()
		m.cursor = i
		v := m.View()
		first := strings.Fields(it.Hint)[0]
		if !strings.Contains(v, first) {
			t.Errorf("menu item %d: hint not shown (looked for %q)", i, first)
		}
	}
}

// A digit starts the item with that number at once; the keys ? and q are help and exit.
func TestDigitsStartItems(t *testing.T) {
	m := testModel()
	for k, want := range map[string]screen{"2": scRules, "3": scDiag, "4": scAdvanced} {
		got, _ := m.updateKeys(keyMsg(k))
		if gm := got.(model); gm.sc != want {
			t.Errorf("key %s: screen %d, want screen %d", k, gm.sc, want)
		}
	}
	// 1 is the switch: without rights it explains and does nothing
	got, cmd := m.updateKeys(keyMsg("1"))
	if gm := got.(model); cmd != nil || gm.on || gm.sc != scMenu || gm.flash == "" {
		t.Errorf("key 1 without rights: on=%v sc=%d cmd=%v flash=%q", gm.on, gm.sc, cmd, gm.flash)
	}
	// a digit beyond the items does nothing
	if got, cmd := m.updateKeys(keyMsg("9")); cmd != nil || got.(model).sc != scMenu {
		t.Error("digit 9 must do nothing")
	}
	got, _ = m.updateKeys(keyMsg("?"))
	if got.(model).sc != scHelp {
		t.Error("? must open the help")
	}
	if _, cmd := m.updateKeys(keyMsg("q")); cmd == nil {
		t.Error("q must quit")
	}
	for _, k := range []string{"0", "8"} {
		if got, cmd := m.updateKeys(keyMsg(k)); cmd != nil || got.(model).sc != scMenu {
			t.Errorf("key %s must do nothing", k)
		}
	}
}

func keyMsg(s string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

// Rules start with the action rows; enter on a rule asks before deleting it.
func TestRulesAddAndDelete(t *testing.T) {
	m := testModel()
	m.sc = scRules
	got, _ := m.updateKeys(keyMsg("enter"))
	if mm := got.(model); !mm.inputting || mm.purpose != "rule" {
		t.Fatalf("enter on row 0 must ask for a corp rule, got inputting=%v purpose=%q", mm.inputting, mm.purpose)
	}
	m.cursor = 1
	got, _ = m.updateKeys(keyMsg("enter"))
	if mm := got.(model); mm.purpose != "direct" {
		t.Fatalf("enter on row 1 must ask for a direct rule, got %q", mm.purpose)
	}
	m.cursor = m.ruleRows()
	got, _ = m.updateKeys(keyMsg("enter"))
	mm := got.(model)
	if !mm.delAsk || len(mm.cfg.Networks) != 1 {
		t.Fatal("enter on a rule must ask first, not delete")
	}
	got, _ = mm.updateKeys(keyMsg("n"))
	if mm = got.(model); mm.delAsk || len(mm.cfg.Networks) != 1 {
		t.Fatal("any other key must cancel the delete")
	}
}

// A mask typed in the menu is stored as a mask, not collapsed to a host name.
func TestMenuAddsMask(t *testing.T) {
	m := testModel()
	m.sc = scRules
	m.cursor = 1
	got, _ := m.updateKeys(keyMsg("enter"))
	m = got.(model)
	if !m.inputting || m.purpose != "direct" {
		t.Fatalf("direct add: inputting=%v purpose=%q", m.inputting, m.purpose)
	}
	m.input.SetValue("*.example.net")
	got, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = got.(model)
	if len(m.cfg.DirectDomains) != 1 || m.cfg.DirectDomains[0] != "*.example.net" {
		t.Fatalf("direct domains = %v", m.cfg.DirectDomains)
	}
	if !strings.Contains(m.flash, "*.example.net") {
		t.Errorf("flash = %q", m.flash)
	}
}

func plain(lines []string) string { return ansi.Strip(strings.Join(lines, "\n")) }

func TestStatusWithoutRightsSaysJournalIsAdminOnly(t *testing.T) {
	m := testModel()
	m.st = &config.State{}
	m.journal = config.JournalDenied
	got := plain(m.statusLines())
	if !strings.Contains(got, "журнал доступен только с правами администратора") {
		t.Errorf("no explanation:\n%s", got)
	}
	if strings.Contains(got, "ничего — нажмите") {
		t.Errorf("claims nothing is applied:\n%s", got)
	}
}

func TestWarningsAreFlashedOnceAndListed(t *testing.T) {
	m := testModel()
	m.st = &config.State{}
	m.warns = []string{`config: domains: rule "bad domain" dropped: x`, "journal: something"}
	m.flashWarnings()
	if !strings.Contains(m.flash, "bad domain") || !strings.Contains(m.flash, "ещё 1") {
		t.Errorf("flash = %q", m.flash)
	}
	m.flash = ""
	m.flashWarnings() // the same set again: no new flash
	if m.flash != "" {
		t.Errorf("flashed twice: %q", m.flash)
	}
	got := plain(m.statusLines())
	if !strings.Contains(got, "Предупреждения") || !strings.Contains(got, "bad domain") || !strings.Contains(got, "config.json.bak") {
		t.Errorf("warnings not listed:\n%s", got)
	}
}

func TestStatusListsEnvironmentFindings(t *testing.T) {
	m := testModel()
	m.st = &config.State{}
	if m.diagIndicator() != "" {
		t.Error("an indicator without findings")
	}
	if got := plain(m.statusLines()); !strings.Contains(got, "замечаний нет") {
		t.Error("a section without findings must say there are none")
	}
	m.diags = []router.Diag{
		{Code: "GPO_NRPT", Level: router.DiagDanger, TextRU: "политика задаёт NRPT", TextEN: "x", AdviceRU: "используйте IP"},
		{Code: "CORP_ONLINK", Level: router.DiagInfo, TextRU: "нет next hop", TextEN: "y"},
	}
	got := plain(m.statusLines())
	for _, w := range []string{"Окружение: 1 опасно, 1 заметок", "[опасно] GPO_NRPT", "политика задаёт NRPT", "-> используйте IP", "[инфо] CORP_ONLINK"} {
		if !strings.Contains(got, w) {
			t.Errorf("no %q in:\n%s", w, got)
		}
	}
	if ind := ansi.Strip(m.diagIndicator()); !strings.Contains(ind, "1 опасно") {
		t.Errorf("indicator %q", ind)
	}
	if rows := plain(m.statusRows()); !strings.Contains(rows, "окружение:") {
		t.Errorf("not in the status line: %q", rows)
	}
}

func TestHeaderExplainsConnectedButUnselectedVPN(t *testing.T) {
	m := testModel()
	m.width = 110
	happ := netif.Info{Name: "happ-xray", Provider: "Happ", Kind: netif.KindVPN, Up: true, Addrs: []string{"172.19.0.1"}}
	m.env = router.Env{Ifs: []netif.Info{happ}}
	notes := m.vpnSelectionNotes()
	if len(notes) != 1 || !strings.Contains(notes[0], "Happ (happ-xray)") || !strings.Contains(notes[0], "home0") {
		t.Fatalf("missing selector mismatch explanation: %v", notes)
	}
	header := ansi.Strip(strings.Join(m.statusRows(), "\n"))
	if !strings.Contains(header, "Happ") {
		t.Fatalf("connected VPN absent from header: %s", header)
	}
	if m.env.HomeOK || m.cfg.Home != "home0" {
		t.Fatal("rendering changed the routing selection")
	}
	m.cfg.Home = "auto"
	if notes := m.vpnSelectionNotes(); len(notes) != 0 {
		t.Fatalf("auto selector warned: %v", notes)
	}
	m.cfg.Home = "Happ"
	m.env.Home, m.env.HomeOK = happ, true
	if notes := m.vpnSelectionNotes(); len(notes) != 0 {
		t.Fatalf("selected connected VPN warned: %v", notes)
	}
	m.env.HomeOK = false
	m.env.Corp, m.env.CorpOK = happ, true
	if notes := m.vpnSelectionNotes(); len(notes) != 0 {
		t.Fatalf("corporate adapter offered as home: %v", notes)
	}
}
