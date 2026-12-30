package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProxyBypassJournal(t *testing.T) {
	entry := ProxyBypass{SID: "S-1-5-21-1-2-3-1001", Before: "<local>", After: "<local>;intranet.example"}
	data, err := json.Marshal(&State{ProxyBypass: &entry})
	if err != nil {
		t.Fatal(err)
	}
	state, warnings, err := parseState(data)
	if err != nil || len(warnings) > 0 || state.Empty() || state.ProxyBypass == nil || *state.ProxyBypass != entry {
		t.Fatalf("proxy bypass journal did not round-trip: state=%+v warnings=%v err=%v", state, warnings, err)
	}
	if warnings := state.trustLegacy(); !state.Empty() || len(warnings) != 1 {
		t.Fatalf("legacy journal retained proxy bypass: state=%+v warnings=%v", state, warnings)
	}
}

func TestProxyBypassJournalRejectsInvalidEntry(t *testing.T) {
	for _, entry := range []ProxyBypass{
		{SID: "S-1-5-21-4294967296", After: "intranet.example"},
		{SID: "S-1-5-21-1/other", After: "intranet.example"},
		{SID: "S-1-5-21-1-2-3-1001", After: "intranet.example\x00"},
		{SID: "S-1-5-21-1-2-3-1001", After: strings.Repeat("x", MaxProxyBypassBytes+1)},
		{SID: "S-1-5-21-1-2-3-1001", Before: "<local>", After: "<local>"},
	} {
		state := &State{ProxyBypass: &entry}
		if warnings := state.Sanitize(); !state.Empty() || len(warnings) != 1 {
			t.Fatal("invalid proxy bypass entry survived sanitization")
		}
	}
}
