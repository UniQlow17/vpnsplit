package tui

import (
	"strings"
	"testing"

	"github.com/UniQlow17/vpnsplit/internal/config"
	"github.com/UniQlow17/vpnsplit/internal/router"
)

func TestNetworkChangesListEachEntryInPlainLanguage(t *testing.T) {
	b := router.Baseline{Checked: true, Live: true, Extra: []router.BaseDiff{
		{Kind: "route", Text: "127.255.255.255/32 dev happ-xray metric 256 proto 2", Who: "adapter happ-xray / client Happ"},
		{Kind: "route", Text: "255.255.255.255/32 dev happ-xray metric 256 proto 2", Who: "adapter happ-xray / client Happ"},
		{Kind: "dns", Text: `. servers 172.19.0.2 comment "vpnsplit"`, Ours: true},
	}}
	lines := networkChangeLines(b, &config.State{Mode: config.ModeSession})
	text := strings.Join(lines, "\n")
	for _, want := range []string{"Всего изменений: 3", "Добавлено vpnsplit: 1", "Другие изменения: 2", "DNS для всех доменов: 172.19.0.2", "Маршрут к 127.255.255.255 через адаптер «happ-xray»", "VPN-клиент: Happ", "при выходе из текущего сеанса"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in %s", want, text)
		}
	}
	count := 0
	for _, line := range lines {
		if strings.HasPrefix(line, "  - ") {
			count++
		}
	}
	if count != 3 {
		t.Fatalf("expected one bullet per change: %v", lines)
	}
	for _, technical := range []string{"metric 256", "proto 2", "comment", " <- "} {
		if strings.Contains(text, technical) {
			t.Fatalf("technical clutter %q: %s", technical, text)
		}
	}
}

func TestNetworkChangesExplainRetentionAndIncompleteChecks(t *testing.T) {
	b := router.Baseline{Checked: true, Live: true, Extra: []router.BaseDiff{{Kind: "route", Text: "192.0.2.0/24 dev VPN Adapter metric 3", Ours: true}}}
	text := strings.Join(networkChangeLines(b, &config.State{Mode: config.ModePersistent}), "\n")
	if !strings.Contains(text, "Сохраняются после выхода") || strings.Contains(text, "при выходе из текущего сеанса") {
		t.Fatal(text)
	}
	b.ReportOnly, b.Cut, b.Approx = true, true, true
	text = strings.Join(networkChangeLines(b, &config.State{Mode: config.ModeSession}), "\n")
	for _, want := range []string{"Только просмотр", "Проверка не завершена", "Сравнение приблизительное", "VPN Adapter"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q: %s", want, text)
		}
	}
	if strings.Contains(text, "попробует убрать") {
		t.Fatal("report-only promises cleanup")
	}
	b.ReportOnly, b.Live = false, false
	b.Missing = []router.BaseDiff{{Kind: "dns", Text: "example.test servers 192.0.2.53"}}
	text = strings.Join(networkChangeLines(b, nil), "\n")
	if !strings.Contains(text, "Не удалось убрать") || !strings.Contains(text, "Было до запуска, сейчас отсутствует: 1") {
		t.Fatal(text)
	}
}
