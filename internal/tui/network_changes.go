package tui

import (
	"fmt"
	"strings"

	"github.com/UniQlow17/vpnsplit/internal/config"
	"github.com/UniQlow17/vpnsplit/internal/router"
)

// Keep the detailed OS representation in the CLI report; the menu explains
// ownership and consequences before listing each individual change.
func networkChangeLines(b router.Baseline, state *config.State) []string {
	out := []string{fmt.Sprintf("Всего изменений: %d", b.Differences())}
	if b.ReportOnly {
		out = append(out, "Только просмотр: по результатам этой проверки ничего не удаляется.")
	}
	if b.Approx {
		out = append(out, "Сравнение приблизительное: часть изменений уже была применена при запуске.")
	}
	if b.Cut {
		out = append(out, "Проверка не завершена: показаны не все изменения.")
	}
	var ours, other []router.BaseDiff
	for _, d := range b.Extra {
		if d.Ours {
			ours = append(ours, d)
		} else {
			other = append(other, d)
		}
	}
	group := func(title string, ds []router.BaseDiff, explanation string) {
		if len(ds) == 0 {
			return
		}
		out = append(out, "", fmt.Sprintf("%s: %d", title, len(ds)))
		if explanation != "" {
			out = append(out, explanation)
		}
		for _, d := range ds {
			out = append(out, "  - "+simpleNetworkChange(d))
		}
	}
	oursTitle, oursNote := "Добавлено vpnsplit", ""
	switch {
	case b.ReportOnly:
		oursNote = "Оставлено без изменений: проверка работает только в режиме просмотра."
	case !b.Live:
		oursTitle = "Не удалось убрать изменения vpnsplit"
		oursNote = "Они остались в системе. Подробные причины: vpnsplit diff."
	case state != nil && state.Mode == config.ModeSession:
		oursNote = "Программа попробует убрать их при выходе из текущего сеанса."
	case state != nil && state.Mode == config.ModePersistent:
		oursNote = "Сохраняются после выхода. Для удаления выполните сброс."
	}
	group(oursTitle, ours, oursNote)
	group("Другие изменения", other, "Принадлежность vpnsplit не подтверждена. Программа их не трогает.")
	group("Было до запуска, сейчас отсутствует", b.Missing, "Программа не восстанавливает эти записи автоматически.")
	if b.Differences() == 0 {
		out = append(out, "Отличий от состояния до запуска не найдено.")
	}
	out = append(out, "", "Технические подробности: vpnsplit diff")
	return out
}

func simpleNetworkChange(d router.BaseDiff) string {
	text := d.Text
	switch d.Kind {
	case "route":
		before, after, ok := strings.Cut(text, " dev ")
		if ok {
			iface, _, hasMetric := strings.Cut(after, " metric ")
			if hasMetric {
				dest, via, _ := strings.Cut(before, " via ")
				text = "Маршрут к " + strings.TrimSuffix(dest, "/32") + " через адаптер «" + iface + "»"
				if via != "" {
					text += " (шлюз " + via + ")"
				}
			} else {
				text = "Маршрут: " + text
			}
		} else {
			text = "Маршрут: " + text
		}
	case "dns":
		zone, servers, ok := strings.Cut(text, " servers ")
		if ok {
			servers, _, _ = strings.Cut(servers, " comment ")
			if zone == "." {
				zone = "всех доменов"
			} else {
				zone = "домена «" + zone + "»"
			}
			text = "DNS для " + zone + ": " + servers
		} else {
			text = "Настройка DNS: " + text
		}
	case "rule":
		text = "Правило маршрутизации: " + text
	default:
		text = "Запись сети: " + text
	}
	if _, client, ok := strings.Cut(d.Who, " / client "); ok {
		text += "; VPN-клиент: " + client
	} else if d.Who != "" && !strings.HasPrefix(d.Who, "adapter ") {
		text += " (" + d.Who + ")"
	}
	return text
}
