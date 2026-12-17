package main

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A catalogue contains inactive as well as active lists. Only its validated
// projection can be used as input to the existing publication transaction.
const (
	catalogCapacity = 1024
	catalogActive   = 64
	catalogInvalid  = "Проверьте названия списков, адреса и повторы. В каталоге допускается до 1024 записей."
	catalogLimit    = "Включите не более 64 разных адресов и доменов одновременно."
	catalogRoutes   = "После разрешения доменов можно объявить до 64 сетей вместе с локальными. Сократите список."
)

func catalogProjection(raw any) ([]string, error) {
	rows, ok := raw.([]any)
	if !ok || rows == nil || len(rows) > catalogCapacity {
		return nil, E(catalogInvalid)
	}
	total := 0
	seen := map[string]bool{}
	active := []string{}
	for _, item := range rows {
		row, ok := item.(M)
		name, named := row["name"].(string)
		on, toggled := row["enabled"].(bool)
		entries, listed := netStrings(row["entries"])
		if !ok || len(row) != 4 || !named || !toggled || !listed || len(entries) == 0 || len(entries)+total > catalogCapacity ||
			strings.TrimSpace(name) != name || utf8.RuneCountInString(name) > 64 ||
			strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
			return nil, E(catalogInvalid)
		}
		total += len(entries)
		key := ""
		switch row["kind"] {
		case "ipv4":
			if len(entries) != 1 {
				return nil, E(catalogInvalid)
			}
			p, e := netip.ParsePrefix(entries[0])
			if e != nil || !publicPrefix(p) || p.String() != entries[0] {
				return nil, E(catalogInvalid)
			}
			key = "ip:" + entries[0]
		case "dns":
			if name == "" {
				return nil, E(catalogInvalid)
			}
			unique := map[string]bool{}
			for _, host := range entries {
				if host == "" || siteDomain(host) != host || unique[host] {
					return nil, E(catalogInvalid)
				}
				unique[host] = true
			}
			key = "dns:" + strings.ToLower(name)
		default:
			return nil, E(catalogInvalid)
		}
		if seen[key] {
			return nil, E(catalogInvalid)
		}
		seen[key] = true
		if on {
			for _, v := range entries {
				if !slices.Contains(active, v) {
					active = append(active, v)
				}
				if len(active) > catalogActive {
					return nil, E(catalogLimit)
				}
			}
		}
	}
	return active, nil
}

func catalogEntries(payload M) ([]string, error) {
	raw, exists := payload["catalog"]
	if !exists {
		return publicInputs(payload["entries"])
	}
	values, err := catalogProjection(raw)
	if err != nil {
		return nil, err
	}
	supplied, ok := netStrings(payload["entries"])
	if !ok || !slices.Equal(supplied, values) || payload["enabled"] != (len(values) > 0) {
		return nil, E(catalogInvalid)
	}
	return values, nil
}

// Names and counts are sufficient for the review. The previous and next
// effective inputs and exact advertisements are shown separately.
func catalogLabels(raw any) []string {
	labels := []string{}
	rows, _ := raw.([]any)
	for _, x := range rows {
		r := x.(M)
		v := strList(r["entries"])
		label := gs(r, "name")
		if r["kind"] == "ipv4" {
			label = strings.TrimSpace(v[0] + " " + label)
		} else {
			label += " (" + strconv.Itoa(len(v)) + ")"
		}
		if gb(r, "enabled") {
			label = "✓ " + label
		} else {
			label = "– " + label
		}
		labels = append(labels, label)
	}
	return labels
}
