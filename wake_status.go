package main

// Count physical adapters rather than choices. A sleeping computer whose
// segment has expired may have several choices, all for the same MAC.
func wakeSummary(targets []wakeTarget) map[string]int {
	seen := map[string]bool{}
	online, offline, saved, withoutIP := 0, 0, 0, 0
	for _, t := range targets {
		if seen[t.MAC] {
			continue
		}
		seen[t.MAC] = true
		switch t.State {
		case "online":
			online++
		case "offline":
			offline++
		default:
			saved++
		}
		if t.IP == "" {
			withoutIP++
		}
	}
	return map[string]int{"devices": len(seen), "online": online, "offline": offline, "saved": saved, "without_ipv4": withoutIP}
}
