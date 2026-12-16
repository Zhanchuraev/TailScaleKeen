package main

import (
	"cmp"
	"crypto/sha256"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
)

type xkeenCatalogRule struct {
	tokens []string
	allow  bool
}
type xkeenCatalogGroup struct {
	name    string
	geo     bool
	entries map[string]int // first eligible rule, for precedence against exclusions
	skipped int
}

var xkeenServiceRoots = map[string]string{
	"youtube.com": "youtube", "youtu.be": "youtube", "youtube-nocookie.com": "youtube", "ytimg.com": "youtube", "googlevideo.com": "youtube", "youtubei.googleapis.com": "youtube", "youtube.googleapis.com": "youtube",
	"instagram.com": "instagram", "cdninstagram.com": "instagram", "ig.me": "instagram",
	"whatsapp.com": "whatsapp", "whatsapp.net": "whatsapp", "wa.me": "whatsapp",
	"discordcdn.com": "discord", "discord.com": "discord", "discord.gg": "discord", "discordapp.com": "discord", "discordapp.net": "discord", "discord.media": "discord", "discord.co": "discord", "discord.gift": "discord", "discordstatus.com": "discord",
	"chatgpt.com": "chatgpt", "openai.com": "chatgpt", "oaistatic.com": "chatgpt", "oaiusercontent.com": "chatgpt",
	"sber.ru": "sber", "sberbank.ru": "sber", "sberbank.com": "sber", "sberdevices.ru": "sber",
	"happ.info": "happ", "happ.su": "happ", "happ-proxy.com": "happ", "happ.team": "happ",
}
var xkeenServiceNames = map[string]string{
	"youtube": "YouTube", "instagram": "Instagram", "whatsapp": "WhatsApp", "discord": "Discord", "chatgpt": "ChatGPT", "sber": "Сбер", "happ": "Happ",
}

type xkeenCatalogGroups map[string]*xkeenCatalogGroup

func (groups xkeenCatalogGroups) add(domain, source, tag string, rank int) {
	var id string
	for part := domain; part != ""; {
		if id = xkeenServiceRoots[part]; id != "" {
			break
		}
		_, part, _ = strings.Cut(part, ".")
	}
	title := xkeenServiceNames[id]
	if source != "" {
		// Even if a file contains a mixed category, keep identified services
		// isolated from the rest and never expand an explicit service silently.
		if id == "" {
			title = tag
			id = source + ":" + tag
		}
		id = "g-" + id
		title += " · GeoSite"
	} else if id == "" {
		title = domain
		id = "d-" + domain
	}
	g := groups[id]
	if g == nil {
		g = &xkeenCatalogGroup{name: title, geo: source != "", entries: map[string]int{}}
		groups[id] = g
	}
	if prev, seen := g.entries[domain]; seen {
		g.entries[domain] = min(rank, prev)
	} else if domain == "" || len(g.entries) >= 32 {
		g.skipped++
	} else {
		g.entries[domain] = rank
	}
}

type xkeenGeoRanks map[string]map[string]int
type xkeenGeoSet map[string]xkeenGeoFile

// Cache only the filtered result. Revalidate every referenced data file on
// each call, including files used by earlier direct/conditional rules.
var xkeenCatalogCache struct {
	sync.Mutex
	key   [32]byte
	files xkeenGeoSet
	rows  []M
}

func xkeenCatalog(datDir string, rules []xkeenCatalogRule) []M {
	refs := xkeenGeoRanks{}
	h := sha256.New()
	tagCount := 0
	hasExclusions := false
	for i, r := range rules {
		if r.allow {
			h.Write([]byte{0xfe, 1})
		} else {
			h.Write([]byte{0xfe, 0})
		}
		for _, tok := range r.tokens {
			io.WriteString(h, tok)
			h.Write([]byte{0xff})
			file, tag, ok := xkeenGeoSource(tok)
			if !ok {
				continue
			}
			if refs[file] == nil {
				refs[file] = map[string]int{}
			}
			if _, seen := refs[file][tag]; !seen {
				tagCount++
				if tagCount > 32 || len(refs) > 8 {
					return nil
				}
				rank := i + 1
				if !r.allow {
					rank = -rank
					hasExclusions = true
				}
				refs[file][tag] = rank
			}
		}
	}
	if len(refs) == 0 {
		return xkeenBuildCatalog(rules, nil, nil, nil)
	}

	fi, err := os.Lstat(datDir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		if hasExclusions {
			return nil
		}
		return xkeenBuildCatalog(rules, nil, nil, nil)
	}
	root, err := os.OpenRoot(datDir)
	if err != nil {
		if hasExclusions {
			return nil
		}
		return xkeenBuildCatalog(rules, nil, nil, nil)
	}
	defer root.Close()
	files := xkeenGeoSet{}
	var total int64
	for file, tags := range refs {
		name := file
		info, err := root.Lstat(name)
		if file == "zkeen.dat" && (os.IsNotExist(err) || err == nil && info.Mode()&os.ModeSymlink != 0) {
			// Only the known local alias, never follow arbitrary links.
			name = "geosite_zkeen.dat"
			info, err = root.Lstat(name)
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 32<<20 {
			for _, rank := range tags {
				if rank < 0 {
					return nil
				}
			}
			continue
		}
		total += info.Size()
		if total > 48<<20 {
			return nil
		}
		files[file] = xkeenGeoFile{name, info}
	}
	cache := &xkeenCatalogCache
	cache.Lock()
	defer cache.Unlock()
	key := [32]byte(h.Sum(nil))
	if key == cache.key && maps.EqualFunc(files, cache.files, func(a, b xkeenGeoFile) bool { return a.name == b.name && a.same(b.info) }) {
		return cloneXkeenCatalog(cache.rows)
	}
	rows := xkeenBuildCatalog(rules, root, refs, files)
	for _, file := range files {
		info, err := root.Lstat(file.name)
		if err != nil || !file.same(info) {
			return nil
		}
	}
	cache.key, cache.files, cache.rows = key, files, cloneXkeenCatalog(rows)
	return rows
}

func cloneXkeenCatalog(rows []M) []M {
	out := slices.Clone(rows)
	for i, row := range rows {
		out[i] = maps.Clone(row)
		out[i]["entries"] = slices.Clone(row["entries"].([]string))
	}
	return out
}

func xkeenBuildCatalog(rules []xkeenCatalogRule, root *os.Root, refs xkeenGeoRanks, files xkeenGeoSet) []M {
	groups := xkeenCatalogGroups{}
	names := slices.Sorted(maps.Keys(files))
	for i, r := range rules {
		if !r.allow {
			continue
		}
		for _, tok := range r.tokens {
			kind, raw, _ := strings.Cut(tok, ":")
			if kind != "domain" && kind != "full" || strings.TrimSpace(raw) != raw {
				continue
			}
			if name := siteDomain(raw); name != "" && !secretRE.MatchString(name) {
				groups.add(name, "", "", i+1)
				if len(groups) > 512 {
					return nil
				}
			}
		}
	}
	for _, file := range names {
		tags := refs[file]
		if !slices.ContainsFunc(slices.Collect(maps.Values(tags)), func(i int) bool { return i > 0 }) {
			continue
		}
		if !files[file].read(root, func(tag string) bool { return tags[tag] > 0 }, func(tag, domain string, _ bool) {
			groups.add(domain, file, tag, tags[tag])
		}) {
			return nil
		}
	}
	// Index only names that can actually be selected. A direct category may
	// contain hundreds of thousands of names and must not be stored in RAM.
	excluded := map[string]int{}
	for _, g := range groups {
		for name := range g.entries {
			for part := name; part != ""; {
				excluded[part] = 0
				if len(excluded) > 16384 {
					return nil
				}
				_, part, _ = strings.Cut(part, ".")
			}
		}
	}
	block := func(name string, suffix bool, rank int) {
		if _, relevant := excluded[name]; !relevant {
			return
		}
		if !suffix {
			name = "=" + name
		}
		if earlier := excluded[name]; earlier == 0 || rank < earlier {
			excluded[name] = rank
		}
	}
	for i, r := range rules {
		if r.allow {
			continue
		}
		for _, tok := range r.tokens {
			kind, raw, _ := strings.Cut(tok, ":")
			if kind == "full" || kind == "domain" {
				block(siteDomain(raw), kind == "domain", i+1)
			}
		}
	}
	for _, file := range names {
		tags := refs[file]
		if !slices.ContainsFunc(slices.Collect(maps.Values(tags)), func(i int) bool { return i < 0 }) {
			continue
		}
		if !files[file].read(root, func(tag string) bool { return tags[tag] < 0 }, func(tag, domain string, suffix bool) {
			block(domain, suffix, -tags[tag])
		}) {
			return nil
		}
	}
	var rows []M
	for id, g := range groups {
		entries := []string{}
		for name, rank := range g.entries {
			deny := excluded["="+name]
			for part := name; part != ""; {
				if i := excluded[part]; i > 0 && (deny == 0 || i < deny) {
					deny = i
				}
				_, part, _ = strings.Cut(part, ".")
			}
			if deny > 0 && deny <= rank {
				g.skipped++
				continue
			}
			entries = append(entries, name)
		}
		if len(entries) == 0 {
			continue
		}
		slices.Sort(entries)
		if strings.HasPrefix(id, "d-") || strings.HasPrefix(id, "g-") {
			id = id[:2] + nativeDigest(id[2:])[:16]
		}
		rows = append(rows, M{"id": id, "name": g.name, "geo": g.geo, "entries": entries, "skipped": g.skipped})
	}
	slices.SortFunc(rows, func(a, b M) int {
		if a["geo"] != b["geo"] {
			if a["geo"].(bool) {
				return 1
			}
			return -1
		}
		if v := cmp.Compare(gs(a, "name"), gs(b, "name")); v != 0 {
			return v
		}
		return cmp.Compare(gs(a, "id"), gs(b, "id"))
	})
	return rows
}
