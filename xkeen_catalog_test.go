package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func xkeenGeoField(id byte, value string) string {
	return string(binary.AppendUvarint([]byte{id<<3 | 2}, uint64(len(value)))) + value
}
func xkeenGeoDomains(tag string, domains ...string) string {
	body := xkeenGeoField(1, tag)
	for _, domain := range domains {
		body += xkeenGeoField(2, string([]byte{8, domain[0] - '0'})+xkeenGeoField(2, domain[1:]))
	}
	return xkeenGeoField(1, body)
}

func TestXkeenCatalog(t *testing.T) {
	base := t.TempDir()
	dir, dat := filepath.Join(base, "configs"), filepath.Join(base, "dat")
	for _, d := range []string{dir, dat} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	xkeenTestFile(t, dir, "03_inbounds.json", xkeenTestIn)
	xkeenTestFile(t, dir, "04_outbounds.json", xkeenTestOut)
	xkeenTestFile(t, dir, "05_routing.json", `{"routing":{"rules":[
 {"outboundTag":"local","domain":["domain:blocked.org","geosite:skip"]},
 {"outboundTag":"pool-1","domain":["full:discord.com","domain:cdn.discordcdn.com","domain:happ.info","domain:unrelated.org","domain:test.excluded.org","ext:geosite_v2fly.dat:mixed","geosite:extra","ext:zkeen.dat:mine"]},
 {"outboundTag":"pool-1","ip":["8.8.8.8/32"]},
 {"outboundTag":"local","domain":["domain:youtube.com"]}
 ]}}`)
	xkeenTestFile(t, dat, "geosite.dat", xkeenGeoDomains("SKIP", "2excluded.org")+xkeenGeoDomains("EXTRA", "2youtube.com"))
	xkeenTestFile(t, dat, "geosite_zkeen.dat", xkeenGeoDomains("MINE", "3instagram.com"))
	xkeenTestFile(t, dat, "geosite_v2fly.dat", xkeenGeoDomains("OTHER", "2secret.org")+xkeenGeoDomains("MIXED", "2discord.gg", "3a.youtube.com", "3sub.blocked.org", "3test.excluded.org", "0keyword.org", "1regex.org", "3*.example.org", "3host.local", "2tskey-test.org", "2one.net"))
	read := func() map[string][]string {
		got, err := readXkeenImport(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.Entries, []string{"8.8.8.8/32", "cdn.discordcdn.com", "discord.com", "happ.info", "test.excluded.org", "unrelated.org"}) {
			t.Fatalf("changed legacy import %v", got.Entries)
		}
		rows := map[string][]string{}
		for _, row := range got.Catalog {
			id := gs(row, "id")
			if row["geo"] != strings.HasPrefix(id, "g-") {
				t.Fatal(row)
			}
			if row["geo"] == true {
				id = gs(row, "name")
			}
			rows[id] = row["entries"].([]string)
		}
		return rows
	}
	for range 2 {
		rows := read()
		if len(rows) != 7 || !slices.Equal(rows["discord"], []string{"cdn.discordcdn.com", "discord.com"}) ||
			!slices.Equal(rows["Discord · GeoSite"], []string{"discord.gg"}) || !slices.Equal(rows["YouTube · GeoSite"], []string{"a.youtube.com", "youtube.com"}) ||
			!slices.Equal(rows["Instagram · GeoSite"], []string{"instagram.com"}) || !slices.Equal(rows["mixed · GeoSite"], []string{"one.net"}) ||
			!slices.Equal(rows["happ"], []string{"happ.info"}) || !slices.Equal(rows["d-"+nativeDigest("unrelated.org")[:16]], []string{"unrelated.org"}) {
			t.Fatalf("unexpected catalog %#v", rows)
		}
	}
	xkeenTestFile(t, dat, "geosite_zkeen.dat", xkeenGeoDomains("MINE", "3api.openai.com"))
	rows := read()
	if rows["Instagram · GeoSite"] != nil || !slices.Equal(rows["ChatGPT · GeoSite"], []string{"api.openai.com"}) {
		t.Fatalf("stale catalog %v", rows)
	}
}

func TestXkeenCatalogLimits(t *testing.T) {
	dir := t.TempDir()
	list := []string{"1regex.org"}
	for i := range 40 {
		list = append(list, fmt.Sprintf("2d%d.example.org", i))
	}
	data := xkeenGeoDomains("BIG", list...)
	xkeenTestFile(t, dir, "geosite.dat", data)
	rules := []xkeenCatalogRule{{[]string{"geosite:big"}, true}}
	rows := xkeenCatalog(dir, rules)
	if len(rows) != 1 || rows[0]["skipped"] != 9 || len(rows[0]["entries"].([]string)) != 32 {
		t.Fatal(rows)
	}
	for _, bad := range []string{data[:len(data)-1], data + "\x0a\xff", data + "\xff", xkeenGeoField(1, xkeenGeoField(1, "BIG")+xkeenGeoField(2, "\x12\xff"))} {
		xkeenTestFile(t, dir, "geosite.dat", bad)
		if rows := xkeenCatalog(dir, rules); len(rows) != 0 {
			t.Fatal("truncated GeoSite accepted", rows)
		}
	}
	for _, token := range []string{"ext:../geosite.dat:big", "ext:other.dat:big", "ext:/opt/geosite.dat:big", "ext:geosite.dat:big@ad", "geosite:big@cn", "ext:geosite_../evil.dat:big", "ext:geosite.dat:"} {
		if _, _, ok := xkeenGeoSource(token); ok {
			t.Fatal("accepted", token)
		}
	}
}

func TestXkeenCatalogRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	data := xkeenGeoDomains("ALL", "2private.org")
	xkeenTestFile(t, dir, "outside.dat", data)
	for _, file := range []string{"geosite.dat", "zkeen.dat"} {
		if err := os.Symlink(filepath.Join(dir, "outside.dat"), filepath.Join(dir, file)); err != nil {
			t.Skip(err)
		}
	}
	if rows := xkeenCatalog(dir, []xkeenCatalogRule{{[]string{"geosite:all", "ext:zkeen.dat:all"}, true}}); len(rows) != 0 {
		t.Fatal(rows)
	}
}
