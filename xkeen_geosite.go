package main

import (
	"bufio"
	"encoding/binary"
	"io"
	"os"
	"regexp"
	"strings"
)

var (
	xkeenGeoFilename = regexp.MustCompile(`^(geosite(_[a-zA-Z0-9_-]{1,60})?|zkeen)\.dat$`)
	xkeenGeoTag      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}$`)
)

func xkeenGeoSource(token string) (file, tag string, ok bool) {
	kind, value, _ := strings.Cut(token, ":")
	switch kind {
	case "geosite":
		file, tag = "geosite.dat", value
	case "ext":
		file, tag, _ = strings.Cut(value, ":")
	default:
		return "", "", false
	}
	if !xkeenGeoFilename.MatchString(file) || !xkeenGeoTag.MatchString(tag) || secretRE.MatchString(value) {
		return "", "", false
	}
	return file, strings.ToLower(tag), true
}

// GeoSiteList.entry = 1, GeoSite.country_code = 1, GeoSite.domain = 2.
// Read the standard ordered Xray/v2fly encoding with one small buffer. A
// truncated message invalidates the entire file, even after a matching tag.
type xkeenGeoReader struct {
	*bufio.Reader
	pos int64
}

func (g *xkeenGeoReader) ReadByte() (byte, error) {
	b, err := g.Reader.ReadByte()
	if err == nil {
		g.pos++
	}
	return b, err
}
func (g *xkeenGeoReader) field(end int64) (id uint64, stop int64, ok bool) {
	key, err := binary.ReadUvarint(g)
	if err != nil || key&7 != 2 || key>>3 == 0 || g.pos >= end {
		return
	}
	n, err := binary.ReadUvarint(g)
	if err != nil || g.pos > end || n > uint64(end-g.pos) {
		return
	}
	return key >> 3, g.pos + int64(n), true
}
func (g *xkeenGeoReader) skip(stop int64) bool {
	if stop < g.pos {
		return false
	}
	_, err := g.Discard(int(stop - g.pos))
	g.pos = stop
	return err == nil
}

// Keep only literal Full and Domain values. The latter is a single apex,
// never a wildcard. Keywords, regexps and malformed values aren't targets.
func xkeenGeoValue(msg []byte) (string, bool, bool) {
	var kind uint64
	var value []byte
	for len(msg) > 0 {
		key, n := binary.Uvarint(msg)
		if n <= 0 || key < 8 {
			return "", false, false
		}
		msg = msg[n:]
		v, n := binary.Uvarint(msg)
		if n <= 0 {
			return "", false, false
		}
		msg = msg[n:]
		switch key & 7 {
		case 0:
			if key == 8 {
				kind = v
			}
		case 2:
			if v > uint64(len(msg)) {
				return "", false, false
			}
			if key == 18 {
				value = msg[:v]
			}
			msg = msg[v:]
		default:
			return "", false, false
		}
	}
	if kind != 2 && kind != 3 || len(value) > 254 {
		return "", false, true
	}
	raw := string(value)
	if strings.TrimSpace(raw) != raw {
		return "", false, true
	}
	name := siteDomain(raw)
	if secretRE.MatchString(name) {
		return "", false, true
	}
	return name, kind == 2, true
}

func xkeenReadGeo(r io.Reader, size int64, want func(string) bool, visit func(string, string, bool)) bool {
	g := &xkeenGeoReader{Reader: bufio.NewReaderSize(io.LimitReader(r, size), 8192)}
	for g.pos < size {
		id, end, ok := g.field(size)
		if !ok {
			return false
		}
		if id != 1 {
			if !g.skip(end) {
				return false
			}
			continue
		}
		id, stop, ok := g.field(end)
		if !ok || id != 1 || stop-g.pos > 256 {
			return false
		}
		b, err := g.Peek(int(stop - g.pos))
		if err != nil {
			return false
		}
		tag := strings.ToLower(string(b))
		if !want(tag) {
			if !g.skip(end) {
				return false
			}
			continue
		}
		if !g.skip(stop) {
			return false
		}
		for g.pos < end {
			id, stop, ok := g.field(end)
			if !ok || id == 1 {
				return false
			}
			if id == 2 {
				if stop-g.pos > 8192 {
					visit(tag, "", false)
				} else {
					b, err := g.Peek(int(stop - g.pos))
					if err != nil {
						return false
					}
					name, suffix, valid := xkeenGeoValue(b)
					if !valid {
						return false
					}
					visit(tag, name, suffix)
				}
			}
			if !g.skip(stop) {
				return false
			}
		}
	}
	return g.pos == size
}

type xkeenGeoFile struct {
	name string
	info os.FileInfo
}

func (f xkeenGeoFile) same(i os.FileInfo) bool {
	return i != nil && i.Mode().IsRegular() && os.SameFile(f.info, i) && i.Size() == f.info.Size() && i.ModTime().Equal(f.info.ModTime())
}
func (f xkeenGeoFile) read(root *os.Root, want func(string) bool, visit func(string, string, bool)) bool {
	file, err := root.Open(f.name)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	return err == nil && f.same(info) && xkeenReadGeo(file, info.Size(), want, visit)
}
