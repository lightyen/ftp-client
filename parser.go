package main

import (
	"fmt"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"unicode"
)

func normalizeRemoteDir(dir string) string {
	if dir == "" {
		return "/"
	}
	return path.Clean("/" + dir)
}

func parseCSVPatterns(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parsePWD 解析 257 回應中的目錄路徑，例如: 257 "/shared" is current directory
func parsePWD(msg string) (string, error) {
	start := strings.IndexByte(msg, '"')
	end := strings.LastIndexByte(msg, '"')
	if start != -1 && end > start {
		return strings.ReplaceAll(msg[start+1:end], `""`, `"`), nil
	}
	return "", fmt.Errorf("無法解析 PWD 回應: %s", msg)
}

// parseEPSVPort 解析 RFC 2428 格式，例如: Entering Extended Passive Mode (|||30001|)
func parseEPSVPort(msg string) (int, error) {
	start := strings.LastIndexByte(msg, '(')
	end := strings.LastIndexByte(msg, ')')
	if start == -1 || end == -1 || end <= start+4 {
		return 0, fmt.Errorf("無法解析 EPSV 回應: %s", msg)
	}
	inner := msg[start+1 : end]
	parts := strings.Split(inner, inner[:1])
	if len(parts) < 5 {
		return 0, fmt.Errorf("EPSV 格式錯誤: %s", inner)
	}
	return strconv.Atoi(parts[3])
}

// parsePASVAddr 解析傳統 PASV 格式，例如: Entering Passive Mode (127,0,0,1,117,48)
func parsePASVAddr(msg, fallbackHost string) (string, error) {
	start := strings.LastIndexByte(msg, '(')
	end := strings.LastIndexByte(msg, ')')
	if start == -1 || end == -1 || end <= start+1 {
		return "", fmt.Errorf("無法解析 PASV 回應: %s", msg)
	}
	parts := strings.Split(msg[start+1:end], ",")
	if len(parts) != 6 {
		return "", fmt.Errorf("PASV 欄位數量錯誤: %s", msg)
	}

	var octets [6]byte
	for i, p := range parts {
		v, err := strconv.ParseUint(strings.TrimSpace(p), 10, 8)
		if err != nil {
			return "", fmt.Errorf("PASV 數值錯誤: %w", err)
		}
		octets[i] = byte(v)
	}

	addr := netip.AddrFrom4([4]byte(octets[:4]))
	port := uint16(octets[4])<<8 | uint16(octets[5])
	if addr.IsUnspecified() {
		return net.JoinHostPort(fallbackHost, strconv.Itoa(int(port))), nil
	}
	return netip.AddrPortFrom(addr, port).String(), nil
}

// parseMLSDEntries 解析 RFC 3659 MLSD 輸出，例如:
// type=dir;modify=20261223054400; hello
// type=file;size=7;modify=20261223051200; testfile
func parseMLSDEntries(dir string, lines []string) []Entry {
	var entries []Entry
	for _, line := range lines {
		factsPart, name, ok := strings.Cut(line, " ")
		if !ok || isDotEntry(name) {
			continue
		}

		var isDir bool
		var size int64
		skip := false

		for fact := range strings.SplitSeq(factsPart, ";") {
			k, v, found := strings.Cut(fact, "=")
			if !found {
				continue
			}
			switch strings.ToLower(k) {
			case "type":
				switch strings.ToLower(v) {
				case "dir":
					isDir = true
				case "cdir", "pdir":
					skip = true
				}
			case "size":
				if n, err := strconv.ParseInt(v, 10, 64); err == nil {
					size = n
				}
			}
		}

		if skip {
			continue
		}
		entries = append(entries, Entry{
			Name:  name,
			Path:  path.Join(dir, name),
			IsDir: isDir,
			Size:  size,
		})
	}
	return entries
}

// parseLISTEntries 解析傳統 Unix / DOS LIST 格式作為 MLSD 不可用時的備援方案。
func parseLISTEntries(dir string, lines []string) []Entry {
	var entries []Entry
	for _, line := range lines {
		if strings.HasPrefix(line, "total ") {
			continue
		}
		if entry, ok := parseUnixLISTLine(dir, line); ok {
			entries = append(entries, entry)
			continue
		}
		if entry, ok := parseDOSLISTLine(dir, line); ok {
			entries = append(entries, entry)
		}
	}
	return entries
}

// parseUnixLISTLine 解析 Unix 格式: drwxr-xr-x 2 user group 4096 Dec 23 13:44 hello
func parseUnixLISTLine(dir, line string) (Entry, bool) {
	if len(line) < 10 || !strings.ContainsRune("d-lcbps", rune(line[0])) {
		return Entry{}, false
	}
	fields, name, ok := splitFieldsTail(line, 8)
	if !ok {
		return Entry{}, false
	}
	if line[0] == 'l' {
		name, _, _ = strings.Cut(name, " -> ")
	}
	if isDotEntry(name) {
		return Entry{}, false
	}

	size, _ := strconv.ParseInt(fields[4], 10, 64)
	return Entry{
		Name:  name,
		Path:  path.Join(dir, name),
		IsDir: line[0] == 'd',
		Size:  size,
	}, true
}

// parseDOSLISTLine 解析 Windows IIS 格式: 12-23-26  01:44PM       <DIR>          hello
func parseDOSLISTLine(dir, line string) (Entry, bool) {
	fields, name, ok := splitFieldsTail(line, 3)
	if !ok || isDotEntry(name) {
		return Entry{}, false
	}

	isDir := strings.EqualFold(fields[2], "<DIR>")
	var size int64
	if !isDir {
		n, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			return Entry{}, false
		}
		size = n
	}

	return Entry{
		Name:  name,
		Path:  path.Join(dir, name),
		IsDir: isDir,
		Size:  size,
	}, true
}

// splitFieldsTail 擷取前 count 個以空白分隔的欄位，並原封不動回傳後續剩餘字串（保留檔名中的空白）。
func splitFieldsTail(line string, count int) ([]string, string, bool) {
	fields := make([]string, 0, count)
	rest := line
	for range count {
		rest = strings.TrimLeftFunc(rest, unicode.IsSpace)
		end := strings.IndexFunc(rest, unicode.IsSpace)
		if end <= 0 {
			return nil, "", false
		}
		fields = append(fields, rest[:end])
		rest = rest[end:]
	}
	rest = strings.TrimLeftFunc(rest, unicode.IsSpace)
	if rest == "" {
		return nil, "", false
	}
	return fields, rest, true
}

func isDotEntry(name string) bool {
	return name == "" || name == "." || name == ".."
}
