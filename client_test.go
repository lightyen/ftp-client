package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func startMockADBServer(t *testing.T, srvRoot string, v2 bool) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockADBConn(nc, srvRoot, v2)
		}
	}()
	return ln.Addr().String()
}

func handleMockADBConn(conn net.Conn, srvRoot string, v2 bool) {
	defer conn.Close()
	br := bufio.NewReader(conn)

	for {
		var lenHex [4]byte
		if _, err := io.ReadFull(br, lenHex[:]); err != nil {
			return
		}
		n, err := strconv.ParseUint(string(lenHex[:]), 16, 32)
		if err != nil {
			return
		}
		cmdBytes := make([]byte, n)
		if _, err := io.ReadFull(br, cmdBytes); err != nil {
			return
		}
		cmd := string(cmdBytes)

		switch {
		case cmd == "host:features" || strings.HasSuffix(cmd, ":features"):
			feats := "shell_v2,cmd"
			if v2 {
				feats += ",stat_v2,ls_v2"
			}
			_, _ = fmt.Fprintf(conn, "OKAY%04x%s", len(feats), feats)
		case strings.HasPrefix(cmd, "host:connect:"):
			msg := "connected"
			_, _ = fmt.Fprintf(conn, "OKAY%04x%s", len(msg), msg)
		case cmd == "host:transport-any" || strings.HasPrefix(cmd, "host:transport:"):
			_, _ = conn.Write([]byte("OKAY"))
		case cmd == "sync:":
			_, _ = conn.Write([]byte("OKAY"))
			serveMockADBSync(conn, br, srvRoot)
			return
		default:
			msg := "unsupported: " + cmd
			_, _ = fmt.Fprintf(conn, "FAIL%04x%s", len(msg), msg)
		}
	}
}

func modeFromFileInfo(info os.FileInfo) uint32 {
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		return 0o120777
	case info.IsDir():
		return 0o040755
	default:
		return 0o100644
	}
}

func serveMockADBSync(conn net.Conn, br *bufio.Reader, srvRoot string) {
	resolve := func(remote string) string {
		return filepath.Join(srvRoot, filepath.FromSlash(normalizeRemoteDir(remote)))
	}

	var hdr [8]byte
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		id := string(hdr[:4])
		pathLen := binary.LittleEndian.Uint32(hdr[4:8])
		pathBytes := make([]byte, pathLen)
		if _, err := io.ReadFull(br, pathBytes); err != nil {
			return
		}
		localPath := resolve(string(pathBytes))

		switch id {
		case "QUIT":
			return
		case "STA2":
			var pkt [72]byte
			copy(pkt[:4], "STA2")
			info, err := os.Stat(localPath)
			if err != nil {
				errno := uint32(2)
				if errors.Is(err, fs.ErrPermission) {
					errno = 13
				}
				binary.LittleEndian.PutUint32(pkt[4:8], errno)
			} else {
				binary.LittleEndian.PutUint32(pkt[24:28], modeFromFileInfo(info))
				binary.LittleEndian.PutUint64(pkt[40:48], uint64(info.Size()))
			}
			_, _ = conn.Write(pkt[:])
		case "STAT":
			var pkt [16]byte
			copy(pkt[:4], "STAT")
			statFn := os.Lstat
			if strings.HasSuffix(string(pathBytes), "/") {
				statFn = os.Stat
			}
			if info, err := statFn(localPath); err == nil {
				binary.LittleEndian.PutUint32(pkt[4:8], modeFromFileInfo(info))
				binary.LittleEndian.PutUint32(pkt[8:12], uint32(info.Size()))
			}
			_, _ = conn.Write(pkt[:])
		case "LIS2":
			entries, err := os.ReadDir(localPath)
			if err == nil {
				for _, name := range []string{".", ".."} {
					var pkt [76]byte
					copy(pkt[:4], "DNT2")
					binary.LittleEndian.PutUint32(pkt[24:28], 0o040755)
					binary.LittleEndian.PutUint32(pkt[72:76], uint32(len(name)))
					_, _ = conn.Write(pkt[:])
					_, _ = conn.Write([]byte(name))
				}
				for _, e := range entries {
					info, err := os.Lstat(filepath.Join(localPath, e.Name()))
					if err != nil {
						continue
					}
					var pkt [76]byte
					copy(pkt[:4], "DNT2")
					binary.LittleEndian.PutUint32(pkt[24:28], modeFromFileInfo(info))
					binary.LittleEndian.PutUint64(pkt[40:48], uint64(info.Size()))
					binary.LittleEndian.PutUint32(pkt[72:76], uint32(len(e.Name())))
					_, _ = conn.Write(pkt[:])
					_, _ = conn.Write([]byte(e.Name()))
				}
			}
			var done [76]byte
			copy(done[:4], "DONE")
			_, _ = conn.Write(done[:])
		case "LIST":
			entries, err := os.ReadDir(localPath)
			if err == nil {
				for _, e := range entries {
					info, err := os.Lstat(filepath.Join(localPath, e.Name()))
					if err != nil {
						continue
					}
					var pkt [20]byte
					copy(pkt[:4], "DENT")
					binary.LittleEndian.PutUint32(pkt[4:8], modeFromFileInfo(info))
					binary.LittleEndian.PutUint32(pkt[8:12], uint32(info.Size()))
					binary.LittleEndian.PutUint32(pkt[16:20], uint32(len(e.Name())))
					_, _ = conn.Write(pkt[:])
					_, _ = conn.Write([]byte(e.Name()))
				}
			}
			var done [20]byte
			copy(done[:4], "DONE")
			_, _ = conn.Write(done[:])
		case "RECV":
			data, err := os.ReadFile(localPath)
			if err != nil {
				msg := err.Error()
				var fail [8]byte
				copy(fail[:4], "FAIL")
				binary.LittleEndian.PutUint32(fail[4:8], uint32(len(msg)))
				_, _ = conn.Write(fail[:])
				_, _ = conn.Write([]byte(msg))
				continue
			}
			for len(data) > 0 {
				chunk := data[:min(len(data), 32*1024)]
				data = data[len(chunk):]
				var dh [8]byte
				copy(dh[:4], "DATA")
				binary.LittleEndian.PutUint32(dh[4:8], uint32(len(chunk)))
				_, _ = conn.Write(dh[:])
				_, _ = conn.Write(chunk)
			}
			var done [8]byte
			copy(done[:4], "DONE")
			_, _ = conn.Write(done[:])
		}
	}
}

func seedLocalFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, content := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOutputRootPreventsEscape(t *testing.T) {
	base := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(base, "escape_link")); err != nil {
		t.Fatal(err)
	}

	outRoot, err := openOutputRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer outRoot.Close()

	if _, err := outRoot.Create("../evil.txt"); err == nil {
		t.Fatal("expected path traversal error")
	}
	if _, err := outRoot.Create(filepath.Join("escape_link", "evil.txt")); err == nil {
		t.Fatal("expected symlink escape error")
	}
}

func TestADBSyncV1AndV2WalkSkipAndParallelDownload(t *testing.T) {
	for _, v2 := range []bool{true, false} {
		t.Run(fmt.Sprintf("v2=%v", v2), func(t *testing.T) {
			srvRoot := t.TempDir()
			files := map[string]string{
				"/storage/root.txt":               "root",
				"/storage/hello/a.txt":            "alpha",
				"/storage/hello/b.txt":            "beta!!",
				"/storage/hello/.hidden":          "secret",
				"/storage/hello/.secret/nope.txt": "nope",
				"/storage/skipme/ignored.txt":     "zzz",
			}
			seedLocalFiles(t, srvRoot, files)
			// 模擬 Android 的 /sdcard -> /storage symlink
			if err := os.Symlink(filepath.Join(srvRoot, "storage"), filepath.Join(srvRoot, "sdcard")); err != nil {
				t.Fatal(err)
			}

			addr := startMockADBServer(t, srvRoot, v2)
			ctx := t.Context()

			feats, err := ProbeADB(ctx, addr, "", 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			c1, err := Dial(ctx, addr, "", 5*time.Second, feats)
			if err != nil {
				t.Fatal(err)
			}
			defer c1.Close()
			c2, err := Dial(ctx, addr, "", 5*time.Second, feats)
			if err != nil {
				t.Fatal(err)
			}
			defer c2.Close()

			// 驗證不存在的目錄會正確回報錯誤（供 skipped-dirs.txt 記錄）
			if _, err := c1.FindFilteredFiles(ctx, "/sdcard/nonexistent", FilterOptions{}, false); err == nil {
				t.Fatal("expected error for nonexistent directory, got nil")
			}

			matched, err := c1.FindFilteredFiles(ctx, "/sdcard", FilterOptions{
				IncludeDirs: []string{"hello"},
				ExcludeDirs: []string{"skipme"},
			}, false)
			if err != nil {
				t.Fatal(err)
			}
			if len(matched) != 2 {
				t.Fatalf("got %d files, want 2: %+v", len(matched), matched)
			}

			outDir := t.TempDir()
			outRoot, err := openOutputRoot(outDir)
			if err != nil {
				t.Fatal(err)
			}
			defer outRoot.Close()

			res := downloadBatch(ctx, []*ADBClient{c1, c2}, outRoot, buildDownloadTasks(matched, "/sdcard"))
			if len(res.failures) != 0 || res.downloadedFiles != 2 {
				t.Fatalf("unexpected batch result: %+v", res)
			}

			for _, rel := range []string{"hello/a.txt", "hello/b.txt"} {
				got, err := os.ReadFile(filepath.Join(outDir, "sdcard", rel))
				if err != nil || string(got) != files["/storage/"+rel] {
					t.Fatalf("%s = (%q, %v), want %q", rel, got, err, files["/storage/"+rel])
				}
			}

			// 第二次執行：檔案已存在且大小一致，應全部略過
			pending, skipped := filterPendingTasks(outRoot, buildDownloadTasks(matched, "/sdcard"))
			if len(pending) != 0 || skipped != 2 {
				t.Fatalf("second run got pending=%d skipped=%d, want 0 and 2", len(pending), skipped)
			}

			// 若本機檔案大小不符，應重新下載並修正內容
			if err := os.WriteFile(filepath.Join(outDir, "sdcard/hello/a.txt"), []byte("ab"), 0o644); err != nil {
				t.Fatal(err)
			}
			pending, skipped = filterPendingTasks(outRoot, buildDownloadTasks(matched, "/sdcard"))
			if len(pending) != 1 || skipped != 1 {
				t.Fatalf("partial run got pending=%d skipped=%d, want 1 and 1", len(pending), skipped)
			}
			if res2 := downloadBatch(ctx, []*ADBClient{c1}, outRoot, pending); len(res2.failures) != 0 || res2.downloadedFiles != 1 {
				t.Fatalf("re-download failed: %+v", res2)
			}
			if got, err := os.ReadFile(filepath.Join(outDir, "sdcard/hello/a.txt")); err != nil || string(got) != "alpha" {
				t.Fatalf("re-downloaded = (%q, %v), want %q", got, err, "alpha")
			}
		})
	}
}

func TestBuildDownloadTasks(t *testing.T) {
	files := []Entry{
		{Name: "a.txt", Path: "/data/myname/a.txt", Size: 10},
		{Name: "b.txt", Path: "/data/myname/sub/b.txt", Size: 20},
	}
	want := []string{filepath.Join("myname", "a.txt"), filepath.Join("myname", "sub", "b.txt")}

	for _, root := range []string{"/data/myname", "/data/myname/"} {
		got := buildDownloadTasks(files, root)
		for i, w := range want {
			if got[i].relPath != w {
				t.Fatalf("root=%q task[%d] = %q, want %q", root, i, got[i].relPath, w)
			}
		}
	}

	gotRoot := buildDownloadTasks([]Entry{
		{Name: "a.txt", Path: "/hello/a.txt"},
		{Name: "root.txt", Path: "/root.txt"},
	}, "/")
	if gotRoot[0].relPath != filepath.Join("hello", "a.txt") || gotRoot[1].relPath != "root.txt" {
		t.Fatalf("unexpected root tasks: %+v", gotRoot)
	}
}

func TestLoadAndResolveDirList(t *testing.T) {
	listPath := filepath.Join(t.TempDir(), "dirs.txt")
	content := "\uFEFF# comment line\n\n  1001-[Artist] Title  \n2002-*\n/extra/3003-abs\n9999-*\n1001-[Artist] Title\n"
	if err := os.WriteFile(listPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	entries, err := loadDirList(listPath)
	if err != nil {
		t.Fatal(err)
	}
	wantEntries := []string{"1001-[Artist] Title", "2002-*", "/extra/3003-abs", "9999-*", "1001-[Artist] Title"}
	if !slices.Equal(entries, wantEntries) {
		t.Fatalf("got %#v, want %#v", entries, wantEntries)
	}

	srvRoot := t.TempDir()
	for _, d := range []string{
		"sdcard/download/1001-[Artist] Title",
		"sdcard/download/2002-Hello [Sub]",
		"sdcard/download/4004-Other",
		"sdcard/download/.2002-hidden",
	} {
		if err := os.MkdirAll(filepath.Join(srvRoot, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	seedLocalFiles(t, srvRoot, map[string]string{"/sdcard/download/2002-file.txt": "x"})

	addr := startMockADBServer(t, srvRoot, true)
	ctx := t.Context()
	feats, err := ProbeADB(ctx, addr, "192.168.1.2:40000", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client, err := Dial(ctx, addr, "192.168.1.2:40000", 5*time.Second, feats)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	got, warnings, err := client.resolveTargetDirs(ctx, "/sdcard/download", entries)
	if err != nil {
		t.Fatal(err)
	}
	wantDirs := []string{"/sdcard/download/1001-[Artist] Title", "/sdcard/download/2002-Hello [Sub]", "/extra/3003-abs"}
	if !slices.Equal(got, wantDirs) || len(warnings) != 1 {
		t.Fatalf("got (%#v, %v), want (%#v, 1 warning)", got, warnings, wantDirs)
	}
}
