package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func startMockSFTPServer(t *testing.T, wantUser, wantPass string) string {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == wantUser && string(pass) == wantPass {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	handlers := sftp.InMemHandler()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer nc.Close()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)

				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unknown")
						continue
					}
					ch, requests, err := newCh.Accept()
					if err != nil {
						return
					}
					go func() {
						for req := range requests {
							_ = req.Reply(req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp", nil)
						}
					}()
					srv := sftp.NewRequestServer(ch, handlers)
					_ = srv.Serve()
					_ = srv.Close()
				}
			}()
		}
	}()

	return ln.Addr().String()
}

func seedRemoteFiles(t *testing.T, c *SFTPClient, files map[string]string) {
	t.Helper()
	for p, content := range files {
		if err := c.MkdirAll(path.Dir(p)); err != nil {
			t.Fatal(err)
		}
		f, err := c.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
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

func TestSFTPWalkFilterAndParallelDownload(t *testing.T) {
	addr := startMockSFTPServer(t, "u", "p")
	ctx := t.Context()

	client, err := Dial(ctx, addr, "u", "p", 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	files := map[string]string{
		"/root.txt":               "root",
		"/hello/a.txt":            "alpha",
		"/hello/b.txt":            "beta!!",
		"/hello/.hidden":          "secret",
		"/hello/.secret/nope.txt": "nope",
		"/skipme/ignored.txt":     "zzz",
	}
	seedRemoteFiles(t, client, files)

	matched, err := client.FindFilteredFiles(ctx, "/", FilterOptions{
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

	res := downloadBatch(ctx, []*SFTPClient{client, client}, outRoot, buildDownloadTasks(matched, "/"))
	if len(res.failures) != 0 || res.downloadedFiles != 2 {
		t.Fatalf("unexpected batch result: %+v", res)
	}

	for _, rel := range []string{"hello/a.txt", "hello/b.txt"} {
		got, err := os.ReadFile(filepath.Join(outDir, rel))
		if err != nil || string(got) != files["/"+rel] {
			t.Fatalf("%s = (%q, %v), want %q", rel, got, err, files["/"+rel])
		}
	}

	// 第二次過濾：所有檔案大小皆相同，應全部略過 (pending=0, skipped=2)
	pending, skipped := filterPendingTasks(outRoot, buildDownloadTasks(matched, "/"))
	if len(pending) != 0 || skipped != 2 {
		t.Fatalf("second run got pending=%d skipped=%d, want pending=0 skipped=2", len(pending), skipped)
	}

	// 若本機檔案大小不符（例如下載不完整），應重新納入下載並覆蓋成完整內容
	if err := os.WriteFile(filepath.Join(outDir, "hello/a.txt"), []byte("ab"), 0o644); err != nil {
		t.Fatal(err)
	}
	pending, skipped = filterPendingTasks(outRoot, buildDownloadTasks(matched, "/"))
	if len(pending) != 1 || skipped != 1 || pending[0].remote.Name != "a.txt" {
		t.Fatalf("partial file run got pending=%+v skipped=%d, want 1 (a.txt) and skipped=1", pending, skipped)
	}
	res2 := downloadBatch(ctx, []*SFTPClient{client}, outRoot, pending)
	if len(res2.failures) != 0 || res2.downloadedFiles != 1 {
		t.Fatalf("re-download failed: %+v", res2)
	}
	if got, err := os.ReadFile(filepath.Join(outDir, "hello/a.txt")); err != nil || string(got) != "alpha" {
		t.Fatalf("re-downloaded content = (%q, %v), want %q", got, err, "alpha")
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

	addr := startMockSFTPServer(t, "u", "p")
	ctx := t.Context()
	client, err := Dial(ctx, addr, "u", "p", 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	for _, d := range []string{
		"/download/1001-[Artist] Title",
		"/download/2002-Hello [Sub]",
		"/download/4004-Other",
		"/download/.2002-hidden",
	} {
		if err := client.MkdirAll(d); err != nil {
			t.Fatal(err)
		}
	}
	seedRemoteFiles(t, client, map[string]string{"/download/2002-file.txt": "x"})

	got, warnings, err := client.resolveTargetDirs(ctx, "/download", entries)
	if err != nil {
		t.Fatal(err)
	}
	wantDirs := []string{"/download/1001-[Artist] Title", "/download/2002-Hello [Sub]", "/extra/3003-abs"}
	if !slices.Equal(got, wantDirs) || len(warnings) != 1 {
		t.Fatalf("got (%#v, %v), want (%#v, 1 warning)", got, warnings, wantDirs)
	}
}
