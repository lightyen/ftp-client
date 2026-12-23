package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseEPSVPort(t *testing.T) {
	port, err := parseEPSVPort("Entering Extended Passive Mode (|||30012|)")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if port != 30012 {
		t.Fatalf("got %d, want 30012", port)
	}
}

func TestParsePASVAddr(t *testing.T) {
	addr, err := parsePASVAddr("Entering Passive Mode (127,0,0,1,117,48)", "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if addr != "127.0.0.1:30000" {
		t.Fatalf("got %q, want %q", addr, "127.0.0.1:30000")
	}

	// 0.0.0.0 應退回使用控制通道 host
	addr, err = parsePASVAddr("Entering Passive Mode (0,0,0,0,117,49)", "10.0.0.5")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if addr != "10.0.0.5:30001" {
		t.Fatalf("got %q, want %q", addr, "10.0.0.5:30001")
	}

	// 超過 uint8 範圍 (256) 應回傳錯誤
	if _, err := parsePASVAddr("Entering Passive Mode (256,0,0,1,117,49)", "10.0.0.5"); err == nil {
		t.Fatal("expected error for invalid PASV octet 256, got nil")
	}
}

func TestTLSModeUnmarshalText(t *testing.T) {
	var m TLSMode
	if err := m.UnmarshalText([]byte(" Explicit ")); err != nil || m != TLSExplicit {
		t.Fatalf("got (%q, %v), want (%q, nil)", m, err, TLSExplicit)
	}
	if err := m.UnmarshalText([]byte("invalid")); err == nil {
		t.Fatal("expected error for invalid TLSMode, got nil")
	}
}

func TestParseMLSDEntries(t *testing.T) {
	lines := []string{
		"type=cdir;modify=20261223054400; .",
		"type=pdir;modify=20261223054400; ..",
		"type=dir;modify=20261223054400; hello world",
		"type=file;size=1234;modify=20261223051200; report final.txt",
	}

	got := parseMLSDEntries("/data", lines)
	want := []Entry{
		{Name: "hello world", Path: "/data/hello world", IsDir: true, Size: 0},
		{Name: "report final.txt", Path: "/data/report final.txt", IsDir: false, Size: 1234},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestParseLISTEntries(t *testing.T) {
	lines := []string{
		"total 16",
		"drwxr-xr-x 2 user group 4096 Dec 23 13:44 my dir",
		"-rw-r--r-- 1 user group 42 Dec 23 13:44 note 1.txt",
		"12-23-26  01:44PM       <DIR>          win dir",
		"12-23-26  01:44PM                 12   edge file.txt",
	}

	got := parseLISTEntries("/", lines)
	want := []Entry{
		{Name: "my dir", Path: "/my dir", IsDir: true, Size: 4096},
		{Name: "note 1.txt", Path: "/note 1.txt", IsDir: false, Size: 42},
		{Name: "win dir", Path: "/win dir", IsDir: true, Size: 0},
		{Name: "edge file.txt", Path: "/edge file.txt", IsDir: false, Size: 12},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestOutputRootPreventsEscape(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()

	// 在輸出目錄內建立指向外部目錄的 Symlink，驗證 os.Root 能擋掉 Symlink 逃逸
	if err := os.Symlink(outside, filepath.Join(base, "escape_link")); err != nil {
		t.Fatalf("create symlink failed: %v", err)
	}

	outRoot, err := openOutputRoot(base)
	if err != nil {
		t.Fatalf("openOutputRoot failed: %v", err)
	}
	defer outRoot.Close()

	if _, err := outRoot.Create("../evil.txt"); err == nil {
		t.Fatal("expected path traversal error for ../evil.txt, got nil")
	}
	if _, err := outRoot.Create(filepath.Join("escape_link", "evil.txt")); err == nil {
		t.Fatal("expected symlink escape error, got nil")
	}
}

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
}

func startMockExplicitFTPSServer(t *testing.T, dirs map[string][]string, files map[string]string) string {
	t.Helper()
	srvTLS := selfSignedTLSConfig(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockFTPSConn(conn, srvTLS, dirs, files)
		}
	}()

	return ln.Addr().String()
}

func handleMockFTPSConn(conn net.Conn, srvTLS *tls.Config, dirs map[string][]string, files map[string]string) {
	defer conn.Close()

	writeLine := func(w net.Conn, s string) {
		_, _ = fmt.Fprintf(w, "%s\r\n", s)
	}

	writeLine(conn, "220 Mock Explicit FTPS Ready")
	r := bufio.NewReader(conn)
	var dataLn net.Listener
	cwd := "/"
	protP := false

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd, arg, _ := strings.Cut(line, " ")

		switch strings.ToUpper(cmd) {
		case "AUTH":
			writeLine(conn, "234 AUTH TLS OK")
			tlsConn := tls.Server(conn, srvTLS)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			r = bufio.NewReader(conn)
		case "USER":
			writeLine(conn, "331 Password required")
		case "PASS":
			writeLine(conn, "230 Logged in")
		case "PBSZ":
			writeLine(conn, "200 PBSZ=0")
		case "PROT":
			protP = (arg == "P")
			writeLine(conn, "200 PROT OK")
		case "TYPE":
			writeLine(conn, "200 Type I")
		case "PWD":
			writeLine(conn, fmt.Sprintf(`257 %q is current directory`, cwd))
		case "CWD":
			cwd = normalizeRemoteDir(arg)
			writeLine(conn, "250 Directory changed")
		case "EPSV":
			dataLn, _ = net.Listen("tcp", "127.0.0.1:0")
			port := dataLn.Addr().(*net.TCPAddr).Port
			writeLine(conn, fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", port))
		case "MLSD":
			dc, _ := dataLn.Accept()
			_ = dataLn.Close()
			writeLine(conn, "150 Opening MLSD data connection")
			if protP {
				tdc := tls.Server(dc, srvTLS)
				_ = tdc.Handshake()
				dc = tdc
			}
			for _, entryLine := range dirs[cwd] {
				_, _ = fmt.Fprintf(dc, "%s\r\n", entryLine)
			}
			_ = dc.Close()
			writeLine(conn, "226 Transfer complete")
		case "RETR":
			content, ok := files[arg]
			if !ok {
				if dataLn != nil {
					_ = dataLn.Close()
				}
				writeLine(conn, "550 File not found")
				continue
			}
			dc, _ := dataLn.Accept()
			_ = dataLn.Close()
			writeLine(conn, "150 Opening RETR data connection")
			if protP {
				tdc := tls.Server(dc, srvTLS)
				_ = tdc.Handshake()
				dc = tdc
			}
			_, _ = dc.Write([]byte(content))
			_ = dc.Close()
			writeLine(conn, "226 Transfer complete")
		case "QUIT":
			writeLine(conn, "221 Goodbye")
			return
		}
	}
}

func TestExplicitFTPSWalkFilterAndParallelDownload(t *testing.T) {
	dirs := map[string][]string{
		"/": {
			"type=dir; hello",
			"type=dir; skipme",
			"type=file;size=4; root.txt",
		},
		"/hello": {
			"type=file;size=5; a.txt",
			"type=file;size=6; b.txt",
		},
		"/skipme": {
			"type=file;size=3; ignored.txt",
		},
	}
	files := map[string]string{
		"/root.txt":           "root",
		"/hello/a.txt":        "alpha",
		"/hello/b.txt":        "beta!!",
		"/skipme/ignored.txt": "zzz",
	}

	addr := startMockExplicitFTPSServer(t, dirs, files)
	ctx := context.Background()
	tlsCfg := &tls.Config{InsecureSkipVerify: true}

	dial := func(dialCtx context.Context) (*FTPSClient, error) {
		c, err := Dial(dialCtx, addr, TLSExplicit, tlsCfg, 5*time.Second)
		if err != nil {
			return nil, err
		}
		if err := c.Login("u", "p"); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	}

	client, err := dial(ctx)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer client.Close()

	matched, err := client.FindFilteredFiles(ctx, "/", FilterOptions{
		IncludeDirs: []string{"hello"},
		ExcludeDirs: []string{"skipme"},
	})
	if err != nil {
		t.Fatalf("FindFilteredFiles failed: %v", err)
	}
	if len(matched) != 2 {
		t.Fatalf("got %d files, want 2: %+v", len(matched), matched)
	}

	outDir := t.TempDir()
	outRoot, err := openOutputRoot(outDir)
	if err != nil {
		t.Fatalf("openOutputRoot failed: %v", err)
	}
	defer outRoot.Close()

	tasks := buildDownloadTasks(matched, "/")

	// 測試額外 Worker 模擬連線失敗時，仍會優雅降級由主連線完成所有下載且不算失敗
	flakyDial := func(context.Context) (*FTPSClient, error) {
		return nil, errors.New("max connections reached")
	}

	res := downloadBatch(ctx, client, flakyDial, outRoot, tasks, 3)
	if len(res.failures) != 0 {
		t.Fatalf("unexpected failures: %+v", res.failures)
	}
	// 共 2 個檔案時最多啟動 2 個 Worker (Worker 0 重用主連線 + 1 個額外 Worker)
	if len(res.workerWarnings) != 1 {
		t.Fatalf("expected 1 worker warning, got %d", len(res.workerWarnings))
	}
	if res.downloadedFiles != 2 {
		t.Fatalf("downloadedFiles = %d, want 2", res.downloadedFiles)
	}

	for _, rel := range []string{"hello/a.txt", "hello/b.txt"} {
		got, err := os.ReadFile(filepath.Join(outDir, rel))
		if err != nil {
			t.Fatalf("read %s failed: %v", rel, err)
		}
		if string(got) != files["/"+rel] {
			t.Fatalf("%s content = %q, want %q", rel, string(got), files["/"+rel])
		}
	}
}
