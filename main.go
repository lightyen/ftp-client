package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

type cliConfig struct {
	addr        string
	user        string
	pass        string
	dir         string
	includeDirs []string
	excludeDirs []string
	download    bool
	concurrency int
	outDir      string
	remoteFile  string
	tlsMode     TLSMode
	insecure    bool
	timeout     time.Duration
}

func parseFlags() cliConfig {
	var cfg cliConfig

	flag.StringVar(&cfg.addr, "addr", "127.0.0.1:2121", "FTP 伺服器位址 (host:port)")
	flag.StringVar(&cfg.user, "user", "myuser", "登入帳號")
	flag.StringVar(&cfg.pass, "pass", "mypassword", "登入密碼")
	flag.StringVar(&cfg.dir, "dir", "/", "起始遍歷的遠端資料夾")
	flag.Func("dir-filter", "只下載符合名稱的資料夾內容，支援萬用字元與逗號分隔 (例如: hello 或 log*,backup*)", func(s string) error {
		cfg.includeDirs = parseCSVPatterns(s)
		return nil
	})
	flag.Func("exclude-dir", "要排除不遍歷的資料夾名稱，支援萬用字元與逗號分隔 (例如: .git,tmp)", func(s string) error {
		cfg.excludeDirs = parseCSVPatterns(s)
		return nil
	})
	flag.BoolVar(&cfg.download, "download", false, "實際下載所有符合過濾條件的檔案 (未加此參數時僅預覽清單)")
	flag.IntVar(&cfg.concurrency, "concurrency", 4, "平行下載的同時連線數 (每個 worker 會建立獨立 FTP 連線)")
	flag.StringVar(&cfg.outDir, "out", "./downloads", "遞迴下載時的本機儲存根目錄")
	flag.StringVar(&cfg.remoteFile, "get", "", "單檔下載模式：指定單一遠端檔案路徑 (例如 /hello/v.txt)")
	flag.TextVar(&cfg.tlsMode, "tls", TLSExplicit, "連線加密模式: explicit (預設 AUTH TLS) | implicit | plain")
	flag.BoolVar(&cfg.insecure, "insecure", false, "略過驗證伺服器 TLS 憑證 (自簽憑證測試用)")
	flag.DurationVar(&cfg.timeout, "timeout", 15*time.Second, "連線與指令逾時時間")
	flag.Parse()

	return cfg
}

func run(ctx context.Context, cfg cliConfig) error {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.insecure,
		ClientSessionCache: tls.NewLRUClientSessionCache(32),
	}

	dialAndLogin := func(dialCtx context.Context) (*FTPSClient, error) {
		c, err := Dial(dialCtx, cfg.addr, cfg.tlsMode, tlsCfg, cfg.timeout)
		if err != nil {
			return nil, fmt.Errorf("連線錯誤: %w", err)
		}
		if err := c.Login(cfg.user, cfg.pass); err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("登入錯誤: %w", err)
		}
		return c, nil
	}

	client, err := dialAndLogin(ctx)
	if err != nil {
		return err
	}
	defer client.Close()

	// 單檔下載模式
	if cfg.remoteFile != "" {
		outRoot, err := openOutputRoot(cfg.outDir)
		if err != nil {
			return err
		}
		defer outRoot.Close()

		relName := filepath.Base(cfg.remoteFile)
		n, err := client.DownloadFile(ctx, cfg.remoteFile, outRoot, relName)
		if err != nil {
			return fmt.Errorf("下載檔案失敗: %w", err)
		}
		fmt.Printf("已下載 %s -> %s (%s)\n", cfg.remoteFile, filepath.Join(cfg.outDir, relName), formatBytes(n))
		return nil
	}

	// 遞迴遍歷並過濾資料夾
	opts := FilterOptions{
		IncludeDirs: cfg.includeDirs,
		ExcludeDirs: cfg.excludeDirs,
	}

	files, err := client.FindFilteredFiles(ctx, cfg.dir, opts)
	if err != nil {
		return fmt.Errorf("遍歷資料夾失敗: %w", err)
	}

	var totalBytes int64
	for _, f := range files {
		totalBytes += f.Size
	}

	fmt.Printf("在 %s 找到 %d 個符合過濾條件的檔案 (共 %s):\n",
		normalizeRemoteDir(cfg.dir), len(files), formatBytes(totalBytes))
	for _, f := range files {
		fmt.Printf(" - %s (%s)\n", f.Path, formatBytes(f.Size))
	}

	if !cfg.download {
		if len(files) > 0 {
			fmt.Println("\n(預覽模式：若要實際下載上述檔案，請加上 -download 參數)")
		}
		return nil
	}
	if len(files) == 0 {
		return nil
	}

	outRoot, err := openOutputRoot(cfg.outDir)
	if err != nil {
		return err
	}
	defer outRoot.Close()

	tasks := buildDownloadTasks(files, cfg.dir)
	res := downloadBatch(ctx, client, dialAndLogin, outRoot, tasks, cfg.concurrency)
	for _, w := range res.workerWarnings {
		fmt.Fprintf(os.Stderr, "警告: %s\n", w)
	}

	if len(res.failures) > 0 {
		fmt.Fprintf(os.Stderr, "下載結束，有 %d 個檔案失敗:\n", len(res.failures))
		for _, f := range res.failures {
			fmt.Fprintf(os.Stderr, " - %s: %v\n", f.remotePath, f.err)
		}
		return errors.New("部分檔案下載失敗")
	}

	fmt.Printf("全部下載完成：%d 個檔案 (%s) 已儲存至 %s\n",
		res.downloadedFiles, formatBytes(res.downloadedBytes), cfg.outDir)
	return nil
}

func main() {
	cfg := parseFlags()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
