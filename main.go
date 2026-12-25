package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

type cliConfig struct {
	adbAddr     string
	device      string
	dir         string
	dirListFile string
	skippedFile string
	includeDirs []string
	excludeDirs []string
	download    bool
	concurrency int
	outDir      string
	remoteFile  string
	timeout     time.Duration
}

func parseFlags() (cfg cliConfig) {
	flag.StringVar(&cfg.adbAddr, "adb", "127.0.0.1:5037", "ADB Server 位址 (host:port)")
	flag.StringVar(&cfg.device, "device", "", "Android 裝置序號或無線偵錯位址 (例如 192.168.68.53:41235；留空則自動選取目前已連線裝置)")
	flag.StringVar(&cfg.dir, "dir", "/sdcard", "起始遍歷的手機端資料夾")
	flag.StringVar(&cfg.dirListFile, "dir-list", "", "從檔案讀取目標遠端資料夾清單（每行一筆，支援完整路徑、相對於 -dir 的名稱或 * ? 萬用字元；# 開頭為註解）")
	flag.StringVar(&cfg.skippedFile, "skipped-file", "./skipped-dirs.txt", "使用 -dir-list 時，略過資料夾路徑的輸出檔案")
	flag.Func("dir-filter", "只下載符合名稱的資料夾內容，支援萬用字元與逗號分隔", func(s string) error {
		cfg.includeDirs = parseCSVPatterns(s)
		return nil
	})
	flag.Func("exclude-dir", "要排除不遍歷的資料夾名稱，支援萬用字元與逗號分隔", func(s string) error {
		cfg.excludeDirs = parseCSVPatterns(s)
		return nil
	})
	flag.BoolVar(&cfg.download, "download", false, "實際下載所有符合過濾條件的檔案 (未加此參數時僅預覽清單)")
	flag.IntVar(&cfg.concurrency, "concurrency", 8, "平行下載的同時 sync 通道數")
	flag.StringVar(&cfg.outDir, "out", "./downloads", "遞迴下載時的本機儲存根目錄")
	flag.StringVar(&cfg.remoteFile, "get", "", "單檔下載模式：指定單一遠端檔案路徑（支援完整路徑或相對於 -dir 的路徑）")
	flag.DurationVar(&cfg.timeout, "timeout", 10*time.Second, "連線與單一區塊逾時時間")
	flag.Parse()
	return cfg
}

func run(ctx context.Context, cfg cliConfig) error {
	targetLabel := cmp.Or(cfg.device, "預設已連線裝置")
	fmt.Printf("透過 ADB (%s) 連線至 %s...\n", cfg.adbAddr, targetLabel)

	feats, err := ProbeADB(ctx, cfg.adbAddr, cfg.device, cfg.timeout)
	if err != nil {
		return fmt.Errorf("ADB 連線錯誤: %w", err)
	}
	client, err := Dial(ctx, cfg.adbAddr, cfg.device, cfg.timeout, feats)
	if err != nil {
		return fmt.Errorf("ADB sync 啟動錯誤: %w", err)
	}
	defer client.Close()
	defer context.AfterFunc(ctx, func() { _ = client.Close() })()
	fmt.Println("連線成功")

	if cfg.remoteFile != "" {
		outRoot, err := openOutputRoot(cfg.outDir)
		if err != nil {
			return err
		}
		defer outRoot.Close()

		remotePath := resolveRemotePath(cfg.dir, cfg.remoteFile)
		relName := path.Base(remotePath)
		localPath := filepath.Join(cfg.outDir, relName)
		if rEntry, err := client.Stat(ctx, remotePath); err == nil && !rEntry.IsDir && isSameLocalFile(outRoot, relName, rEntry.Size) {
			fmt.Printf("檔案已存在且大小相同，略過下載: %s (%s)\n", localPath, formatBytes(rEntry.Size))
			return nil
		}
		n, err := client.DownloadFile(ctx, remotePath, outRoot, relName, nil)
		if err != nil {
			return fmt.Errorf("下載檔案失敗: %w", err)
		}
		fmt.Printf("已下載 %s -> %s (%s)\n", remotePath, localPath, formatBytes(n))
		return nil
	}

	if !cfg.download && cfg.dirListFile == "" {
		dir := normalizeRemoteDir(cfg.dir)
		entries, err := client.readDir(ctx, dir)
		if err != nil {
			return fmt.Errorf("讀取目錄失敗: %w", err)
		}
		slices.SortFunc(entries, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })

		var dirs, files []Entry
		var totalBytes int64
		for _, e := range entries {
			if e.Name == "" || strings.HasPrefix(e.Name, ".") {
				continue
			}
			if e.IsDir {
				if !matchAnyPattern(e.Name, cfg.excludeDirs) && (len(cfg.includeDirs) == 0 || matchAnyPattern(e.Name, cfg.includeDirs)) {
					dirs = append(dirs, e)
				}
			} else if len(cfg.includeDirs) == 0 {
				files = append(files, e)
				totalBytes += e.Size
			}
		}

		fmt.Printf("在 %s 第一層找到 %d 個資料夾、%d 個檔案 (共 %s):\n",
			dir, len(dirs), len(files), formatBytes(totalBytes))
		for _, d := range dirs {
			fmt.Printf(" - [DIR] %s\n", d.Path)
		}
		for _, f := range files {
			fmt.Printf(" - %s (%s)\n", f.Path, formatBytes(f.Size))
		}
		if len(dirs)+len(files) > 0 {
			fmt.Println("\n(預覽模式：僅顯示第一層；若要遞迴下載請加上 -download 參數)")
		}
		return nil
	}

	targetDirs := []string{normalizeRemoteDir(cfg.dir)}
	if cfg.dirListFile != "" {
		rawEntries, err := loadDirList(cfg.dirListFile)
		if err != nil {
			return err
		}
		var warnings []string
		if targetDirs, warnings, err = client.resolveTargetDirs(ctx, cfg.dir, rawEntries); err != nil {
			return fmt.Errorf("解析目標資料夾清單失敗: %w", err)
		}
		for _, w := range warnings {
			fmt.Fprintf(os.Stderr, "警告: %s\n", w)
		}
		if len(targetDirs) == 0 {
			fmt.Println("清單中沒有符合的遠端資料夾")
			return nil
		}
	}

	var outRoot *os.Root
	clients := []*ADBClient{client}
	if cfg.download {
		if outRoot, err = openOutputRoot(cfg.outDir); err != nil {
			return err
		}
		defer outRoot.Close()

		var (
			mu sync.Mutex
			wg sync.WaitGroup
		)
		for range max(cfg.concurrency-1, 0) {
			wg.Go(func() {
				if c, err := Dial(ctx, cfg.adbAddr, cfg.device, cfg.timeout, feats); err == nil {
					mu.Lock()
					clients = append(clients, c)
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		defer func() {
			for _, c := range clients[1:] {
				_ = c.Close()
			}
		}()
		defer context.AfterFunc(ctx, func() {
			for _, c := range clients[1:] {
				_ = c.Close()
			}
		})()
	}

	opts := FilterOptions{IncludeDirs: cfg.includeDirs, ExcludeDirs: cfg.excludeDirs}
	var (
		foundFiles      int
		foundBytes      int64
		downloadedFiles int
		downloadedBytes int64
		skippedFiles    int
		failures        []downloadFailure
		skippedFile     *os.File
		skippedCount    int
	)
	defer func() {
		if skippedFile != nil {
			_ = skippedFile.Close()
		}
	}()

	for i, dir := range targetDirs {
		fmt.Printf("[%d/%d] 讀取資料夾: %s\n", i+1, len(targetDirs), path.Base(dir))
		dirFiles, err := client.FindFilteredFiles(ctx, dir, opts, cfg.dirListFile == "")
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if cfg.dirListFile == "" {
				return fmt.Errorf("遍歷資料夾失敗: %w", err)
			}
			if cfg.skippedFile != "" {
				if skippedFile == nil {
					if skippedFile, err = os.Create(cfg.skippedFile); err != nil {
						return fmt.Errorf("建立略過資料夾清單 %q 失敗: %w", cfg.skippedFile, err)
					}
				}
				if _, err := fmt.Fprintln(skippedFile, dir); err != nil {
					return fmt.Errorf("寫入略過資料夾清單 %q 失敗: %w", cfg.skippedFile, err)
				}
			}
			skippedCount++
			continue
		}

		foundFiles += len(dirFiles)
		for _, f := range dirFiles {
			foundBytes += f.Size
		}

		if cfg.download && len(dirFiles) > 0 {
			pending, skipped := filterPendingTasks(outRoot, buildDownloadTasks(dirFiles, dir))
			skippedFiles += skipped
			if len(pending) == 0 {
				fmt.Printf("  已存在相同檔案，略過全部 %d 個檔案\n", skipped)
				continue
			}
			if skipped > 0 {
				fmt.Printf("  略過 %d 個已存在檔案，開始下載剩餘 %d 個檔案\n", skipped, len(pending))
			}
			res := downloadBatch(ctx, clients, outRoot, pending)
			downloadedFiles += res.downloadedFiles
			downloadedBytes += res.downloadedBytes
			failures = append(failures, res.failures...)
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
	}

	if skippedFile != nil {
		err := skippedFile.Close()
		skippedFile = nil
		if err != nil {
			return fmt.Errorf("關閉略過資料夾清單 %q 失敗: %w", cfg.skippedFile, err)
		}
		fmt.Printf("已將 %d 個略過的資料夾路徑寫入 %s\n", skippedCount, cfg.skippedFile)
	}

	if !cfg.download {
		fmt.Printf("在清單的 %d 個資料夾中找到 %d 個符合過濾條件的檔案 (共 %s)\n",
			len(targetDirs), foundFiles, formatBytes(foundBytes))
		if foundFiles > 0 {
			fmt.Println("\n(預覽模式：若要實際下載上述檔案，請加上 -download 參數)")
		}
		return nil
	}
	if foundFiles == 0 {
		fmt.Println("沒有找到符合過濾條件的檔案")
		return nil
	}

	if len(failures) > 0 {
		fmt.Fprintf(os.Stderr, "下載結束，有 %d 個檔案失敗:\n", len(failures))
		for _, f := range failures {
			fmt.Fprintf(os.Stderr, " - %s: %v\n", f.remotePath, f.err)
		}
		return errors.New("部分檔案下載失敗")
	}

	fmt.Printf("全部完成：新下載 %d 個檔案 (%s)，略過 %d 個已存在檔案，儲存至 %s\n",
		downloadedFiles, formatBytes(downloadedBytes), skippedFiles, cfg.outDir)
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, parseFlags()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
