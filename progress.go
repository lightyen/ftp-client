package main

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// progressBar 提供執行緒安全的終端機即時進度條，並實作 io.Writer 可直接搭配 io.MultiWriter 使用。
type progressBar struct {
	totalFiles int64
	totalBytes int64
	doneFiles  atomic.Int64
	doneBytes  atomic.Int64
	startTime  time.Time
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func newProgressBar(totalFiles int, totalBytes int64) *progressBar {
	pb := &progressBar{
		totalFiles: int64(totalFiles),
		totalBytes: totalBytes,
		startTime:  time.Now(),
		stopCh:     make(chan struct{}),
	}
	pb.wg.Go(pb.run)
	return pb
}

// Write 實作 io.Writer，供 io.MultiWriter 在串流寫檔時同步累計已下載位元組數。
func (pb *progressBar) Write(p []byte) (int, error) {
	pb.doneBytes.Add(int64(len(p)))
	return len(p), nil
}

func (pb *progressBar) IncFile() {
	pb.doneFiles.Add(1)
}

func (pb *progressBar) Stop() {
	close(pb.stopCh)
	pb.wg.Wait()
}

func (pb *progressBar) run() {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			pb.render(false)
		case <-pb.stopCh:
			pb.render(true)
			fmt.Println()
			return
		}
	}
}

func (pb *progressBar) render(final bool) {
	doneB := pb.doneBytes.Load()
	doneF := pb.doneFiles.Load()
	displayTotal := max(pb.totalBytes, doneB)

	var ratio float64
	switch {
	case displayTotal > 0:
		ratio = float64(doneB) / float64(displayTotal)
	case pb.totalFiles > 0:
		ratio = float64(doneF) / float64(pb.totalFiles)
	default:
		ratio = 1
	}
	if ratio > 1 || (final && doneF == pb.totalFiles) {
		ratio = 1
	}

	const barWidth = 28
	filled := min(int(ratio*barWidth), barWidth)
	bar := strings.Repeat("█", filled) + strings.Repeat("░", barWidth-filled)

	elapsed := time.Since(pb.startTime).Seconds()
	var speed float64
	if elapsed > 0 {
		speed = float64(doneB) / elapsed
	}

	etaStr := "--"
	if final && doneF == pb.totalFiles {
		etaStr = "0s"
	} else if speed > 0 && displayTotal > doneB {
		eta := time.Duration(float64(displayTotal-doneB) / speed * float64(time.Second))
		etaStr = eta.Round(time.Second).String()
	}

	fmt.Printf("\r[%s] %5.1f%% | %d/%d 檔 | %s / %s | %s/s | ETA %s\033[K",
		bar,
		ratio*100,
		doneF, pb.totalFiles,
		formatBytes(doneB), formatBytes(displayTotal),
		formatBytes(int64(speed)),
		etaStr,
	)
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit && exp < 3; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGT"[exp])
}
