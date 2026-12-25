package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ADBClient 透過本機 ADB Server (預設 127.0.0.1:5037) 的原生 sync 二進位協定進行目錄讀取與檔案串流下載（不壓縮、不經 tar 或 shell）。
type ADBClient struct {
	mu        sync.Mutex
	conn      net.Conn
	br        *bufio.Reader
	timeout   time.Duration
	hasStatV2 bool
	hasLsV2   bool
}

type adbFeatures struct {
	statV2 bool
	lsV2   bool
}

// ProbeADB 確認 ADB Server 可連線（必要時自動執行 adb start-server），若 device 為 host:port 會嘗試自動 adb connect，並查詢裝置支援的 sync V2 特性。
func ProbeADB(ctx context.Context, adbAddr, device string, timeout time.Duration) (adbFeatures, error) {
	if device != "" && strings.Contains(device, ":") {
		if conn, br, err := dialADBServer(ctx, adbAddr, timeout, true); err == nil {
			_, _ = adbQuery(conn, br, "host:connect:"+device)
			_ = conn.Close()
		}
	}

	conn, br, err := dialADBServer(ctx, adbAddr, timeout, true)
	if err != nil {
		return adbFeatures{}, err
	}
	defer conn.Close()

	cmd := "host:features"
	if device != "" {
		cmd = "host-serial:" + device + ":features"
	}
	featStr, err := adbQuery(conn, br, cmd)
	if err != nil {
		return adbFeatures{}, err
	}
	feats := strings.Split(featStr, ",")
	return adbFeatures{
		statV2: slices.Contains(feats, "stat_v2"),
		lsV2:   slices.Contains(feats, "ls_v2"),
	}, nil
}

// Dial 建立一條進入 sync: 模式的 ADB 裝置傳輸連線。
func Dial(ctx context.Context, adbAddr, device string, timeout time.Duration, feats adbFeatures) (*ADBClient, error) {
	conn, br, err := dialADBServer(ctx, adbAddr, timeout, false)
	if err != nil {
		return nil, err
	}

	transportCmd := "host:transport-any"
	if device != "" {
		transportCmd = "host:transport:" + device
	}
	if err := adbStatus(conn, br, transportCmd); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("選取 ADB 裝置失敗: %w", err)
	}
	if err := adbStatus(conn, br, "sync:"); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("啟動 ADB sync 模式失敗: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})

	return &ADBClient{
		conn:      conn,
		br:        br,
		timeout:   timeout,
		hasStatV2: feats.statV2,
		hasLsV2:   feats.lsV2,
	}, nil
}

func dialADBServer(ctx context.Context, adbAddr string, timeout time.Duration, autoStart bool) (net.Conn, *bufio.Reader, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", adbAddr)
	if err != nil && autoStart {
		host, _, _ := net.SplitHostPort(adbAddr)
		if host == "127.0.0.1" || host == "localhost" {
			if exec.CommandContext(ctx, "adb", "start-server").Run() == nil {
				conn, err = dialer.DialContext(ctx, "tcp", adbAddr)
			}
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("無法連線至 ADB Server (%s): %w", adbAddr, err)
	}
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	return conn, bufio.NewReaderSize(conn, 64*1024), nil
}

func adbStatus(conn net.Conn, br *bufio.Reader, cmd string) error {
	if _, err := fmt.Fprintf(conn, "%04x%s", len(cmd), cmd); err != nil {
		return err
	}
	var status [4]byte
	if _, err := io.ReadFull(br, status[:]); err != nil {
		return err
	}
	switch string(status[:]) {
	case "OKAY":
		return nil
	case "FAIL":
		msg, err := readHexString(br)
		if err != nil {
			return err
		}
		return errors.New(msg)
	default:
		return fmt.Errorf("未知的 ADB 回應狀態 %q", status[:])
	}
}

func adbQuery(conn net.Conn, br *bufio.Reader, cmd string) (string, error) {
	if err := adbStatus(conn, br, cmd); err != nil {
		return "", err
	}
	return readHexString(br)
}

func readHexString(br *bufio.Reader) (string, error) {
	var lenHex [4]byte
	if _, err := io.ReadFull(br, lenHex[:]); err != nil {
		return "", err
	}
	n, err := strconv.ParseUint(string(lenHex[:]), 16, 32)
	if err != nil {
		return "", err
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(br, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func (c *ADBClient) sendSyncReq(id, remotePath string) error {
	buf := make([]byte, 8+len(remotePath))
	copy(buf[:4], id)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(len(remotePath)))
	copy(buf[8:], remotePath)
	_, err := c.conn.Write(buf)
	return err
}

func (c *ADBClient) beginOp(ctx context.Context, d time.Duration) func() {
	if d > 0 {
		_ = c.conn.SetDeadline(time.Now().Add(d))
	}
	stop := context.AfterFunc(ctx, func() { _ = c.conn.SetDeadline(time.Now()) })
	return func() {
		stop()
		_ = c.conn.SetDeadline(time.Time{})
	}
}

// Stat 查詢遠端路徑資訊（會自動跟隨 symlink，如 /sdcard）。
func (c *ADBClient) Stat(ctx context.Context, remotePath string) (Entry, error) {
	if err := ctx.Err(); err != nil {
		return Entry{}, err
	}
	remotePath = normalizeRemoteDir(remotePath)

	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.beginOp(ctx, max(c.timeout, 15*time.Second))()

	if c.hasStatV2 {
		if err := c.sendSyncReq("STA2", remotePath); err != nil {
			_ = c.conn.Close()
			return Entry{}, err
		}
		var resp [72]byte
		if _, err := io.ReadFull(c.br, resp[:]); err != nil {
			_ = c.conn.Close()
			return Entry{}, err
		}
		if string(resp[:4]) != "STA2" {
			_ = c.conn.Close()
			return Entry{}, fmt.Errorf("未預期的 STA2 回應 %q", resp[:4])
		}
		if errno := binary.LittleEndian.Uint32(resp[4:8]); errno != 0 {
			return Entry{}, errnoToErr(errno)
		}
		mode := binary.LittleEndian.Uint32(resp[24:28])
		size := int64(binary.LittleEndian.Uint64(resp[40:48]))
		return Entry{
			Name:  path.Base(remotePath),
			Path:  remotePath,
			Size:  size,
			IsDir: (mode & 0o170000) == 0o040000,
		}, nil
	}

	return c.statV1Locked(remotePath, true)
}

func (c *ADBClient) statV1Locked(remotePath string, followLink bool) (Entry, error) {
	if err := c.sendSyncReq("STAT", remotePath); err != nil {
		_ = c.conn.Close()
		return Entry{}, err
	}
	var resp [16]byte
	if _, err := io.ReadFull(c.br, resp[:]); err != nil {
		_ = c.conn.Close()
		return Entry{}, err
	}
	if string(resp[:4]) != "STAT" {
		_ = c.conn.Close()
		return Entry{}, fmt.Errorf("未預期的 STAT 回應 %q", resp[:4])
	}
	mode := binary.LittleEndian.Uint32(resp[4:8])
	if mode == 0 {
		return Entry{}, fs.ErrNotExist
	}
	if followLink && (mode&0o170000) == 0o120000 && !strings.HasSuffix(remotePath, "/") {
		if target, err := c.statV1Locked(remotePath+"/", false); err == nil {
			target.Name, target.Path = path.Base(remotePath), remotePath
			return target, nil
		}
	}
	return Entry{
		Name:  path.Base(remotePath),
		Path:  remotePath,
		Size:  int64(binary.LittleEndian.Uint32(resp[8:12])),
		IsDir: (mode & 0o170000) == 0o040000,
	}, nil
}

// readDir 使用 ADB sync LIS2 / LIST 列出遠端目錄項目，不經由 shell。
func (c *ADBClient) readDir(ctx context.Context, dir string) ([]Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanDir := normalizeRemoteDir(dir)

	entries, rawSeen, symlinks, err := c.listRaw(ctx, cleanDir)
	if err != nil {
		return nil, err
	}

	// 解析目錄底下的 symlink（例如根目錄下的 /sdcard）實際指向資料夾或檔案
	for _, idx := range symlinks {
		if st, err := c.Stat(ctx, entries[idx].Path); err == nil {
			entries[idx].IsDir, entries[idx].Size = st.IsDir, st.Size
		}
	}

	// ADB LIST/LIS2 對不存在或無權限的目錄會直接回傳 DONE (0 筆)；若連 "." / ".." 都沒收到則透過 Stat 確認目錄狀態
	if rawSeen == 0 {
		st, err := c.Stat(ctx, cleanDir)
		if err != nil {
			return nil, err
		}
		if !st.IsDir {
			return nil, fmt.Errorf("%q 不是資料夾", cleanDir)
		}
	}
	return entries, nil
}

func (c *ADBClient) listRaw(ctx context.Context, cleanDir string) (entries []Entry, rawSeen int, symlinks []int, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.beginOp(ctx, max(c.timeout, 60*time.Second))()

	if c.hasLsV2 {
		if err := c.sendSyncReq("LIS2", cleanDir); err != nil {
			_ = c.conn.Close()
			return nil, 0, nil, err
		}
		var hdr [76]byte
		for {
			if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
				_ = c.conn.Close()
				return nil, 0, nil, err
			}
			switch string(hdr[:4]) {
			case "DONE":
				return entries, rawSeen, symlinks, nil
			case "DNT2":
				nameLen := binary.LittleEndian.Uint32(hdr[72:76])
				nameBytes := make([]byte, nameLen)
				if _, err := io.ReadFull(c.br, nameBytes); err != nil {
					_ = c.conn.Close()
					return nil, 0, nil, err
				}
				rawSeen++
				name := string(nameBytes)
				if name == "" || name == "." || name == ".." || binary.LittleEndian.Uint32(hdr[4:8]) != 0 {
					continue
				}
				mode := binary.LittleEndian.Uint32(hdr[24:28])
				size := int64(binary.LittleEndian.Uint64(hdr[40:48]))
				if (mode & 0o170000) == 0o120000 {
					symlinks = append(symlinks, len(entries))
				}
				entries = append(entries, Entry{
					Name:  name,
					Path:  path.Join(cleanDir, name),
					Size:  size,
					IsDir: (mode & 0o170000) == 0o040000,
				})
			default:
				_ = c.conn.Close()
				return nil, 0, nil, fmt.Errorf("未預期的 LIS2 回應 %q", hdr[:4])
			}
		}
	}

	if err := c.sendSyncReq("LIST", cleanDir); err != nil {
		_ = c.conn.Close()
		return nil, 0, nil, err
	}
	var hdr [20]byte
	for {
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			_ = c.conn.Close()
			return nil, 0, nil, err
		}
		switch string(hdr[:4]) {
		case "DONE":
			return entries, rawSeen, symlinks, nil
		case "DENT":
			nameLen := binary.LittleEndian.Uint32(hdr[16:20])
			nameBytes := make([]byte, nameLen)
			if _, err := io.ReadFull(c.br, nameBytes); err != nil {
				_ = c.conn.Close()
				return nil, 0, nil, err
			}
			rawSeen++
			name := string(nameBytes)
			if name == "" || name == "." || name == ".." {
				continue
			}
			mode := binary.LittleEndian.Uint32(hdr[4:8])
			if (mode & 0o170000) == 0o120000 {
				symlinks = append(symlinks, len(entries))
			}
			entries = append(entries, Entry{
				Name:  name,
				Path:  path.Join(cleanDir, name),
				Size:  int64(binary.LittleEndian.Uint32(hdr[8:12])),
				IsDir: (mode & 0o170000) == 0o040000,
			})
		default:
			_ = c.conn.Close()
			return nil, 0, nil, fmt.Errorf("未預期的 LIST 回應 %q", hdr[:4])
		}
	}
}

// DownloadFile 透過 ADB sync RECV 原生未壓縮串流下載單一檔案，先寫入 .part 暫存檔再原子改名。
func (c *ADBClient) DownloadFile(ctx context.Context, remotePath string, root *os.Root, relPath string, progress io.Writer) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	if dir := filepath.Dir(relPath); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return 0, fmt.Errorf("建立本機資料夾 %q 失敗: %w", dir, err)
		}
	}

	tmpPath := relPath + ".part"
	outFile, err := root.Create(tmpPath)
	if err != nil {
		return 0, fmt.Errorf("建立本機暫存檔 %q 失敗: %w", tmpPath, err)
	}

	var dst io.Writer = outFile
	if progress != nil {
		dst = io.MultiWriter(outFile, progress)
	}

	written, recvErr := c.recvStream(ctx, remotePath, dst)
	closeErr := outFile.Close()

	if err := cmp.Or(recvErr, closeErr); err != nil {
		_ = root.Remove(tmpPath)
		if ctx.Err() != nil {
			return written, ctx.Err()
		}
		return written, err
	}
	if err := root.Rename(tmpPath, relPath); err != nil {
		_ = root.Remove(tmpPath)
		return written, fmt.Errorf("寫入本機檔案 %q 失敗: %w", relPath, err)
	}
	return written, nil
}

func (c *ADBClient) recvStream(ctx context.Context, remotePath string, dst io.Writer) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	chunkTimeout := max(c.timeout, 30*time.Second)
	stop := context.AfterFunc(ctx, func() { _ = c.conn.SetDeadline(time.Now()) })
	defer func() {
		stop()
		_ = c.conn.SetDeadline(time.Time{})
	}()

	_ = c.conn.SetDeadline(time.Now().Add(chunkTimeout))
	if err := c.sendSyncReq("RECV", remotePath); err != nil {
		_ = c.conn.Close()
		return 0, fmt.Errorf("發送 RECV %q 失敗: %w", remotePath, err)
	}

	var (
		written int64
		hdr     [8]byte
	)
	for {
		_ = c.conn.SetDeadline(time.Now().Add(chunkTimeout))
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			_ = c.conn.Close()
			return written, fmt.Errorf("讀取檔案區塊標頭失敗: %w", err)
		}
		n := int64(binary.LittleEndian.Uint32(hdr[4:8]))
		switch string(hdr[:4]) {
		case "DATA":
			m, err := io.CopyN(dst, c.br, n)
			written += m
			if err != nil {
				_ = c.conn.Close()
				return written, fmt.Errorf("接收檔案內容失敗: %w", err)
			}
		case "DONE":
			return written, nil
		case "FAIL":
			msg := make([]byte, n)
			if _, err := io.ReadFull(c.br, msg); err != nil {
				_ = c.conn.Close()
				return written, err
			}
			return written, fmt.Errorf("遠端拒絕讀取 %q: %s", remotePath, msg)
		default:
			_ = c.conn.Close()
			return written, fmt.Errorf("未預期的 RECV 回應 %q", hdr[:4])
		}
	}
}

func (c *ADBClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	_ = c.conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
	_ = c.sendSyncReq("QUIT", "")
	err := c.conn.Close()
	c.conn = nil
	return err
}

func errnoToErr(errno uint32) error {
	switch errno {
	case 2:
		return fs.ErrNotExist
	case 13:
		return fs.ErrPermission
	default:
		return fmt.Errorf("遠端系統錯誤 (errno=%d)", errno)
	}
}
