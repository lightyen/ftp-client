package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// TLSMode 定義 FTP 連線的加密模式，實作 encoding.TextMarshaler / TextUnmarshaler 供 flag.TextVar 直接解析驗證。
type TLSMode string

const (
	TLSExplicit TLSMode = "explicit" // Explicit FTPS (RFC 4217: 明文連線後透過 AUTH TLS 升級)
	TLSImplicit TLSMode = "implicit" // Implicit FTPS (連線即建立 TLS)
	TLSPlain    TLSMode = "plain"    // 明文 FTP (不加密)
)

func (m TLSMode) MarshalText() ([]byte, error) {
	return []byte(m), nil
}

func (m *TLSMode) UnmarshalText(text []byte) error {
	v := TLSMode(strings.ToLower(strings.TrimSpace(string(text))))
	switch v {
	case TLSExplicit, TLSImplicit, TLSPlain:
		*m = v
		return nil
	default:
		return fmt.Errorf("不支援的連線模式 %q (可用: explicit, implicit, plain)", string(text))
	}
}

// FTPSClient 為純 Go 標準庫實作的簡易 Explicit FTPS 客戶端。
type FTPSClient struct {
	host    string
	mode    TLSMode
	dataTLS bool
	rawConn net.Conn
	tp      *textproto.Conn
	tlsCfg  *tls.Config
	timeout time.Duration
}

// Dial 建立連線，預設使用 Explicit FTPS (AUTH TLS)。
func Dial(ctx context.Context, addr string, mode TLSMode, tlsCfg *tls.Config, timeout time.Duration) (*FTPSClient, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("解析位址失敗 (%s): %w", addr, err)
	}

	cfg := prepareTLSConfig(mode, tlsCfg, host)

	dialer := &net.Dialer{Timeout: timeout}
	var rawConn net.Conn
	if mode == TLSImplicit {
		// Implicit FTPS：透過標準 tls.Dialer 直接完成 TCP 連線與 TLS 交握
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		rawConn, err = (&tls.Dialer{NetDialer: dialer, Config: cfg}).DialContext(dialCtx, "tcp", addr)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("Implicit FTPS 連線失敗: %w", err)
		}
	} else {
		rawConn, err = dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("TCP 連線失敗: %w", err)
		}
	}

	client := &FTPSClient{
		host:    host,
		mode:    mode,
		rawConn: rawConn,
		tp:      textproto.NewConn(rawConn),
		tlsCfg:  cfg,
		timeout: timeout,
	}

	// 讀取伺服器歡迎訊息 (220)
	if _, _, err := client.readResponse(220); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("讀取伺服器歡迎訊息 (220) 失敗: %w", err)
	}

	// Explicit FTPS：在明文收到 220 後發送 AUTH TLS，收到 234 後將控制通道升級為 TLS
	if mode == TLSExplicit {
		if _, _, err := client.cmd(234, "AUTH TLS"); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("AUTH TLS 失敗 (請確認伺服器支援 Explicit FTPS): %w", err)
		}

		tlsConn, err := upgradeTLS(ctx, rawConn, cfg, timeout)
		if err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("控制通道 TLS 交握失敗: %w", err)
		}

		client.rawConn = tlsConn
		client.tp = textproto.NewConn(tlsConn)
	}

	return client, nil
}

func prepareTLSConfig(mode TLSMode, base *tls.Config, host string) *tls.Config {
	if mode == TLSPlain {
		return nil
	}
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	// 啟用 TLS Session 快取，許多 FTPS 伺服器要求資料通道重用控制通道的 TLS Session
	if cfg.ClientSessionCache == nil {
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(32)
	}
	return cfg
}

func upgradeTLS(ctx context.Context, conn net.Conn, cfg *tls.Config, timeout time.Duration) (*tls.Conn, error) {
	tlsConn := tls.Client(conn, cfg)
	hsCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		return nil, err
	}
	return tlsConn, nil
}

// Login 進行帳號密碼登入，並在 FTPS 模式下設定加密資料通道 (PBSZ 0 + PROT P) 與二進位傳輸 (TYPE I)。
func (c *FTPSClient) Login(user, pass string) error {
	code, msg, err := c.cmd(0, "USER %s", user)
	if err != nil {
		return err
	}

	switch code {
	case 230:
		// 無需密碼直接登入成功
	case 331:
		if _, _, err := c.cmd(230, "PASS %s", pass); err != nil {
			return fmt.Errorf("密碼驗證失敗: %w", err)
		}
	default:
		return fmt.Errorf("USER 回應異常 (%d): %s", code, msg)
	}

	if err := c.negotiateDataTLS(); err != nil {
		return err
	}

	// 切換為 Binary 模式，避免下載檔案時位元組或換行符號被轉換
	if _, _, err := c.cmd(200, "TYPE I"); err != nil {
		return fmt.Errorf("設定 TYPE I 失敗: %w", err)
	}

	return nil
}

// negotiateDataTLS 依連線模式協商資料通道是否加密。
// Explicit FTPS 依 RFC 4217 必須完成 PBSZ 0 + PROT P；
// Implicit FTPS 則相容回傳 200 的標準伺服器與回傳 550 (僅加密控制通道，如 rclone --cert) 的伺服器。
func (c *FTPSClient) negotiateDataTLS() error {
	switch c.mode {
	case TLSExplicit:
		if _, _, err := c.cmd(200, "PBSZ 0"); err != nil {
			return fmt.Errorf("PBSZ 0 失敗: %w", err)
		}
		if _, _, err := c.cmd(200, "PROT P"); err != nil {
			return fmt.Errorf("PROT P 失敗: %w", err)
		}
		c.dataTLS = true
	case TLSImplicit:
		if code, _, _ := c.cmd(0, "PBSZ 0"); code == 200 {
			if pCode, _, _ := c.cmd(0, "PROT P"); pCode == 200 {
				c.dataTLS = true
			}
		}
	}
	return nil
}

// DownloadFile 下載單一遠端檔案並寫入 root 底下的相對路徑 relPath，回傳下載的總位元組數。
func (c *FTPSClient) DownloadFile(ctx context.Context, remotePath string, root *os.Root, relPath string) (int64, error) {
	return c.DownloadFileWithProgress(ctx, remotePath, root, relPath, nil)
}

// DownloadFileWithProgress 下載單一遠端檔案至 root 底下的相對路徑 relPath，
// 若提供 progress (io.Writer)，將透過 io.MultiWriter 在傳輸過程中即時回報已接收位元組。
func (c *FTPSClient) DownloadFileWithProgress(ctx context.Context, remotePath string, root *os.Root, relPath string, progress io.Writer) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !filepath.IsLocal(relPath) {
		return 0, fmt.Errorf("目標路徑 %q 不是合法的相對路徑", relPath)
	}

	dataConn, err := c.openDataConn(ctx, "RETR %s", remotePath)
	if err != nil {
		return 0, fmt.Errorf("請求下載 %q 失敗: %w", remotePath, err)
	}

	if dir := filepath.Dir(relPath); dir != "." && dir != "" {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			_ = dataConn.Close()
			_, _, _ = c.readResponse(0)
			return 0, fmt.Errorf("建立本機資料夾 %q 失敗: %w", dir, err)
		}
	}

	outFile, err := root.Create(relPath)
	if err != nil {
		_ = dataConn.Close()
		_, _, _ = c.readResponse(0)
		return 0, fmt.Errorf("建立本機檔案 %q 失敗: %w", relPath, err)
	}

	// 若收到取消訊號，立即中斷阻塞中的資料讀取
	stopCancel := context.AfterFunc(ctx, func() {
		_ = dataConn.SetReadDeadline(time.Now())
	})

	var dst io.Writer = outFile
	if progress != nil {
		dst = io.MultiWriter(outFile, progress)
	}

	written, copyErr := io.Copy(dst, dataConn)
	stopCancel()
	closeFileErr := outFile.Close()
	_ = dataConn.Close()

	if copyErr != nil {
		_ = root.Remove(relPath)
		if ctx.Err() != nil {
			return written, ctx.Err()
		}
		return written, fmt.Errorf("接收檔案內容失敗: %w", copyErr)
	}

	// 讀取控制通道的傳輸完成回應 (226 / 250)
	_, _, respErr := c.readResponse(2)

	if closeFileErr != nil {
		return written, fmt.Errorf("寫入本機檔案失敗: %w", closeFileErr)
	}
	if respErr != nil {
		return written, fmt.Errorf("確認傳輸完成狀態失敗: %w", respErr)
	}

	return written, nil
}

// Close 發送 QUIT 並關閉連線。
func (c *FTPSClient) Close() error {
	if c.tp == nil {
		return nil
	}
	_ = c.rawConn.SetDeadline(time.Now().Add(2 * time.Second))
	if id, err := c.tp.Cmd("QUIT"); err == nil {
		c.tp.StartResponse(id)
		_, _, _ = c.tp.ReadResponse(221)
		c.tp.EndResponse(id)
	}
	err := c.tp.Close()
	c.tp = nil
	return err
}

func (c *FTPSClient) readListLines(ctx context.Context, listCmd string) ([]string, error) {
	dataConn, err := c.openDataConn(ctx, "%s", listCmd)
	if err != nil {
		return nil, err
	}

	var lines []string
	scanner := bufio.NewScanner(dataConn)
	for scanner.Scan() {
		if line := scanner.Text(); line != "" {
			lines = append(lines, line)
		}
	}
	scanErr := scanner.Err()
	_ = dataConn.Close()

	if _, _, err := c.readResponse(2); err != nil {
		return nil, err
	}
	if scanErr != nil {
		return nil, scanErr
	}
	return lines, nil
}

// openDataConn 透過被動模式 (EPSV / PASV) 開啟資料連線並發送傳輸指令。
func (c *FTPSClient) openDataConn(ctx context.Context, format string, args ...any) (net.Conn, error) {
	dataAddr, err := c.passiveAddr()
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{Timeout: c.timeout}
	rawData, err := dialer.DialContext(ctx, "tcp", dataAddr)
	if err != nil {
		return nil, fmt.Errorf("連線被動資料通道 (%s) 失敗: %w", dataAddr, err)
	}

	_ = c.rawConn.SetDeadline(time.Now().Add(c.timeout))
	id, err := c.tp.Cmd(format, args...)
	if err != nil {
		_ = c.rawConn.SetDeadline(time.Time{})
		_ = rawData.Close()
		return nil, err
	}

	if !c.dataTLS {
		c.tp.StartResponse(id)
		_, _, err = c.tp.ReadResponse(1)
		c.tp.EndResponse(id)
		_ = c.rawConn.SetDeadline(time.Time{})
		if err != nil {
			_ = rawData.Close()
			return nil, err
		}
		return rawData, nil
	}

	// PROT P 加密資料通道：並行執行資料通道 TLS 交握與讀取控制通道 1xx (150/125)，
	// 同時相容「先送 150 再 TLS 交握」與「先完成 TLS 交握再送 150」的各種 FTPS 伺服器。
	type hsResult struct {
		conn *tls.Conn
		err  error
	}
	hsCh := make(chan hsResult, 1)
	go func() {
		conn, hsErr := upgradeTLS(ctx, rawData, c.tlsCfg, c.timeout)
		hsCh <- hsResult{conn: conn, err: hsErr}
	}()

	c.tp.StartResponse(id)
	_, _, err = c.tp.ReadResponse(1)
	c.tp.EndResponse(id)
	_ = c.rawConn.SetDeadline(time.Time{})
	if err != nil {
		_ = rawData.Close()
		<-hsCh
		return nil, err
	}

	res := <-hsCh
	if res.err != nil {
		_ = rawData.Close()
		return nil, fmt.Errorf("資料通道 TLS 交握失敗: %w", res.err)
	}

	return res.conn, nil
}

// passiveAddr 優先使用 EPSV，若伺服器不支援則退回 PASV。
func (c *FTPSClient) passiveAddr() (string, error) {
	if _, msg, err := c.cmd(229, "EPSV"); err == nil {
		if port, parseErr := parseEPSVPort(msg); parseErr == nil {
			return net.JoinHostPort(c.host, strconv.Itoa(port)), nil
		}
	}

	_, msg, err := c.cmd(227, "PASV")
	if err != nil {
		return "", fmt.Errorf("進入被動模式 (EPSV/PASV) 失敗: %w", err)
	}
	return parsePASVAddr(msg, c.host)
}

func (c *FTPSClient) pwd() (string, error) {
	_, msg, err := c.cmd(257, "PWD")
	if err != nil {
		return "", err
	}
	return parsePWD(msg)
}

func (c *FTPSClient) cmd(expectCode int, format string, args ...any) (int, string, error) {
	_ = c.rawConn.SetDeadline(time.Now().Add(c.timeout))
	defer func() {
		_ = c.rawConn.SetDeadline(time.Time{})
	}()

	id, err := c.tp.Cmd(format, args...)
	if err != nil {
		return 0, "", err
	}
	c.tp.StartResponse(id)
	defer c.tp.EndResponse(id)

	return c.tp.ReadResponse(expectCode)
}

func (c *FTPSClient) readResponse(expectCode int) (int, string, error) {
	_ = c.rawConn.SetDeadline(time.Now().Add(c.timeout))
	defer func() {
		_ = c.rawConn.SetDeadline(time.Time{})
	}()
	return c.tp.ReadResponse(expectCode)
}
