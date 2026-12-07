package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/a1is3n/adfilter/internal/nodestatus"
)

func (c *Client) signalReport() {
	select {
	case c.reportNow <- struct{}{}:
	default:
	}
}

// reportLoop bağlıyken düzenli olarak (ve her bağlanışta hemen) durum
// raporu gönderir. Gönderilemeyen rapor bir sonrakini bekler.
func (c *Client) reportLoop(ctx context.Context) {
	t := time.NewTicker(nodestatus.Interval)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.reportNow:
		}
		if !c.connected.Load() {
			continue
		}
		if err := c.sendReport(ctx); err != nil {
			if !failing {
				c.cfg.Warnf("durum raporu gönderilemedi: %v", err)
			}
			failing = true
		} else {
			failing = false
		}
	}
}

func (c *Client) sendReport(ctx context.Context) error {
	rep := c.cfg.Report()
	if rep.Node == "" {
		rep.Node = c.cfg.NodeName
	}
	body, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, "https://"+c.cfg.Addr+"/v1/status", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK, http.StatusNotFound: // 404: eski API
		return nil
	}
	return fmt.Errorf("HTTP %d", resp.StatusCode)
}
