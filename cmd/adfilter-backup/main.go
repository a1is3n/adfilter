// adfilter-backup, PostgreSQL ve ClickHouse (şema + özet tabloları; ham
// sorgu logları hariç) yedeklerini alır ve geri yükler.
//
//	adfilter-backup run                       her gün ADFILTER_BACKUP_TIME'da yedek alır (servis)
//	adfilter-backup once                      hemen bir yedek alır
//	adfilter-backup list                      yedekleri listeler ve doğrular
//	adfilter-backup restore-postgres NAME     PostgreSQL'i geri yükler (adfilter-api durdurulmuş olmalı)
//	adfilter-backup restore-clickhouse NAME   ClickHouse şemasını ve özet tablolarını geri yükler
//
// Ortam değişkenleri:
//
//	ADFILTER_BACKUP_DIR        hedef dizin (varsayılan /backups)
//	ADFILTER_BACKUP_TIME       günlük yedek saati, yerel saat (varsayılan 02:30)
//	ADFILTER_BACKUP_KEEP_DAYS  saklama süresi (varsayılan 14)
//	ADFILTER_BACKUP_TZ         saat dilimi (varsayılan Europe/Istanbul)
//	ADFILTER_DATABASE_URL(_FILE)
//	ADFILTER_CLICKHOUSE_URL, ADFILTER_CLICKHOUSE_PASSWORD(_FILE), ADFILTER_CLICKHOUSE_CA_FILE
//	  (kullanıcı adfilter_api; URL boşsa ClickHouse yedeklenmez)
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/a1is3n/adfilter/internal/backup"
	"github.com/a1is3n/adfilter/internal/clickhouse"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "kullanım: adfilter-backup run | once | list | restore-postgres AD | restore-clickhouse AD")
		os.Exit(2)
	}
	cfg, loc, at, err := config(log)
	if err != nil {
		log.Error("yapılandırma", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	switch os.Args[1] {
	case "run":
		schedule(ctx, cfg, loc, at, log)
	case "once":
		if _, err := once(ctx, cfg, log); err != nil {
			os.Exit(1)
		}
	case "list":
		names, err := backup.List(cfg.Dir)
		if err != nil {
			log.Error("yedekler okunamadı", "err", err)
			os.Exit(1)
		}
		for _, n := range names {
			m, err := backup.Verify(filepath.Join(cfg.Dir, n))
			status := "sağlam"
			if err != nil {
				status = "BOZUK: " + err.Error()
			}
			rows := ""
			if m != nil && m.ClickHouse {
				rows = fmt.Sprintf(" clickhouse=%v", m.Rows)
			}
			fmt.Printf("%s  %s%s\n", n, status, rows)
		}
	case "restore-postgres", "restore-clickhouse":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "yedek adı gerekli (adfilter-backup list)")
			os.Exit(2)
		}
		path := filepath.Join(cfg.Dir, filepath.Base(os.Args[2]))
		if _, err := backup.Verify(path); err != nil {
			log.Error("yedek doğrulanamadı", "backup", path, "err", err)
			os.Exit(1)
		}
		if os.Args[1] == "restore-postgres" {
			err = cfg.RestorePostgres(ctx, path)
		} else {
			err = cfg.RestoreClickHouse(ctx, path)
		}
		if err != nil {
			log.Error("geri yükleme başarısız", "backup", path, "err", err)
			os.Exit(1)
		}
		log.Info("geri yüklendi", "backup", path, "target", strings.TrimPrefix(os.Args[1], "restore-"))
	default:
		fmt.Fprintln(os.Stderr, "bilinmeyen komut:", os.Args[1])
		os.Exit(2)
	}
}

func once(ctx context.Context, cfg *backup.Config, log *slog.Logger) (string, error) {
	start := time.Now()
	path, err := cfg.Run(ctx)
	if err != nil {
		log.Error("yedek alınamadı", "event", "backup_failed", "err", err)
		writeStatus(cfg.Dir, "FAILED "+time.Now().UTC().Format(time.RFC3339)+" "+err.Error())
		return "", err
	}
	log.Info("yedek alındı", "event", "backup_ok", "path", path, "duration", time.Since(start).Round(time.Second))
	writeStatus(cfg.Dir, "OK "+time.Now().UTC().Format(time.RFC3339)+" "+filepath.Base(path))
	return path, nil
}

// writeStatus son yedeğin sonucunu yazar (izleme ve KURULUM.md'deki denetim için).
func writeStatus(dir, line string) {
	os.WriteFile(filepath.Join(dir, "last-status"), []byte(line+"\n"), 0o640)
}

// schedule her gün at saatinde yedek alır. Başarısız yedek 1 saat sonra
// (aynı gün içinde en fazla 3 kez) yeniden denenir.
func schedule(ctx context.Context, cfg *backup.Config, loc *time.Location, at time.Duration, log *slog.Logger) {
	log.Info("yedekleme zamanlayıcısı", "dir", cfg.Dir, "time", fmt.Sprintf("%02d:%02d", int(at.Hours()), int(at.Minutes())%60),
		"tz", loc.String(), "keep", cfg.Keep)
	for {
		now := time.Now().In(loc)
		next := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc).Add(at)
		if !next.After(now) {
			next = next.AddDate(0, 0, 1)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		for try := 0; try < 3; try++ {
			if _, err := once(ctx, cfg, log); err == nil || ctx.Err() != nil {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Hour):
			}
		}
	}
}

func config(log *slog.Logger) (*backup.Config, *time.Location, time.Duration, error) {
	env := func(k, def string) string {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
		return def
	}
	secret := func(k string) (string, error) {
		if v := os.Getenv(k); v != "" {
			return strings.TrimSpace(v), nil
		}
		if f := os.Getenv(k + "_FILE"); f != "" {
			b, err := os.ReadFile(f)
			return strings.TrimSpace(string(b)), err
		}
		return "", nil
	}
	loc, err := time.LoadLocation(env("ADFILTER_BACKUP_TZ", "Europe/Istanbul"))
	if err != nil {
		return nil, nil, 0, err
	}
	hm, err := time.Parse("15:04", env("ADFILTER_BACKUP_TIME", "02:30"))
	if err != nil {
		return nil, nil, 0, errors.New("ADFILTER_BACKUP_TIME SS:DD biçiminde olmalı")
	}
	at := time.Duration(hm.Hour())*time.Hour + time.Duration(hm.Minute())*time.Minute
	days, err := strconv.Atoi(env("ADFILTER_BACKUP_KEEP_DAYS", "14"))
	if err != nil || days < 1 {
		return nil, nil, 0, errors.New("ADFILTER_BACKUP_KEEP_DAYS pozitif bir sayı olmalı")
	}
	dbURL, err := secret("ADFILTER_DATABASE_URL")
	if err != nil || dbURL == "" {
		return nil, nil, 0, fmt.Errorf("ADFILTER_DATABASE_URL(_FILE) gerekli: %v", err)
	}
	cfg := &backup.Config{Dir: env("ADFILTER_BACKUP_DIR", "/backups"), DatabaseURL: dbURL, Keep: time.Duration(days) * 24 * time.Hour,
		Log: log, Now: func() time.Time { return time.Now().In(loc) }}
	if err := os.MkdirAll(cfg.Dir, 0o750); err != nil {
		return nil, nil, 0, err
	}
	if u := os.Getenv("ADFILTER_CLICKHOUSE_URL"); u != "" {
		pw, err := secret("ADFILTER_CLICKHOUSE_PASSWORD")
		if err != nil {
			return nil, nil, 0, err
		}
		ch, err := clickhouse.New(clickhouse.Config{URL: u, User: env("ADFILTER_CLICKHOUSE_USER", "adfilter_api"), Password: pw,
			CAFile: os.Getenv("ADFILTER_CLICKHOUSE_CA_FILE"), Timeout: time.Hour})
		if err != nil {
			return nil, nil, 0, err
		}
		cfg.ClickHouse = ch
	}
	return cfg, loc, at, nil
}
