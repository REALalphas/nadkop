package router

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"nadkop/internal/core"
)

const geoStatusFile = "geo-update-status.json"

func (b backend) geoRoot() string   { return filepath.Join(filepath.Dir(b.config), "geodata") }
func (b backend) listsRoot() string { return filepath.Join(filepath.Dir(b.config), "lists") }

func (b backend) geoStatusPath() string { return filepath.Join(b.runtime, geoStatusFile) }

func (b backend) lastGeoUpdateTime() time.Time {
	if s, err := core.ReadActionStatus(b.geoStatusPath()); err == nil && s.OK && s.FinishedAt > 0 {
		return time.Unix(s.FinishedAt, 0)
	}
	if info, err := os.Stat(filepath.Join(b.geoRoot(), "current", "geosite.dat")); err == nil {
		return info.ModTime()
	}
	return time.Time{}
}

func (b backend) geoCatalogue() map[string]any {
	c := core.Config{}
	if data, err := os.ReadFile(b.config); err == nil {
		c, _ = core.ReadConfig(bytes.NewReader(data))
	}
	result := map[string]any{"items": []core.GeoItem{}, "sources": core.GeoURLs(c), "lists": core.RuleListStatuses(c.Lists, b.listsRoot())}
	if s, err := core.ReadActionStatus(b.geoStatusPath()); err == nil {
		result["lastUpdate"] = map[string]any{
			"state":     s.State,
			"ok":        s.OK,
			"updatedAt": s.FinishedAt,
			"error":     s.Error,
		}
	}
	db, err := core.OpenGeoDatabase(b.geoRoot())
	if err != nil {
		result["message"] = err.Error()
		return result
	}
	result["items"] = db.Catalogue()
	if info, err := os.Stat(filepath.Join(b.geoRoot(), "current", "geosite.dat")); err == nil {
		result["updatedAt"] = info.ModTime().Unix()
		result["geositeBytes"] = info.Size()
	}
	if info, err := os.Stat(filepath.Join(b.geoRoot(), "current", "geoip.dat")); err == nil {
		result["geoipBytes"] = info.Size()
	}
	return result
}

func (b backend) geoPreview(selector, query string, offset, limit int) (any, error) {
	db, err := core.OpenGeoDatabase(b.geoRoot())
	if err != nil {
		return nil, err
	}
	return db.Preview(selector, query, offset, limit)
}

func (b backend) updateGeo(ctx context.Context, settings *core.GeoSettings) (any, error) {
	unlock, err := b.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	data, _, _, err := b.read()
	if err != nil {
		return nil, err
	}
	c, err := core.ReadConfig(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if settings != nil {
		c.Geodata = *settings
	}
	if err = core.UpdateGeoData(ctx, c, b.geoRoot()); err != nil {
		return nil, err
	}
	return b.geoCatalogue(), nil
}
func configUsesSets(c core.Config) bool {
	for _, r := range c.Active().Rules {
		if len(r.Sets) > 0 {
			return true
		}
	}
	return false
}

func (b backend) updateGeoScheduled(ctx context.Context) error {
	return b.updateGeoScheduledWith(ctx, core.UpdateGeoData, b.refresh)
}

func (b backend) updateGeoScheduledWith(
	ctx context.Context,
	fetch func(context.Context, core.Config, string) error,
	refresh func(context.Context) error,
) error {
	generation, _ := filepath.EvalSymlinks(filepath.Join(b.runtime, "current"))
	s := core.ActionStatus{
		Generation:   generation,
		PID:          os.Getpid(),
		ProcessStart: core.ProcessStart(os.Getpid()),
		State:        "running",
		StartedAt:    time.Now().Unix(),
		Total:        1,
	}
	path := b.geoStatusPath()
	publish := func() {
		if core.WriteActionStatus(path, s) != nil {
			_ = os.Remove(path)
		}
	}
	publish()

	unlock, err := b.lock()
	var usesSets bool
	if err == nil {
		data, _, _, readErr := b.read()
		if readErr != nil {
			err = readErr
		} else {
			c, cfgErr := core.ReadConfig(bytes.NewReader(data))
			if cfgErr != nil {
				err = cfgErr
			} else {
				usesSets = configUsesSets(c)
				err = fetch(ctx, c, b.geoRoot())
			}
		}
		unlock()
	}
	if err == nil && usesSets {
		if refreshErr := refresh(ctx); refreshErr != nil {
			err = fmt.Errorf("geodatabase updated, but reload failed: %w", refreshErr)
		}
	}

	s.Generation, _ = filepath.EvalSymlinks(filepath.Join(b.runtime, "current"))
	s.Completed, s.FinishedAt, s.OK, s.State = 1, time.Now().Unix(), err == nil, "ok"
	if err != nil {
		s.State, s.Failed = "error", 1
		s.Error = "Automatic geodatabase update failed; inspect service status"
	}
	publish()
	return err
}

func (b backend) updateLists(ctx context.Context) (any, error) {
	unlock, err := b.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	data, _, _, err := b.read()
	if err != nil {
		return nil, err
	}
	c, err := core.ReadConfig(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if len(c.Lists) == 0 {
		return b.geoCatalogue(), nil
	}
	if _, err = core.UpdateRuleLists(ctx, c, b.listsRoot()); err != nil {
		return nil, err
	}
	return b.geoCatalogue(), nil
}
