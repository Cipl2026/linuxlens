package monitor

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
)

// GeoClue2 D-Bus names (https://www.freedesktop.org/software/geoclue/docs/).
const (
	gcService   = "org.freedesktop.GeoClue2"
	gcManager   = "/org/freedesktop/GeoClue2/Manager"
	gcMgrIface  = "org.freedesktop.GeoClue2.Manager"
	gcCliIface  = "org.freedesktop.GeoClue2.Client"
	gcLocIface  = "org.freedesktop.GeoClue2.Location"
	gcDesktopID = "linuxlens" // the [linuxlens] section in /etc/geoclue/geoclue.conf

	gcAgentPath  = "/org/freedesktop/GeoClue2/Agent"
	gcAgentIface = "org.freedesktop.GeoClue2.Agent"

	gcAccuracyCity  = uint32(4)
	gcAccuracyExact = uint32(8)
)

// geoclueConfigHint is what an administrator adds to allow LinuxLens. GeoClue
// holds every client until an authorising agent exists for its user, and a
// server has no desktop agent, so LinuxLens acts as the agent for its own
// user only, which GeoClue permits only for IDs listed in [agent] whitelist.
const geoclueConfigHint = "To allow it, add \"linuxlens\" to the [agent] whitelist in /etc/geoclue/geoclue.conf (keep the existing entries), add a section [linuxlens] with allowed=true, system=true and users=, then restart geoclue. See the README."

// busConn is the small part of a D-Bus connection GeoClue needs. Tests use a
// fake; production uses godbus.
type busConn interface {
	Call(ctx context.Context, dest, path, method string, args ...any) ([]any, error)
	Get(dest, path, prop string) (any, error)
	Set(dest, path, prop string, v any) error
	// ExportAgent serves a GeoClue agent object that authorises only LinuxLens
	// itself, up to maxLevel.
	ExportAgent(maxLevel uint32) error
	// Subscribe returns signal bodies for iface.member emitted on path.
	Subscribe(path, iface, member string) (<-chan []any, error)
	Close() error
}

// geoclueLocator is the GeoClue2 location source. It never starts GeoClue: it
// is used only when the service is already running on the system bus.
type geoclueLocator struct {
	enabled   bool
	precision string
	dial      func() (busConn, error)
	wait      time.Duration
}

func (g *geoclueLocator) source() locationSource {
	return locationSource{ID: "geoclue", Name: "GeoClue2 (system D-Bus)", Locate: g.locate}
}

func (g *geoclueLocator) locate(ctx context.Context) locResult {
	if !g.enabled {
		return locResult{status: "disabled", detail: "Turned off (LINUXLENS_GEOCLUE=false)."}
	}
	wait := g.wait
	if wait == 0 {
		wait = 20 * time.Second
	}
	// GeoClue can hold a call open while it waits for an authorising agent
	// that never comes on a server, so every call shares one deadline.
	ctx, cancel := context.WithTimeout(ctx, wait+5*time.Second)
	defer cancel()
	bus, err := g.dial()
	if err != nil {
		return locResult{status: "not-applicable", detail: "The system D-Bus is not reachable (" + err.Error() + ")."}
	}
	defer bus.Close()

	var running bool
	if body, err := bus.Call(ctx, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.NameHasOwner", gcService); err == nil && len(body) == 1 {
		running, _ = body[0].(bool)
	}
	if !running {
		installed := false
		if body, err := bus.Call(ctx, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.ListActivatableNames"); err == nil && len(body) == 1 {
			if names, ok := body[0].([]string); ok {
				for _, n := range names {
					installed = installed || n == gcService
				}
			}
		}
		if installed {
			if _, startErr := bus.Call(ctx, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.StartServiceByName", gcService, uint32(0)); startErr != nil {
				return locResult{status: "not-applicable", detail: "GeoClue is installed but could not be started over the system D-Bus (" + startErr.Error() + ")."}
			}
			running = true
		}
		if !running { return locResult{status: "not-applicable", detail: "GeoClue is not installed (normal on servers)."} }
	}

	level := gcAccuracyCity
	if g.precision == PrecisionAccuracy {
		level = gcAccuracyExact
	}
	if err := bus.ExportAgent(level); err != nil {
		return gcFailure("LinuxLens could not offer its agent object", err)
	}
	if _, err := bus.Call(ctx, gcService, gcManager, gcMgrIface+".AddAgent", gcDesktopID); err != nil {
		return gcFailure("did not accept LinuxLens as the agent for its own user", err)
	}
	body, err := bus.Call(ctx, gcService, gcManager, gcMgrIface+".CreateClient")
	if isUnknownMethod(err) {
		body, err = bus.Call(ctx, gcService, gcManager, gcMgrIface+".GetClient") // GeoClue before 2.5
	}
	if err != nil || len(body) != 1 {
		return gcFailure("could not create a GeoClue client", err)
	}
	client, ok := body[0].(dbus.ObjectPath)
	if !ok || !client.IsValid() {
		return locResult{status: "failed", detail: "GeoClue returned an invalid client path."}
	}
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer ccancel()
		_, _ = bus.Call(cctx, gcService, string(client), gcCliIface+".Stop")
		_, _ = bus.Call(cctx, gcService, gcManager, gcMgrIface+".DeleteClient", client)
	}()
	if err := bus.Set(gcService, string(client), gcCliIface+".DesktopId", gcDesktopID); err != nil {
		return gcFailure("would not accept LinuxLens's application ID", err)
	}
	if err := bus.Set(gcService, string(client), gcCliIface+".RequestedAccuracyLevel", level); err != nil {
		return gcFailure("could not set the requested accuracy", err)
	}
	updates, err := bus.Subscribe(string(client), gcCliIface, "LocationUpdated")
	if err != nil {
		return gcFailure("could not listen for location updates", err)
	}
	if _, err := bus.Call(ctx, gcService, string(client), gcCliIface+".Start"); err != nil {
		return gcFailure("refused to start", err)
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var locPath dbus.ObjectPath
	select {
	case sig := <-updates:
		if len(sig) == 2 {
			locPath, _ = sig[1].(dbus.ObjectPath)
		}
	case <-timer.C:
	case <-ctx.Done():
	}
	if !locPath.IsValid() || locPath == "/" {
		return locResult{status: "no-result", detail: fmt.Sprintf("GeoClue is running but reported no location within %s (it may have no working sources).", wait)}
	}
	return g.readLocation(bus, locPath)
}

func (g *geoclueLocator) readLocation(bus busConn, path dbus.ObjectPath) locResult {
	num := func(prop string) (float64, bool) {
		v, err := bus.Get(gcService, string(path), gcLocIface+"."+prop)
		f, ok := v.(float64)
		return f, err == nil && ok && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	lat, ok1 := num("Latitude")
	lon, ok2 := num("Longitude")
	acc, _ := num("Accuracy")
	if !ok1 || !ok2 || lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return locResult{status: "failed", detail: "GeoClue returned an invalid position."}
	}
	if acc < 0 {
		acc = 0
	}
	loc := Location{Kind: "geoclue", KindLabel: "GeoClue estimate " + accuracyText(acc), Approximate: true, AccuracyM: acc,
		Source: "GeoClue2 over the system D-Bus",
		Detail: "GeoClue combines whatever sources it is configured for (Wi-Fi networks, a fixed /etc/geolocation file, modems). It is an estimate, not a GPS fix; some of its sources ask an online service."}
	loc.Latitude, loc.Longitude, loc.Decimals = roundCoords(lat, lon, acc, g.precision)
	if v, err := bus.Get(gcService, string(path), gcLocIface+".Description"); err == nil {
		if d, ok := v.(string); ok && placeText.MatchString(strings.TrimSpace(d)) {
			loc.Source += " (GeoClue reports: " + strings.TrimSpace(d) + ")"
		}
	}
	return locResult{status: "used", detail: "Estimate " + accuracyText(acc) + ".", loc: loc}
}

func gcFailure(what string, err error) locResult {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return locResult{status: "failed", detail: "GeoClue did not answer in time; it is probably waiting for a desktop agent to authorise LinuxLens, which servers do not have. " + geoclueConfigHint}
	}
	msg := ""
	if err != nil {
		msg = err.Error()
		var de dbus.Error
		var dp *dbus.Error
		if errors.As(err, &de) {
			msg = de.Name + ": " + msg
		} else if errors.As(err, &dp) && dp != nil {
			msg = dp.Name + ": " + msg
		}
	}
	low := strings.ToLower(msg)
	if strings.Contains(msg, "AccessDenied") || strings.Contains(low, "not allowed") || strings.Contains(low, "not authorized") {
		return locResult{status: "failed", detail: "GeoClue is running but does not allow LinuxLens. " + geoclueConfigHint}
	}
	detail := "GeoClue is running but " + what
	if msg != "" {
		detail += " (" + msg + ")"
	}
	return locResult{status: "failed", detail: detail + "."}
}

// godbusConn adapts a godbus connection to busConn.
type godbusConn struct{ c *dbus.Conn }

func dialSystemBus() (busConn, error) {
	c, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	return &godbusConn{c: c}, nil
}

func (g *godbusConn) Call(ctx context.Context, dest, path, method string, args ...any) ([]any, error) {
	call := g.c.Object(dest, dbus.ObjectPath(path)).CallWithContext(ctx, method, 0, args...)
	return call.Body, call.Err
}

func (g *godbusConn) Get(dest, path, prop string) (any, error) {
	v, err := g.c.Object(dest, dbus.ObjectPath(path)).GetProperty(prop)
	if err != nil {
		return nil, err
	}
	return v.Value(), nil
}

func (g *godbusConn) Set(dest, path, prop string, v any) error {
	return g.c.Object(dest, dbus.ObjectPath(path)).SetProperty(prop, dbus.MakeVariant(v))
}

// gcAgent answers GeoClue's authorisation questions for this connection's
// user. It approves only LinuxLens's own desktop ID.
type gcAgent struct{}

func (gcAgent) AuthorizeApp(desktopID string, level uint32) (bool, uint32, *dbus.Error) {
	if desktopID != gcDesktopID {
		return false, 0, nil
	}
	return true, level, nil
}

func (g *godbusConn) ExportAgent(maxLevel uint32) error {
	if err := g.c.Export(gcAgent{}, gcAgentPath, gcAgentIface); err != nil {
		return err
	}
	_, err := prop.Export(g.c, gcAgentPath, prop.Map{gcAgentIface: {
		"MaxAccuracyLevel": {Value: maxLevel, Writable: false, Emit: prop.EmitFalse},
	}})
	return err
}

func (g *godbusConn) Subscribe(path, iface, member string) (<-chan []any, error) {
	if err := g.c.AddMatchSignal(dbus.WithMatchObjectPath(dbus.ObjectPath(path)), dbus.WithMatchInterface(iface), dbus.WithMatchMember(member)); err != nil {
		return nil, err
	}
	raw := make(chan *dbus.Signal, 8)
	g.c.Signal(raw)
	out := make(chan []any, 1)
	go func() {
		for s := range raw {
			if string(s.Path) == path && s.Name == iface+"."+member {
				select {
				case out <- s.Body:
				default:
				}
			}
		}
	}()
	return out, nil
}

func (g *godbusConn) Close() error { return g.c.Close() }

func isUnknownMethod(err error) bool {
	var de dbus.Error
	return errors.As(err, &de) && de.Name == "org.freedesktop.DBus.Error.UnknownMethod"
}
