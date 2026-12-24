package mailconf

// Valkey off the loopback.
//
// Rspamd keeps greylisting, rate and fuzzy data in Valkey (Redis on older
// systems). The distribution's server listens on 127.0.0.1:6379 with no
// password, and on a machine that also runs HostZit every hosting account
// shares that loopback address (their cages have no network namespace of
// their own): any website could read and rewrite what Rspamd decides with.
// The Rspamd ports went to unix sockets in 0.17; this is the same for
// Valkey.
//
// The distribution's configuration file is NOT rewritten. EmailZit writes
// a file of its own next to it that includes it and then switches TCP off
// and a unix socket on, and a systemd drop-in that starts the server with
// that file instead - with every other argument of the distribution's
// own ExecStart kept. The data directory and the file names come from the
// included configuration, so the data stays where it is across the switch.
// Removing the two files is the way back.

import (
	"errors"
	"path"
	"regexp"
	"strings"
)

// ValkeySetup is what the root helper writes so that Valkey listens on a
// unix socket only.
type ValkeySetup struct {
	Unit       string // valkey-server or redis-server
	ConfPath   string // EmailZit's configuration, next to the distribution's
	Conf       []byte
	DropInPath string // the systemd drop-in that starts the server with it
	DropIn     []byte
	Socket     string // the socket Rspamd talks to
	Group      string // the group that may open it (Rspamd joins it)
}

// ValkeyDropInName is the name of EmailZit's drop-in in <unit>.service.d.
const ValkeyDropInName = "emailzit-socket.conf"

// ValkeyConfName is the name of EmailZit's configuration file, in the
// directory of the distribution's.
const ValkeyConfName = "emailzit.conf"

// PlanValkey reads the distribution's unit file of Valkey (or Redis) and
// says what to write. It refuses anything it does not fully understand -
// then nothing is written and Rspamd keeps the loopback port, which is
// how it worked before.
func PlanValkey(unit, unitFile string) (*ValkeySetup, error) {
	var exec, runtimeDir, pidFile, user, group string
	inService := false
	for _, line := range strings.Split(unitFile, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inService = line == "[Service]"
			continue
		}
		if !inService || line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "ExecStart":
			exec = v // the last one counts, as for systemd
		case "RuntimeDirectory":
			if f := strings.Fields(v); len(f) > 0 {
				runtimeDir = f[0]
			}
		case "PIDFile":
			pidFile = v
		case "User":
			user = v
		case "Group":
			group = v
		}
	}
	args := strings.Fields(exec)
	if len(args) < 2 {
		return nil, errors.New("the unit has no ExecStart with a configuration file")
	}
	if strings.ContainsAny(exec, `"'\$%`) {
		return nil, errors.New("the ExecStart of the unit uses quoting or variables")
	}
	bin := strings.TrimLeft(args[0], "-@:+!")
	if !strings.HasPrefix(bin, "/") || !strings.HasSuffix(bin, "-server") {
		return nil, errors.New("the ExecStart of the unit does not start the server")
	}
	confAt := -1
	for i, a := range args[1:] {
		if strings.HasPrefix(a, "/") && strings.HasSuffix(a, ".conf") {
			confAt = i + 1
			break
		}
	}
	if confAt < 0 {
		return nil, errors.New("the ExecStart of the unit names no configuration file")
	}
	mainConf := args[confAt]
	own := path.Join(path.Dir(mainConf), ValkeyConfName)
	if mainConf == own {
		return nil, errors.New("the unit already starts EmailZit's configuration")
	}
	var dir string
	switch {
	case runtimeDir != "" && !strings.Contains(runtimeDir, ".."):
		dir = path.Join("/run", runtimeDir)
	case strings.HasPrefix(pidFile, "/run/") && path.Dir(pidFile) != "/run":
		dir = path.Dir(pidFile)
	default:
		return nil, errors.New("the unit has no runtime directory for a socket")
	}
	if group == "" {
		group = user
	}
	if group == "" || group == "root" || strings.ContainsAny(group, " /") {
		return nil, errors.New("the unit runs the server as no group of its own")
	}
	socket := path.Join(dir, "emailzit.sock")
	if !valkeySocketRE.MatchString(socket) {
		return nil, errors.New("the runtime directory of the unit is not a plain path")
	}
	args[confAt] = own

	var c strings.Builder
	c.WriteString("# EmailZit: written by the root helper. Do not edit; remove this file and\n")
	c.WriteString("# " + path.Join("/etc/systemd/system", unit+".service.d", ValkeyDropInName) + " to go back.\n")
	c.WriteString("#\n# Everything of the distribution's configuration stays (data directory,\n")
	c.WriteString("# file names, memory), only the way in changes: no TCP port, which every\n")
	c.WriteString("# local process could reach - on a server with HostZit every website -\n")
	c.WriteString("# but a unix socket that only the group " + group + " may open. Rspamd is\n")
	c.WriteString("# in that group.\n")
	c.WriteString("include " + mainConf + "\n")
	c.WriteString("port 0\n")
	c.WriteString("unixsocket " + socket + "\n")
	c.WriteString("unixsocketperm 770\n")

	var d strings.Builder
	d.WriteString("# EmailZit: written by the root helper. Starts the server with\n")
	d.WriteString("# " + own + ", which includes the distribution's file and listens on a\n")
	d.WriteString("# unix socket instead of 127.0.0.1:6379. Remove it (and that file) to go back.\n")
	d.WriteString("[Service]\nExecStart=\nExecStart=" + strings.Join(args, " ") + "\n")

	return &ValkeySetup{Unit: unit, ConfPath: own, Conf: []byte(c.String()),
		DropInPath: path.Join("/etc/systemd/system", unit+".service.d", ValkeyDropInName), DropIn: []byte(d.String()),
		Socket: socket, Group: group}, nil
}

// valkeySocketRE is what a socket path may look like: it ends up in
// quotes in Rspamd's configuration and on a line of Valkey's.
var valkeySocketRE = regexp.MustCompile(`^/run/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*/emailzit\.sock$`)

// ValidValkeySocket tells whether a path is a socket EmailZit would have
// written into its Valkey file (the root helper reads it back to learn
// what is installed).
func ValidValkeySocket(p string) bool { return valkeySocketRE.MatchString(p) }
