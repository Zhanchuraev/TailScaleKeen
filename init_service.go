package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func controlService(policy bool, action string) error {
	if action != "status" && os.Geteuid() != 0 {
		return E("Выполните команду от root через SSH", 403)
	}
	r := routerAt(&Service{state: liveState}, "/")
	return r.initService(policy).control(action, os.Stdout)
}

// Entware invokes the two rc scripts with the same verbs. The panel and the
// optional policy daemon share an executable, but never a PID file or lock.
type initService struct {
	exe, proc, pidFile, lock, log, status string
	argv                                  []string
	syncPolicy                            func() error
	stopTimeout                           time.Duration
}

func (r *keenRouter) initService(policy bool) initService {
	const server = appPath + "/" + serverFile
	s := initService{exe: r.path(server), proc: r.path("/proc")}
	if policy {
		s.argv = []string{server, "legacy-policy-daemon"}
		s.pidFile = r.path(legacyPIDPath)
		s.lock = r.path(liveState + "/.policy-service.lock")
		s.status = r.path(legacyStatusPath)
		s.syncPolicy = r.legacySync
		s.stopTimeout = 10 * time.Second
	} else {
		s.argv = []string{server, "--state", liveState}
		s.pidFile = r.path("/opt/var/run/tailscale-panel.pid")
		s.lock = r.path(liveState + "/.panel-service.lock")
		s.log = r.path("/opt/var/log/tailscale-panel.log")
		s.stopTimeout = 240 * time.Second
	}
	return s
}

func readInitFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, E("Unexpected service file: " + path)
	}
	// procfs reports zero size even for a non-empty cmdline. Read a byte
	// beyond the limit so a longer value never matches a valid prefix.
	return io.ReadAll(io.LimitReader(f, limit+1))
}

func (s initService) pid() (int, error) {
	b, err := readInitFile(s.pidFile, 16)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	raw := strings.TrimSpace(string(b))
	pid, err := strconv.ParseInt(raw, 10, 32)
	if len(b) > 16 || err != nil || pid <= 1 || strconv.FormatInt(pid, 10) != raw {
		return 0, E("Invalid service PID: " + s.pidFile)
	}
	return int(pid), nil
}

type serviceProcess uint8

const (
	serviceInactive serviceProcess = iota
	servicePrevious
	serviceCurrent
)

// Check the complete argv as well as the inode. A stale PID can now point at
// the CLI, the update worker or the other daemon in the same binary.
func (s initService) process(pid int) (serviceProcess, error) {
	if pid <= 1 {
		return serviceInactive, nil
	}
	dir := filepath.Join(s.proc, strconv.Itoa(pid))
	argv := strings.Join(s.argv, "\x00") + "\x00"
	cmd, err := readInitFile(filepath.Join(dir, "cmdline"), int64(len(argv)))
	if os.IsNotExist(err) || errors.Is(err, syscall.ESRCH) {
		return serviceInactive, nil
	}
	if err != nil {
		return serviceInactive, err
	}
	if string(cmd) != argv {
		return serviceInactive, nil
	}
	exe := filepath.Join(dir, "exe")
	running, err := os.Stat(exe)
	if os.IsNotExist(err) || errors.Is(err, syscall.ESRCH) {
		return serviceInactive, nil
	}
	if err != nil {
		return serviceInactive, err
	}
	current, err := os.Lstat(s.exe)
	if err == nil && current.Mode().IsRegular() && os.SameFile(running, current) {
		return serviceCurrent, nil
	}
	if s.syncPolicy != nil {
		// Pre-1.12 upgrades could leave a daemon running from the previous
		// tree. It may be stopped, but never proves the new version is up.
		previous := filepath.Join(filepath.Dir(filepath.Dir(s.exe)), ".tailscale-panel-previous", serverFile)
		if old, err := os.Lstat(previous); err == nil && old.Mode().IsRegular() && os.SameFile(running, old) {
			return servicePrevious, nil
		}
		target, err := os.Readlink(exe)
		if err == nil && (target == previous+" (deleted)" || target == s.exe+" (deleted)") {
			return servicePrevious, nil
		}
	}
	return serviceInactive, E("TailscaleKeen is still running with a different executable inode. The service PID was preserved.")
}

func (s initService) clearPID(pid int) error {
	current, err := s.pid()
	if err != nil || current == 0 {
		return err
	}
	if current != pid {
		return E("Service PID changed during shutdown")
	}
	return os.Remove(s.pidFile)
}

func (s initService) stop(pid int) error {
	if pid == 0 {
		return nil
	}
	// FindProcess pins a pidfd on kernels supporting it. Recheck the process
	// after opening the handle, immediately before sending a single TERM.
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer p.Release()
	state, err := s.process(pid)
	if err != nil {
		return err
	}
	if state != serviceInactive {
		if err = p.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return err
		}
		end := time.Now().Add(s.stopTimeout)
		for i := 0; ; i++ {
			state, err = s.process(pid)
			if err != nil {
				return err
			}
			if state == serviceInactive {
				break
			}
			if time.Now().After(end) {
				return E("Service is still active; it was not killed")
			}
			time.Sleep(min(time.Second, time.Duration(i+1)*100*time.Millisecond))
		}
	}
	return s.clearPID(pid)
}

func openPanelLog(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	st, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		if !st.Mode().IsRegular() {
			return nil, E("Unexpected service log: " + path)
		}
		if st.Size() >= 1<<20 {
			if err = os.Rename(path, path+".1"); err != nil {
				return nil, err
			}
		}
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
}

func (s initService) start(output io.Writer) error {
	st, err := os.Lstat(s.exe)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&0111 == 0 {
		return E("Missing Go panel: " + s.exe)
	}
	cmd := exec.Command(s.exe, s.argv[1:]...)
	cmd.Args[0] = s.argv[0]
	cmd.Dir = filepath.Dir(s.exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if s.syncPolicy != nil {
		if err = s.syncPolicy(); err != nil {
			return err
		}
	} else {
		if err = os.MkdirAll(filepath.Dir(s.pidFile), 0755); err != nil {
			return err
		}
		log, err := openPanelLog(s.log)
		if err != nil {
			return err
		}
		defer log.Close()
		cmd.Stdout, cmd.Stderr = log, log
	}
	// Detached children must not inherit the installer's output pipes.
	if err = cmd.Start(); err != nil {
		return err
	}
	defer cmd.Process.Release()
	pid := cmd.Process.Pid
	if s.syncPolicy == nil {
		if err = nativeAtomic(s.pidFile, []byte(strconv.Itoa(pid)+"\n"), 0600); err != nil {
			return errors.Join(err, cmd.Process.Signal(syscall.SIGTERM))
		}
		time.Sleep(time.Second)
	} else {
		// S07 publishes its own PID only after taking its singleton lock.
		end := time.Now().Add(8 * time.Second)
		for {
			current, e := s.pid()
			if e != nil || time.Now().After(end) {
				return errors.Join(e, E("Policy daemon did not publish its PID"), cmd.Process.Signal(syscall.SIGTERM))
			}
			if current == pid {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	state, err := s.process(pid)
	if err != nil {
		return err
	}
	if state == serviceInactive {
		return errors.Join(E("Service failed to start"), s.clearPID(pid))
	}
	if state != serviceCurrent {
		return E("Service started from previous installation")
	}
	if s.syncPolicy == nil {
		fmt.Fprintln(output, "TailscaleKeen started")
	}
	return nil
}

func (s initService) control(action string, output io.Writer) error {
	switch action {
	case "status":
		if s.syncPolicy != nil {
			status, err := readInitFile(s.status, 64<<10)
			if err != nil {
				return err
			}
			if len(status) > 64<<10 {
				return E("Invalid S07 status")
			}
			_, err = output.Write(status)
			return err
		}
	case "start", "stop", "restart":
		// The installer already holds .operation.lock while starting S98/S07.
		lock, err := legacyLock(s.lock)
		if err != nil {
			return err
		}
		if lock == nil {
			return E("Service operation already in progress", 409)
		}
		defer lock.Close()
	default:
		return E("Usage: {start|stop|restart|status}")
	}
	pid, err := s.pid()
	if err != nil {
		return err
	}
	if action == "stop" || action == "restart" {
		if err = s.stop(pid); err != nil || action == "stop" {
			return err
		}
		return s.start(output)
	}
	state, err := s.process(pid)
	if err != nil {
		return err
	}
	if action == "status" {
		if state == serviceInactive {
			fmt.Fprintln(output, "stopped")
			return E("Служба не ответила", 503)
		}
		fmt.Fprintln(output, "running", pid)
		return nil
	}
	if state != serviceInactive {
		return nil
	}
	return s.start(output)
}
