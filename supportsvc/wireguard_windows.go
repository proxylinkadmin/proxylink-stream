// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package supportsvc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

// What Windows says about WireGuard and about the tool's two notes, and the two things that are undone by
// them. No rule lives here: see wireguard.go. The names are the support tool's.

const (
	wgFolder    = `C:\Program Files\WireGuard`
	wgNoteKey   = `SOFTWARE\ProxyLinkSupport`
	wgPolicyKey = `SOFTWARE\WireGuard`
	installed   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	tasksKey    = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree`

	sasKey     = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	sasValue   = "SoftwareSASGeneration"
	sasNoteKey = `SOFTWARE\ProxyLinkSupportSession`
	sasNote    = "CtrlAltDelAllowedByUs" // 1: there was no setting
	sasWas     = "CtrlAltDelWas"         // or the number that was there: 0 or 2

	networksKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList`
	adaptersKey = `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}`
	adapterKind = "WireGuard Tunnel"
	devicesKey  = `SYSTEM\CurrentControlSet\Enum\`
	addressKeys = `SYSTEM\CurrentControlSet\Services\`

	uninstallMost = 3 * time.Minute
)

// openKey: nil and no error when there is no such key.
func openKey(path string, access uint32) (*registry.Key, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, access)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	return &k, err
}

func dropKey(path string) error {
	err := registry.DeleteKey(registry.LOCAL_MACHINE, path)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

// noted: the number 1 under that name. Nothing there is "no", another failure is an error.
func noted(k *registry.Key, name string) (bool, error) {
	v, _, err := k.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	return v == 1, err
}

// UndoCtrlAltDel puts back what the note says: no setting, or the number that was there. The tool only ever adds
// 1 (services) to it. Another value than that was made by somebody else meanwhile, and stays.
func (leftovers) UndoCtrlAltDel() error {
	k, err := openKey(sasNoteKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if k == nil || err != nil {
		return err
	}
	ours, err := noted(k, sasNote)
	was, _, wasErr := k.GetIntegerValue(sasWas)
	k.Close()
	if err != nil {
		return err
	}
	if wasErr != nil && !errors.Is(wasErr, registry.ErrNotExist) {
		return wasErr
	}
	number := wasErr == nil && (was == 0 || was == 2)
	if ours || number {
		s, err := openKey(sasKey, registry.QUERY_VALUE|registry.SET_VALUE|registry.WOW64_64KEY)
		if err != nil {
			return err
		}
		if s != nil {
			defer s.Close()
			v, kind, err := s.GetIntegerValue(sasValue)
			switch {
			case err == nil && kind != registry.DWORD:
			case err == nil && number && v == was|1:
				if err := s.SetDWordValue(sasValue, uint32(was)); err != nil {
					return err
				}
			case err == nil && !number && v == 1:
				if err := s.DeleteValue(sasValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
					return err
				}
			case err != nil && !errors.Is(err, registry.ErrNotExist) && !errors.Is(err, registry.ErrUnexpectedType):
				return err
			}
		}
	}
	return dropKey(sasNoteKey)
}

func (leftovers) ForgetWireGuard() error { return dropKey(wgNoteKey) }

// subKeys: the names of the keys in one, none when it is not there.
func subKeys(path string) ([]string, error) {
	k, err := openKey(path, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	if k == nil || err != nil {
		return nil, err
	}
	defer k.Close()
	return k.ReadSubKeyNames(-1)
}

// textOf: one text of a key, "" when there is none.
func textOf(path, name string) (string, error) {
	k, err := openKey(path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if k == nil || err != nil {
		return "", err
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) || errors.Is(err, registry.ErrUnexpectedType) {
		return "", nil
	}
	return v, err
}

// ForgetNetwork: the profile goes last, because it is what says whose the rest is.
func (leftovers) ForgetNetwork() (found bool, err error) {
	if found, err = forgetAdapters(); err != nil {
		// They are numbers of a dead adapter: the files and the service do not wait for them.
		debugSay("support: something of the tunnel's dead adapter stays: " + err.Error())
		found = false
	}
	profiles, err := subKeys(networksKey + `\Profiles`)
	if err != nil {
		return false, err
	}
	for _, id := range profiles {
		profile := networksKey + `\Profiles\` + id
		name, err := textOf(profile, "Description")
		if err != nil {
			return found, err
		}
		if name != tunnelName {
			continue
		}
		found = true
		for _, kind := range []string{`\Signatures\Unmanaged`, `\Signatures\Managed`} {
			signs, err := subKeys(networksKey + kind)
			if err != nil {
				return found, err
			}
			for _, s := range signs {
				sign := networksKey + kind + `\` + s
				of, err := textOf(sign, "ProfileGuid")
				if err == nil && strings.EqualFold(of, id) {
					err = dropKey(sign)
				}
				if err != nil {
					return found, err
				}
			}
		}
		if err := dropKey(profile); err != nil {
			return found, err
		}
	}
	return found, nil
}

// forgetAdapters: when the power goes while the tunnel is up, Windows forgets its adapter without tidying up. The
// connection's name and the adapter's addresses stay as keys with nothing but a number in their names. Ours are
// those of a WireGuard adapter with the tunnel's name that is no device any more. The connection's key goes
// last, because it is what says whose the rest is. Windows also counts the adapters of a kind: that number goes
// only when no other WireGuard adapter is known here.
func forgetAdapters() (found bool, err error) {
	ids, err := subKeys(adaptersKey)
	if err != nil {
		return false, err
	}
	var all []adapter
	for _, id := range ids {
		a := adapter{id: id}
		if a.name, err = textOf(adaptersKey+`\`+id+`\Connection`, "Name"); err != nil {
			return false, err
		}
		if a.device, err = textOf(adaptersKey+`\`+id+`\Connection`, "PnPInstanceId"); err != nil {
			return false, err
		}
		if !strings.EqualFold(a.device, `SWD\WireGuard\`+id) {
			continue // nothing is asked about other kinds
		}
		k, err := openKey(devicesKey+a.device, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			return false, err
		}
		if k != nil {
			k.Close()
			a.present = true
		}
		all = append(all, a)
	}
	dead, alone := deadAdapters(all)
	if alone {
		if err := dropCount(); err != nil {
			return true, err
		}
	}
	for _, id := range dead {
		for _, gone := range []string{
			addressKeys + `Tcpip\Parameters\Interfaces\` + id, addressKeys + `Tcpip6\Parameters\Interfaces\` + id,
			addressKeys + `Tcpip\Parameters\Adapters\` + id, addressKeys + `NetBT\Parameters\Interfaces\Tcpip_` + id,
			adaptersKey + `\` + id + `\Connection`, adaptersKey + `\` + id,
		} {
			if err := dropKey(gone); err != nil {
				return true, err
			}
		}
	}
	return len(dead) > 0, nil
}

func dropCount() error {
	k, err := openKey(adaptersKey+`\Descriptions`, registry.SET_VALUE|registry.WOW64_64KEY)
	if k == nil || err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(adapterKind); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func (l leftovers) WireGuard() (f WGFacts) {
	fail := func(what string, err error) {
		if err != nil && f.Failed == nil {
			f.Failed = fmt.Errorf("%s: %w", what, err)
		}
	}
	var err error
	f.Note, err = wgNote()
	fail("the note", err)
	if !f.Note.Installing && !f.Note.Installed {
		return f // nothing else is asked about somebody else's WireGuard
	}
	_, err = os.Lstat(filepath.Join(wgFolder, "wireguard.exe"))
	f.Program = err == nil
	if !errors.Is(err, os.ErrNotExist) {
		fail("the program", err)
	}
	f.Entries, err = wgEntries()
	fail("the installed programs", err)
	if fi, err := os.Lstat(wgFolder); err == nil && fi.IsDir() {
		if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
			f.FolderCreated = time.Unix(0, d.CreationTime.Nanoseconds()).UTC()
		}
	}
	names, err := os.ReadDir(filepath.Join(wgFolder, "Data", "Configurations"))
	if !errors.Is(err, os.ErrNotExist) {
		fail("the tunnels' settings", err)
	}
	for _, n := range names {
		f.Configs = append(f.Configs, n.Name())
	}
	m, err := mgr.Connect()
	if err != nil {
		fail("the service manager", err)
		return f
	}
	services, err := m.ListServices()
	m.Disconnect()
	fail("the services", err)
	for _, n := range services {
		switch s := strings.ToLower(n); {
		case s == strings.ToLower(tunnelService):
			ours, err := toolsTunnel()
			fail("the tunnel with our name", err)
			if f.OurTunnel = ours; !ours {
				f.Tunnels = append(f.Tunnels, n)
			}
		case strings.HasPrefix(s, "wireguardtunnel$"):
			f.Tunnels = append(f.Tunnels, n)
		case s == "wireguardmanager":
			f.Manager = true
		case s == strings.ToLower(ProductName):
			f.Managed = true
		}
	}
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		k, err := openKey(wgPolicyKey, registry.QUERY_VALUE|view)
		fail("WireGuard's settings", err)
		if k == nil || err != nil {
			continue
		}
		info, err := k.Stat()
		k.Close()
		fail("WireGuard's settings", err)
		f.Policy = f.Policy || err == nil && info.ValueCount+info.SubKeyCount > 0
	}
	for _, task := range []string{"ProxyLink Agent", "ProxyLink WireGuard Watchdog", "ProxyLink Screens", "ProxyLink Screens Sender"} {
		k, err := openKey(tasksKey+`\`+task, registry.QUERY_VALUE|registry.WOW64_64KEY)
		fail("the tasks", err)
		if k != nil && err == nil {
			k.Close()
			f.Managed = true
		}
	}
	return f
}

// toolsTunnel: the tunnel with our name runs our settings file.
func toolsTunnel() (bool, error) {
	s, err := openOwn(tunnelService, windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return false, err
	}
	defer windows.CloseServiceHandle(s)
	image, err := commandLine(s)
	return tunnelIsOurs(image), err
}

func wgNote() (n WGNote, err error) {
	k, err := openKey(wgNoteKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if k == nil || err != nil {
		return n, err
	}
	defer k.Close()
	if n.Installing, err = noted(k, "WireGuardInstalling"); err != nil {
		return n, err
	}
	if n.Installed, err = noted(k, "WireGuardInstalledByUs"); err != nil || !n.Installed {
		return n, err
	}
	var created string
	for name, to := range map[string]*string{"ProductCode": &n.Code, "InstallSource": &n.InstallSource, "InstallDate": &n.InstallDate, "FolderCreated": &created} {
		if *to, _, err = k.GetStringValue(name); err != nil {
			return n, err
		}
	}
	n.FolderCreated, err = time.Parse(time.RFC3339Nano, created)
	return n, err
}

func wgEntries() (found []WGEntry, err error) {
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		root, err := openKey(installed, registry.ENUMERATE_SUB_KEYS|view)
		if err != nil {
			return nil, err
		}
		if root == nil {
			continue
		}
		names, err := root.ReadSubKeyNames(-1)
		root.Close()
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			k, err := openKey(installed+`\`+name, registry.QUERY_VALUE|view)
			if err != nil {
				return nil, err
			}
			if k == nil {
				continue // removed while the list was read
			}
			display, _, _ := k.GetStringValue("DisplayName")
			publisher, _, _ := k.GetStringValue("Publisher")
			if display == "WireGuard" && publisher == "WireGuard LLC" {
				e := WGEntry{Code: name, View32: view == registry.WOW64_32KEY}
				e.InstallSource, _, _ = k.GetStringValue("InstallSource")
				e.InstallDate, _, _ = k.GetStringValue("InstallDate")
				found = append(found, e)
			}
			k.Close()
		}
	}
	return found, nil
}

// Installing: a process keeps the number of the one that started it, also when that one is gone.
func (leftovers) Installing(tool uint32) bool {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ParentProcessID == tool && strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), "msiexec.exe") {
			return true
		}
	}
	return false
}

// Uninstall: Windows' own installer. Its answer is not enough: what counts is what Windows lists afterwards.
func (leftovers) Uninstall(code string) (gone bool, err error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), uninstallMost)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(system, "msiexec.exe"), "/x", code, "/qn", "/norestart")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	runErr := cmd.Run()
	entries, err := wgEntries()
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if strings.EqualFold(e.Code, code) {
			return false, runErr
		}
	}
	_ = os.Remove(wgFolder) // only when nothing is in it
	return true, nil
}
