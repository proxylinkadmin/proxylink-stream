// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && input

package inject

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	sasDLL      = windows.NewLazySystemDLL("sas.dll")
	procSendSAS = sasDLL.NewProc("SendSAS")
)

const sasPolicyKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`

// PolicyWord READS the PC's SoftwareSASGeneration value and says what it
// means for a service. We
// never write it, at install, per session or ever. The key is opened for
// QUERY_VALUE only.
//
//	unset             no value: Windows' default lets no software send it [from memory; to be measured]
//	none              0
//	services          1: services may (ours is one)
//	ease              2: Ease of Access applications only
//	services_and_ease 3
//	unknown           the key or value could not be read
func PolicyWord() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, sasPolicyKey, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "unset"
		}
		return "unknown"
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("SoftwareSASGeneration")
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "unset"
		}
		return "unknown"
	}
	switch v {
	case 0:
		return "none"
	case 1:
		return "services"
	case 2:
		return "ease"
	case 3:
		return "services_and_ease"
	}
	return "unknown"
}

// SASAllowed: may a service send it under this policy word.
func SASAllowed(word string) bool { return word == "services" || word == "services_and_ease" }

// CtrlAltDel (SendSAS): called by the SERVICE only (session 0), never the worker.
// AsUser = FALSE: the caller is a service.
// SendSAS returns nothing: "sent" means "asked Windows", not "Windows
// showed the secure screen" (the picture says that).
func CtrlAltDel() error {
	if err := procSendSAS.Find(); err != nil {
		return err
	}
	procSendSAS.Call(0)
	return nil
}
