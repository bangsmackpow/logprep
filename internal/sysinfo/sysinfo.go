//go:build windows

// Package sysinfo gathers host information for the bundle manifest.
package sysinfo

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// OSInfo describes the Windows version.
type OSInfo struct {
	ProductName    string `json:"product,omitempty"`
	DisplayVersion string `json:"display_version,omitempty"`
	Build          string `json:"build,omitempty"`
	UBR            string `json:"ubr,omitempty"`
	EditionID      string `json:"edition_id,omitempty"`
	Arch           string `json:"arch"`
}

// Info describes the host and the privilege level logprep is running with.
type Info struct {
	Hostname string `json:"host"`
	User     string `json:"user"`
	Elevated bool   `json:"elevated"`
	OS       OSInfo `json:"os"`
	Timezone string `json:"timezone"`
}

const (
	hkeyLocalMachine = 0x80000002
	rrRTRegSz        = 0x2
	rrRTRegDword     = 0x10
	tokenQuery       = 0x8
	tokenElevation   = 20
)

var (
	advapi32              = syscall.NewLazyDLL("advapi32.dll")
	procRegGetValueW      = advapi32.NewProc("RegGetValueW")
	procOpenProcessToken  = advapi32.NewProc("OpenProcessToken")
	procGetTokenInfo      = advapi32.NewProc("GetTokenInformation")
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	procCloseHandle       = kernel32.NewProc("CloseHandle")
	procGetCurrentProcess = kernel32.NewProc("GetCurrentProcess")
)

const currentVersionKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

func regString(name string) string {
	sub, err := syscall.UTF16PtrFromString(currentVersionKey)
	if err != nil {
		return ""
	}
	val, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return ""
	}
	var size uint32
	r1, _, _ := procRegGetValueW.Call(hkeyLocalMachine, uintptr(unsafe.Pointer(sub)), uintptr(unsafe.Pointer(val)), rrRTRegSz, 0, 0, uintptr(unsafe.Pointer(&size)))
	if r1 != 0 || size == 0 {
		return ""
	}
	buf := make([]uint16, size/2+2)
	r1, _, _ = procRegGetValueW.Call(hkeyLocalMachine, uintptr(unsafe.Pointer(sub)), uintptr(unsafe.Pointer(val)), rrRTRegSz, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	runtime.KeepAlive(buf)
	runtime.KeepAlive(sub)
	runtime.KeepAlive(val)
	if r1 != 0 {
		return ""
	}
	return strings.TrimRight(syscall.UTF16ToString(buf), "\x00")
}

func regDword(name string) (uint32, bool) {
	sub, err := syscall.UTF16PtrFromString(currentVersionKey)
	if err != nil {
		return 0, false
	}
	val, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, false
	}
	var data uint32
	size := uint32(4)
	r1, _, _ := procRegGetValueW.Call(hkeyLocalMachine, uintptr(unsafe.Pointer(sub)), uintptr(unsafe.Pointer(val)), rrRTRegDword, 0, uintptr(unsafe.Pointer(&data)), uintptr(unsafe.Pointer(&size)))
	runtime.KeepAlive(sub)
	runtime.KeepAlive(val)
	if r1 != 0 {
		return 0, false
	}
	return data, true
}

// Description renders a one-line OS description.
func (o OSInfo) Description() string {
	name := o.ProductName
	if name == "" {
		name = "Windows"
	}
	// Windows 11 still reports ProductName "Windows 10 ..." in the registry.
	if n, err := strconv.Atoi(o.Build); err == nil && n >= 22000 && strings.HasPrefix(name, "Windows 10") {
		name = "Windows 11" + strings.TrimPrefix(name, "Windows 10")
	}
	parts := []string{name}
	if o.DisplayVersion != "" {
		parts = append(parts, o.DisplayVersion)
	}
	if o.Build != "" {
		b := "build " + o.Build
		if o.UBR != "" {
			b += "." + o.UBR
		}
		parts = append(parts, b)
	}
	if o.Arch != "" {
		parts = append(parts, o.Arch)
	}
	return strings.Join(parts, ", ")
}

// IsElevated reports whether the current process token is elevated.
func IsElevated() bool {
	proc, _, _ := procGetCurrentProcess.Call()
	var token uintptr
	r1, _, _ := procOpenProcessToken.Call(proc, tokenQuery, uintptr(unsafe.Pointer(&token)))
	if r1 == 0 {
		return false
	}
	defer procCloseHandle.Call(token)
	var elev uint32
	var retLen uint32
	r1, _, _ = procGetTokenInfo.Call(token, tokenElevation, uintptr(unsafe.Pointer(&elev)), 4, uintptr(unsafe.Pointer(&retLen)))
	return r1 != 0 && elev != 0
}

// Collect reads host, OS, and privilege information.
func Collect() Info {
	host, _ := os.Hostname()
	user := os.Getenv("USERDOMAIN")
	if user != "" {
		user += `\`
	}
	user += os.Getenv("USERNAME")
	if user == `\` || user == "" {
		user = "unknown"
	}
	osInfo := OSInfo{
		ProductName:    regString("ProductName"),
		DisplayVersion: regString("DisplayVersion"),
		Build:          regString("CurrentBuild"),
		EditionID:      regString("EditionID"),
		Arch:           runtime.GOARCH,
	}
	if ubr, ok := regDword("UBR"); ok {
		osInfo.UBR = fmt.Sprint(ubr)
	}
	return Info{
		Hostname: host,
		User:     user,
		Elevated: IsElevated(),
		OS:       osInfo,
		Timezone: time.Local.String(),
	}
}
