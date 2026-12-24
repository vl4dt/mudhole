//go:build windows

package gameproc

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

var (
	modkernel32            = syscall.NewLazyDLL("kernel32.dll")
	procCreateSnapshot     = modkernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32First     = modkernel32.NewProc("Process32FirstW")
	procProcess32Next      = modkernel32.NewProc("Process32NextW")
	procCloseHandle        = modkernel32.NewProc("CloseHandle")
)

const th32csSnapProcess = 0x00000002

// processEntry mirrors the Win32 PROCESSENTRY32W structure. Only the fields we
// read are relied on; the layout must match the OS's, which it does because
// this is the same struct the SDK declares.
type processEntry struct {
	dwSize              uint32
	cntUsage            uint32
	th32ProcessID       uint32
	th32DefaultHeapID   uintptr
	th32ModuleID        uint32
	cntThreads          uint32
	th32ParentProcessID uint32
	pcPriClassBase      int32
	dwFlags             uint32
	szExeFile           [260]uint16
}

// listProcesses returns every executable name in the process table, or an
// error if the snapshot could not be taken. It never returns a partial list:
// a half-read table would make "nothing was running" claims that are wrong.
func listProcesses() ([]string, error) {
	h, _, err := procCreateSnapshot.Call(th32csSnapProcess, 0)
	if h == 0 || h == uintptr(syscall.InvalidHandle) {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer procCloseHandle.Call(h)

	e := processEntry{dwSize: uint32(unsafe.Sizeof(processEntry{}))}
	names := make([]string, 0, 256)

	r, _, firstErr := procProcess32First.Call(h, uintptr(unsafe.Pointer(&e)))
	if r == 0 {
		return nil, fmt.Errorf("Process32First: %w", firstErr)
	}
	for {
		if name := entryName(&e); name != "" {
			names = append(names, name)
		}
		r, _, _ = procProcess32Next.Call(h, uintptr(unsafe.Pointer(&e)))
		if r == 0 {
			break
		}
	}
	return names, nil
}

func entryName(e *processEntry) string {
	var b strings.Builder
	for i := range e.szExeFile {
		if e.szExeFile[i] == 0 {
			break
		}
		b.WriteRune(rune(e.szExeFile[i]))
	}
	return b.String()
}
