//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func mlock(ptr unsafe.Pointer, size uintptr) error {
	return windows.VirtualLock(uintptr(ptr), size)
}

func munlock(ptr unsafe.Pointer, size uintptr) error {
	return windows.VirtualUnlock(uintptr(ptr), size)
}
