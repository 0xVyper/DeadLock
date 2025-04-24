// antidebug.go
package main

import (
	"fmt"
	"runtime"
)

// windowsAntiDebugCheck is the cross-platform entry point
func windowsAntiDebugCheck() {
	if runtime.GOOS != "windows" {
		// Do nothing on non-Windows systems
		fmt.Println("[Anti-Debug] Windows-specific check skipped (non-Windows OS)")
		return
	}
	// On Windows, this will call the real implementation if available
	windowsAntiDebugCheckImpl()
}

// Default implementation (non-Windows or fallback)
func windowsAntiDebugCheckImpl() {
	// This is a no-op unless overridden in antidebug_windows.go
	fmt.Println("[Anti-Debug] Windows-specific check not implemented (non-Windows build)")
}
