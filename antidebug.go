package main

import (
	"runtime"
)

func windowsAntiDebugCheck() {
	if runtime.GOOS != "windows" {
		return
	}
	windowsAntiDebugCheckImpl()
}
