package main

import "unsafe"

func elementAt(buf []int32, i uintptr) int32 {
	p := unsafe.Pointer(uintptr(unsafe.Pointer(&buf[0])) + i*unsafe.Sizeof(buf[0]))
	return *(*int32)(p)
}
