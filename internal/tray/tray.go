package tray

import (
	"runtime"
	"syscall"
	"unsafe"
)

var (
	user32                  = syscall.NewLazyDLL("user32.dll")
	shell32                 = syscall.NewLazyDLL("shell32.dll")
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	procGetModuleHandleW    = kernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW    = user32.NewProc("RegisterClassExW")
	procCreateWindowExW     = user32.NewProc("CreateWindowExW")
	procDefWindowProcW      = user32.NewProc("DefWindowProcW")
	procGetMessageW         = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessageW    = user32.NewProc("DispatchMessageW")
	procPostQuitMessage     = user32.NewProc("PostQuitMessage")
	procLoadIconW           = user32.NewProc("LoadIconW")
	procCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	procAppendMenuW         = user32.NewProc("AppendMenuW")
	procTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	procDestroyMenu         = user32.NewProc("DestroyMenu")
	procGetCursorPos        = user32.NewProc("GetCursorPos")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procShellNotifyIconW    = shell32.NewProc("Shell_NotifyIconW")
)

const (
	wmApp            = 0x8000
	wmTrayCallback   = wmApp + 1
	wmCommand        = 0x0111
	wmDestroy        = 0x0002
	wmLButtonUp      = 0x0202
	wmLButtonDblClk  = 0x0203
	wmRButtonUp      = 0x0205
	nimAdd           = 0x00000000
	nimDelete        = 0x00000002
	nifMessage       = 0x00000001
	nifIcon          = 0x00000002
	nifTip           = 0x00000004
	idiShield        = 32518
	mfString         = 0x00000000
	mfSeparator      = 0x00000800
	tpmBottomAlign   = 0x0020
	tpmLeftAlign     = 0x0000
	cmdOpenDashboard = 1001
	cmdScanNow       = 1002
	cmdExit          = 1003
)

type wndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type point struct {
	X, Y int32
}

type msg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type notifyIconDataW struct {
	CbSize           uint32
	Hwnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
}

type Callbacks struct {
	OnOpen func()
	OnScan func()
	OnExit func()
}

var (
	globalCB   Callbacks
	globalNID  notifyIconDataW
	globalHwnd uintptr
)

// Run blocks the calling goroutine running the Windows System Tray icon loop.
func Run(tooltip string, cb Callbacks) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	globalCB = cb
	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := syscall.UTF16PtrFromString("SentinellaTrayClass")

	wc := wndClassExW{
		Size:      uint32(unsafe.Sizeof(wndClassExW{})),
		WndProc:   syscall.NewCallback(wndProc),
		Instance:  hInst,
		ClassName: className,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(className)),
		0, 0, 0, 0, 0, 0, 0, hInst, 0,
	)
	globalHwnd = hwnd

	hIcon, _, _ := procLoadIconW.Call(0, uintptr(idiShield))

	globalNID = notifyIconDataW{
		CbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		Hwnd:             hwnd,
		UID:              1,
		UFlags:           nifMessage | nifIcon | nifTip,
		UCallbackMessage: wmTrayCallback,
		HIcon:            hIcon,
	}
	tipUTF16, _ := syscall.UTF16FromString(tooltip)
	copy(globalNID.SzTip[:], tipUTF16)

	procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&globalNID)))

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&globalNID)))
}

func wndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	switch message {
	case wmTrayCallback:
		switch uint32(lParam) {
		case wmLButtonUp, wmLButtonDblClk:
			if globalCB.OnOpen != nil {
				go globalCB.OnOpen()
			}
		case wmRButtonUp:
			showContextMenu(hwnd)
		}
		return 0
	case wmCommand:
		switch uint32(wParam) & 0xFFFF {
		case cmdOpenDashboard:
			if globalCB.OnOpen != nil {
				go globalCB.OnOpen()
			}
		case cmdScanNow:
			if globalCB.OnScan != nil {
				go globalCB.OnScan()
			}
		case cmdExit:
			procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&globalNID)))
			if globalCB.OnExit != nil {
				go globalCB.OnExit()
			}
			procPostQuitMessage.Call(0)
		}
		return 0
	case wmDestroy:
		procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&globalNID)))
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return ret
}

func showContextMenu(hwnd uintptr) {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	tOpen, _ := syscall.UTF16PtrFromString("Abrir Panel Sentinella (localhost:3095)")
	tScan, _ := syscall.UTF16PtrFromString("Escanear Red y WiFi Ahora")
	tExit, _ := syscall.UTF16PtrFromString("Salir de Sentinella Security")

	procAppendMenuW.Call(menu, mfString, cmdOpenDashboard, uintptr(unsafe.Pointer(tOpen)))
	procAppendMenuW.Call(menu, mfString, cmdScanNow, uintptr(unsafe.Pointer(tScan)))
	procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	procAppendMenuW.Call(menu, mfString, cmdExit, uintptr(unsafe.Pointer(tExit)))

	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(hwnd)
	procTrackPopupMenu.Call(menu, tpmBottomAlign|tpmLeftAlign, uintptr(pt.X), uintptr(pt.Y), 0, hwnd, 0)
}
