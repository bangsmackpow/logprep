//go:build windows

package eventlog

import (
	"errors"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

// Thin wrappers around the Windows Event Log API (wevtapi.dll).

var (
	wevtapi                         = syscall.NewLazyDLL("wevtapi.dll")
	procEvtQuery                    = wevtapi.NewProc("EvtQuery")
	procEvtNext                     = wevtapi.NewProc("EvtNext")
	procEvtClose                    = wevtapi.NewProc("EvtClose")
	procEvtRender                   = wevtapi.NewProc("EvtRender")
	procEvtOpenPublisherMetadata    = wevtapi.NewProc("EvtOpenPublisherMetadata")
	procEvtFormatMessage            = wevtapi.NewProc("EvtFormatMessage")
	procEvtOpenChannelEnum          = wevtapi.NewProc("EvtOpenChannelEnum")
	procEvtNextChannelPath          = wevtapi.NewProc("EvtNextChannelPath")
	procEvtOpenChannelConfig        = wevtapi.NewProc("EvtOpenChannelConfig")
	procEvtGetChannelConfigProperty = wevtapi.NewProc("EvtGetChannelConfigProperty")
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryFilePath         = 0x2
	evtQueryReverseDirection = 0x200
	evtRenderEventXml        = 1
	evtFormatMessageEvent    = 1

	evtChannelConfigEnabled = 0
	evtChannelConfigType    = 2

	channelTypeAdmin       = 0
	channelTypeOperational = 1

	errInsufficientBuffer   = syscall.Errno(122)
	errNoMoreItems          = syscall.Errno(259)
	errAccessDenied         = syscall.Errno(5)
	errEvtChannelNotFound   = syscall.Errno(15007)
	errEvtUnresolvedValue   = syscall.Errno(15029)
	errEvtUnresolvedParam   = syscall.Errno(15030)
	errEvtMaxInsertsReached = syscall.Errno(15031)
)

func errnoOr(err error, fallback string) error {
	if err == nil || errors.Is(err, syscall.Errno(0)) {
		return errors.New(fallback)
	}
	return err
}

func isUnresolvedErr(err error) bool {
	return errors.Is(err, errEvtUnresolvedValue) || errors.Is(err, errEvtUnresolvedParam) || errors.Is(err, errEvtMaxInsertsReached)
}

// publisherCache caches EvtOpenPublisherMetadata handles (0 = unavailable).
type publisherCache struct {
	mu      sync.Mutex
	handles map[string]uintptr
}

func newPublisherCache() *publisherCache {
	return &publisherCache{handles: make(map[string]uintptr)}
}

func (c *publisherCache) get(provider, logFile string) uintptr {
	if provider == "" {
		return 0
	}
	key := provider + "\x00" + logFile
	c.mu.Lock()
	defer c.mu.Unlock()
	if h, ok := c.handles[key]; ok {
		return h
	}
	pProv, err := syscall.UTF16PtrFromString(provider)
	if err != nil {
		c.handles[key] = 0
		return 0
	}
	var logPtr uintptr
	var pLog *uint16
	if logFile != "" {
		pLog, err = syscall.UTF16PtrFromString(logFile)
		if err != nil {
			c.handles[key] = 0
			return 0
		}
		logPtr = uintptr(unsafe.Pointer(pLog))
	}
	r1, _, _ := procEvtOpenPublisherMetadata.Call(0, uintptr(unsafe.Pointer(pProv)), logPtr, 0, 0)
	runtime.KeepAlive(pProv)
	runtime.KeepAlive(pLog)
	c.handles[key] = r1
	return r1
}

func evtQuery(path, query string, flags uint32) (uintptr, error) {
	pPath, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var pQuery *uint16
	if query != "" {
		pQuery, err = syscall.UTF16PtrFromString(query)
		if err != nil {
			return 0, err
		}
	}
	var q uintptr
	if pQuery != nil {
		q = uintptr(unsafe.Pointer(pQuery))
	}
	r1, _, e1 := procEvtQuery.Call(0, uintptr(unsafe.Pointer(pPath)), q, uintptr(flags))
	runtime.KeepAlive(pPath)
	runtime.KeepAlive(pQuery)
	if r1 == 0 {
		return 0, errnoOr(e1, "EvtQuery failed")
	}
	return r1, nil
}

func evtRenderXML(event uintptr) (string, error) {
	var used, props uint32
	r1, _, e1 := procEvtRender.Call(0, event, evtRenderEventXml, 0, 0, uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if r1 == 0 && used == 0 {
		return "", errnoOr(e1, "EvtRender size query failed")
	}
	if used == 0 {
		return "", nil
	}
	buf := make([]uint16, used/2+4)
	r1, _, e1 = procEvtRender.Call(0, event, evtRenderEventXml, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	runtime.KeepAlive(buf)
	if r1 == 0 {
		return "", errnoOr(e1, "EvtRender failed")
	}
	n := int(used / 2)
	if n > len(buf) {
		n = len(buf)
	}
	for n > 0 && buf[n-1] == 0 {
		n--
	}
	return syscall.UTF16ToString(buf[:n]), nil
}

func evtFormatMessage(pub, event uintptr) (string, error) {
	if pub == 0 {
		return "", errors.New("publisher metadata unavailable")
	}
	var used uint32
	r1, _, e1 := procEvtFormatMessage.Call(pub, event, 0, 0, 0, evtFormatMessageEvent, 0, 0, uintptr(unsafe.Pointer(&used)))
	if r1 != 0 && used == 0 {
		return "", nil
	}
	if used == 0 {
		return "", errnoOr(e1, "EvtFormatMessage size query failed")
	}
	buf := make([]uint16, used+4)
	var used2 uint32
	r1, _, e1 = procEvtFormatMessage.Call(pub, event, 0, 0, 0, evtFormatMessageEvent, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used2)))
	runtime.KeepAlive(buf)
	n := int(used2)
	if n == 0 && r1 != 0 {
		n = int(used)
	}
	if n > len(buf) {
		n = len(buf)
	}
	for n > 0 && buf[n-1] == 0 {
		n--
	}
	txt := syscall.UTF16ToString(buf[:n])
	if r1 != 0 {
		return txt, nil
	}
	if txt != "" && isUnresolvedErr(e1) {
		return txt, nil
	}
	return txt, errnoOr(e1, "EvtFormatMessage failed")
}

func enumerateChannels() ([]string, error) {
	h, _, e1 := procEvtOpenChannelEnum.Call(0, 0)
	if h == 0 {
		return nil, errnoOr(e1, "EvtOpenChannelEnum failed")
	}
	defer procEvtClose.Call(h)
	var out []string
	buf := make([]uint16, 512)
	for {
		var used uint32
		r1, _, e1 := procEvtNextChannelPath.Call(h, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)))
		runtime.KeepAlive(buf)
		if r1 == 0 {
			if errors.Is(e1, errNoMoreItems) {
				break
			}
			if errors.Is(e1, errInsufficientBuffer) && used > uint32(len(buf)) {
				buf = make([]uint16, used+2)
				continue
			}
			if len(out) > 0 {
				break
			}
			return nil, errnoOr(e1, "EvtNextChannelPath failed")
		}
		name := syscall.UTF16ToString(buf)
		if name != "" {
			out = append(out, name)
		}
	}
	return out, nil
}

// channelConfigUint32 reads an integer/boolean EVT_CHANNEL_CONFIG_PROPERTY.
func channelConfigUint32(channel string, propID uint32) (uint32, error) {
	pCh, err := syscall.UTF16PtrFromString(channel)
	if err != nil {
		return 0, err
	}
	h, _, e1 := procEvtOpenChannelConfig.Call(0, uintptr(unsafe.Pointer(pCh)), 0)
	runtime.KeepAlive(pCh)
	if h == 0 {
		return 0, errnoOr(e1, "EvtOpenChannelConfig failed")
	}
	defer procEvtClose.Call(h)
	// EVT_VARIANT: union (8 bytes on amd64, 4 on 386) + DWORD Type + DWORD Count.
	// 32 bytes is comfortably large enough to hold the scalar variants we read.
	var buf [32]byte
	var used, count uint32
	r1, _, e1 := procEvtGetChannelConfigProperty.Call(h, uintptr(propID), 0, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
	runtime.KeepAlive(&buf)
	if r1 == 0 {
		return 0, errnoOr(e1, "EvtGetChannelConfigProperty failed")
	}
	return *(*uint32)(unsafe.Pointer(&buf[0])), nil
}

func channelEnabled(channel string) bool {
	v, err := channelConfigUint32(channel, evtChannelConfigEnabled)
	return err == nil && v != 0
}

func channelType(channel string) (uint32, error) {
	return channelConfigUint32(channel, evtChannelConfigType)
}
