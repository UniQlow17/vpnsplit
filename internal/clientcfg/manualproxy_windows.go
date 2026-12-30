//go:build windows

package clientcfg

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	internetOptionRefresh              = 37
	internetOptionSettingsChanged      = 39
	internetOptionPerConnectionOption  = 75
	internetOptionProxySettingsChanged = 95
	internetPerConnProxyServer         = 2
	internetPerConnProxyBypass         = 3
	internetPerConnAutoconfigURL       = 4
	internetPerConnFlagsUI             = 10
	proxyTypeDirect                    = 1
	proxyTypeProxy                     = 2
	proxyTypeAutoconfig                = 4
	perConnValueWords                  = 8 / unsafe.Sizeof(uintptr(0)) // union includes a FILETIME
	proxyPolicyKey                     = `SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings`
)

var (
	wininet               = windows.NewLazySystemDLL("wininet.dll")
	pInternetQueryOptionW = wininet.NewProc("InternetQueryOptionW")
	pInternetSetOptionW   = wininet.NewProc("InternetSetOptionW")
	pProxyGlobalFree      = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

type perConnList struct {
	size          uint32
	connection    *uint16 // nil selects LAN
	count, failed uint32
	options       unsafe.Pointer
}

// Values returned by query may be flags or native allocations. Keep the
// union out of Go's GC pointer map so integer flags never look like pointers.
type perConnOption struct {
	option uint32
	value  [perConnValueWords]uintptr
}

// Write only takes a string option. A typed pointer keeps the UTF-16 buffer
// visible to the garbage collector across the system call.
type perConnStringOption struct {
	option uint32
	value  [perConnValueWords]*uint16
}

func writableProxySID() (string, error) {
	sid, err := sessionUserSID()
	if err != nil {
		return "", fmt.Errorf("%w: find interactive user: %w", ErrProxyUnavailable, err)
	}
	if sid == nil {
		return "", fmt.Errorf("%w: no interactive user", ErrProxyUnavailable)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("%w: read process user: %w", ErrProxyUnavailable, err)
	}
	if !sid.Equals(user.User.Sid) {
		return "", fmt.Errorf("%w: run under the interactive user's account", ErrProxyUnavailable)
	}

	k, err := registry.OpenKey(registry.LOCAL_MACHINE, proxyPolicyKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return sid.String(), nil
	}
	if err != nil {
		return "", fmt.Errorf("%w: read proxy policy: %w", ErrProxyUnavailable, err)
	}
	defer k.Close()
	perUser, kind, err := k.GetIntegerValue("ProxySettingsPerUser")
	if errors.Is(err, registry.ErrNotExist) || (err == nil && kind == registry.DWORD && perUser == 1) {
		return sid.String(), nil
	}
	if err != nil {
		return "", fmt.Errorf("%w: read proxy policy: %w", ErrProxyUnavailable, err)
	}
	return "", fmt.Errorf("%w: proxy settings are managed for the whole machine", ErrProxyUnavailable)
}

// ReadManualProxy reads the current WinINet LAN settings of the interactive
// user. It returns a readable snapshot even when the proxy is not eligible
// for applying new bypass rules, so an owned bypass can still be restored.
func ReadManualProxy() (ManualProxy, error) {
	sid, err := writableProxySID()
	if err != nil {
		return ManualProxy{}, err
	}
	proxy, err := queryLANProxy()
	if err != nil {
		return ManualProxy{}, err
	}
	proxy.SID = sid
	return proxy, nil
}

func queryLANProxy() (proxy ManualProxy, err error) {
	if err := pInternetQueryOptionW.Find(); err != nil {
		return ManualProxy{}, fmt.Errorf("%w: load WinINet query: %w", ErrProxyUnavailable, err)
	}
	options := [...]perConnOption{
		{option: internetPerConnFlagsUI},
		{option: internetPerConnProxyServer},
		{option: internetPerConnProxyBypass},
		{option: internetPerConnAutoconfigURL},
	}
	list := perConnList{
		size:    uint32(unsafe.Sizeof(perConnList{})),
		count:   uint32(len(options)),
		options: unsafe.Pointer(&options[0]),
	}
	size := list.size
	ok, _, callErr := pInternetQueryOptionW.Call(0, internetOptionPerConnectionOption,
		uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size)))
	defer func() {
		for _, option := range options[1:] {
			if option.value[0] != 0 {
				if ret, _, freeErr := pProxyGlobalFree.Call(option.value[0]); ret != 0 {
					err = errors.Join(err, fmt.Errorf("release WinINet query string: %w", freeErr))
				}
			}
		}
	}()
	if ok == 0 {
		return ManualProxy{}, fmt.Errorf("query WinINet LAN proxy: %w", callErr)
	}

	var values [3]string
	for i := range values {
		// The option was requested as a string and WinINet owns the allocation.
		ptr := *(**uint16)(unsafe.Pointer(&options[i+1].value[0]))
		values[i], err = boundedProxyString(ptr)
		if err != nil {
			return ManualProxy{}, err
		}
	}
	flags := uint32(options[0].value[0])
	return manualProxySnapshot(flags, values[0], values[1], values[2]), nil
}

func manualProxySnapshot(flags uint32, server, bypass, pac string) ManualProxy {
	// FLAGS_UI defines whether PAC or WPAD is active. An old URL can
	// still be present in the connection settings after PAC was disabled.
	if flags&proxyTypeAutoconfig == 0 {
		pac = ""
	}
	return ManualProxy{
		ServerID: fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%s", flags, server, pac)))),
		Bypass:   bypass,
		Eligible: flags&proxyTypeProxy != 0 && flags&^(proxyTypeProxy|proxyTypeDirect) == 0 && loopbackHTTPProxy(server),
	}
}

func boundedProxyString(p *uint16) (string, error) {
	if p == nil {
		return "", nil
	}
	for n := 0; n <= MaxProxyBypassUnits; n++ {
		if *(*uint16)(unsafe.Add(unsafe.Pointer(p), n*2)) != 0 {
			continue
		}
		raw := unsafe.Slice(p, n)
		decoded := utf16.Decode(raw)
		if !slices.Equal(raw, utf16.Encode(decoded)) {
			return "", errors.New("WinINet proxy option contains invalid UTF-16")
		}
		return string(decoded), nil
	}
	return "", errors.New("WinINet proxy option exceeds the size limit")
}

// WriteProxyBypass sets just the LAN bypass list after re-reading the current
// per-user settings. An error after the write may leave the new list in place.
func WriteProxyBypass(expected ManualProxy, next string) error {
	if len(next) > MaxProxyBypassUnits*4 {
		return errors.New("proxy bypass list exceeds the size limit")
	}
	buf, err := windows.UTF16FromString(next)
	if err != nil || len(buf)-1 > MaxProxyBypassUnits {
		return errors.New("invalid or oversized proxy bypass list")
	}
	cur, err := ReadManualProxy()
	if err != nil {
		return err
	}
	if cur != expected {
		return ErrProxyChanged
	}
	if cur.Bypass == next {
		return nil
	}
	if err := pInternetSetOptionW.Find(); err != nil {
		return fmt.Errorf("%w: load WinINet setter: %w", ErrProxyUnavailable, err)
	}
	option := perConnStringOption{option: internetPerConnProxyBypass}
	option.value[0] = &buf[0]
	list := perConnList{
		size:    uint32(unsafe.Sizeof(perConnList{})),
		count:   1,
		options: unsafe.Pointer(&option),
	}
	ok, _, err := pInternetSetOptionW.Call(0, internetOptionPerConnectionOption,
		uintptr(unsafe.Pointer(&list)), uintptr(list.size))
	if ok == 0 {
		return fmt.Errorf("set WinINet LAN bypass: %w", err)
	}

	var notifyErr error
	for _, flag := range [...]uintptr{internetOptionSettingsChanged, internetOptionProxySettingsChanged, internetOptionRefresh} {
		if ok, _, err := pInternetSetOptionW.Call(0, flag, 0, 0); ok == 0 {
			notifyErr = errors.Join(notifyErr, fmt.Errorf("refresh WinINet proxy settings (option %d): %w", flag, err))
		}
	}
	cur, err = ReadManualProxy()
	if err != nil {
		return errors.Join(notifyErr, err)
	}
	expected.Bypass = next
	if cur != expected {
		return errors.Join(notifyErr, ErrProxyChanged)
	}
	return notifyErr
}
