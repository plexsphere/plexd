//go:build windows

package hostinfo

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// currentVersionKey is the registry key under HKEY_LOCAL_MACHINE that names
// the installed Windows product.
const currentVersionKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

// distribution returns the product name and display version of the
// installed Windows (Windows Server 2025 Datacenter 24H2), through
// windowsProductName, or "" when the registry names no product.
func distribution() (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, currentVersionKey, registry.QUERY_VALUE)
	if err != nil {
		return "", fmt.Errorf("hostinfo: registry: %w", err)
	}
	defer k.Close()

	product, _, err := k.GetStringValue("ProductName")
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("hostinfo: registry: ProductName: %w", err)
	}
	// A missing DisplayVersion reads as "".
	display, _, err := k.GetStringValue("DisplayVersion")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return "", fmt.Errorf("hostinfo: registry: DisplayVersion: %w", err)
	}
	return windowsProductName(product, display, windows.RtlGetVersion().BuildNumber), nil
}
