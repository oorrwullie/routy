package models

import (
	"encoding/json"
	"fmt"
	"net/netip"
)

const denyListFilename string = "denyList.json"

type DenyList struct {
	list []string
}

func GetDenyList() (*DenyList, error) {
	data := make([]string, 0)

	m, err := NewModel()
	if err != nil {
		return nil, err
	}

	res, err := m.getFileData(denyListFilename)
	if err != nil {
		if err.Error() == "file not found" {
			return &DenyList{list: data}, nil
		} else {
			return nil, err
		}
	}

	err = json.Unmarshal(res, &data)
	if err != nil {
		return nil, err
	}

	for i, value := range data {
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("invalid deny list address at index %d", i)
		}
		data[i] = addr.Unmap().String()
	}
	return &DenyList{list: data}, nil
}

func (d *DenyList) IsDenied(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return true
	}
	return d.IsDeniedAddr(addr)
}

// IsDeniedAddr compares with entries normalized at configuration load.
func (d *DenyList) IsDeniedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	canonical := addr.WithZone("").Unmap().String()
	for _, v := range d.list {
		if v == canonical {
			return true
		}
	}

	return false
}
