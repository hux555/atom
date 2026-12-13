package platform

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// atomNftTables are the nft tables atom itself owns ("family name").
var atomNftTables = map[string]bool{"inet atom": true, "inet atom_wan": true, "ip atom_nat": true}

// ParseForeignNftTables takes the output of `nft list tables` and returns the tables that are not atom's.
func ParseForeignNftTables(out string) []string {
	var tables []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) != 3 || f[0] != "table" {
			continue
		}
		if t := f[1] + " " + f[2]; !atomNftTables[t] {
			tables = append(tables, t)
		}
	}
	return tables
}

// ForeignNftTables lists the nft tables on the machine that are not atom's; none (and no error) when nft is
// not installed.
func ForeignNftTables() ([]string, error) {
	nft, err := exec.LookPath("nft")
	if err != nil {
		if _, serr := os.Stat("/usr/sbin/nft"); serr != nil {
			return nil, nil
		}
		nft = "/usr/sbin/nft"
	}
	out, err := QuietCmd(nft, "list", "tables")
	if err != nil {
		return nil, fmt.Errorf("读取 nft 表：%s", out)
	}
	return ParseForeignNftTables(out), nil
}

// ClearForeignNft writes the tables of only that are there and not atom's to dir/nft-<time>.nft and deletes
// them one by one (never `flush ruleset`, which would take atom's own tables too). It returns the backup and a restore that
// loads the deleted tables back; when a deletion fails, the ones already deleted are loaded back first.
func ClearForeignNft(dir string, only []string, log Logger) (string, func() error, error) {
	found, err := ForeignNftTables()
	if err != nil {
		return "", nil, err
	}
	var tables []string
	for _, t := range found {
		if slices.Contains(only, t) {
			tables = append(tables, t)
		}
	}
	if len(tables) == 0 {
		return "", nil, nil
	}
	nft := LookPathOr("nft", "/usr/sbin/nft")
	defs := make([]string, len(tables))
	for i, t := range tables {
		family, name, _ := strings.Cut(t, " ")
		if defs[i], err = QuietCmd(nft, "list", "table", family, name); err != nil {
			return "", nil, fmt.Errorf("读取 nft 表 %s：%s", t, defs[i])
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, err
	}
	backup := filepath.Join(dir, "nft-"+time.Now().Format("20060102-150405")+".nft")
	if err := WriteFileAtomic(backup, []byte(strings.Join(defs, "\n")+"\n"), 0o600); err != nil {
		return "", nil, fmt.Errorf("备份 nft 规则：%w", err)
	}
	deleted := 0
	restore := func() error {
		var errs []string
		for i := 0; i < deleted; i++ {
			cmd := exec.Command(nft, "-f", "-")
			cmd.Stdin = strings.NewReader(defs[i] + "\n")
			if out, err := cmd.CombinedOutput(); err != nil {
				errs = append(errs, fmt.Sprintf("%s：%s", tables[i], strings.TrimSpace(string(out))))
			}
		}
		if len(errs) > 0 {
			return fmt.Errorf("恢复 nft 表失败（%s），备份在 %s", strings.Join(errs, "；"), backup)
		}
		return nil
	}
	for _, t := range tables {
		family, name, _ := strings.Cut(t, " ")
		if err := RunCmd(log, 15*time.Second, nft, "delete", "table", family, name); err != nil {
			err = fmt.Errorf("删除 nft 表 %s：%w", t, err)
			if rerr := restore(); rerr != nil {
				err = fmt.Errorf("%w；%v", err, rerr)
			}
			return backup, nil, err
		}
		deleted++
	}
	return backup, restore, nil
}

// NftablesService is the nftables service when it loads its rules at boot ("" otherwise). Its stop and its
// reload flush the whole ruleset, atom's tables with it.
func NftablesService() string {
	if UseOpenRC() {
		if len(RunlevelsOf(RunlevelsDir, "nftables")) > 0 {
			return "nftables"
		}
		return ""
	}
	if (SystemdInit{}).IsEnabled("nftables.service") {
		return "nftables.service"
	}
	return ""
}

// DisableNftablesService takes the nftables service out of the boot without stopping it (a stop flushes the
// ruleset), so that the tables it loads do not come back after a reboot. It is recorded like the services of
// port 53, for the uninstallation to put back. undo puts it back now (and drops the record it added); nil when
// the service was not in the boot.
func DisableNftablesService(p Paths, log Logger) (undo func() error, err error) {
	unit := NftablesService()
	if unit == "" {
		return nil, nil
	}
	openrc := UseOpenRC()
	ch, err := LoadChanges(p)
	if err != nil {
		return nil, err
	}
	known := false
	for _, u := range ch.DisabledUnits {
		known = known || u.Unit == unit
	}
	levels := RunlevelsOf(RunlevelsDir, unit)
	u := UnitState{Unit: unit, OpenRC: openrc, Runlevels: levels, WasEnabled: true}
	if openrc {
		u.WasActive = OpenRCInit{}.IsActive(unit) == "active"
	} else {
		u.Runlevels, u.WasActive = nil, SystemdInit{}.IsActive(unit) == "active"
	}
	if !known {
		ch.DisabledUnits = append(ch.DisabledUnits, u)
		if err := SaveChanges(p, ch); err != nil {
			return nil, err
		}
	}
	undo = func() error {
		back := u
		back.WasActive = false // it was never stopped
		if err := RestoreUnit(p, back, log); err != nil {
			return err
		}
		if known {
			return nil
		}
		ch, err := LoadChanges(p)
		if err != nil {
			return err
		}
		ch.DisabledUnits = slices.DeleteFunc(ch.DisabledUnits, func(x UnitState) bool { return x.Unit == unit })
		return SaveChanges(p, ch)
	}
	if !openrc {
		err = RunCmd(log, 30*time.Second, "systemctl", "disable", unit)
	} else {
		for _, l := range levels {
			if err = RunCmd(log, 30*time.Second, "rc-update", "del", unit, l); err != nil {
				break
			}
		}
	}
	if err != nil {
		if uerr := undo(); uerr != nil {
			err = fmt.Errorf("%w；%v", err, uerr)
		}
		return nil, err
	}
	return undo, nil
}
