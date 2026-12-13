//go:build windows

package config

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const directoryRecoveryRecordName = "directory-recovery.json"

type directoryRecoveryRecord struct{ Archive string }

func directoryRecoveryWarning(dir string) string {
	recovery := dir + "-recovery"
	if noReparseOnWay(recovery) != nil || checkProtectedDir(recovery) != nil {
		return ""
	}
	b, err := readRegularMax(filepath.Join(recovery, directoryRecoveryRecordName), 16<<10)
	var record directoryRecoveryRecord
	if err != nil || json.Unmarshal(b, &record) != nil || filepath.Dir(record.Archive) != recovery {
		return ""
	}
	// A pre-recorded attempt that failed before rename is not a completed quarantine.
	if checkDir(record.Archive) != nil {
		return ""
	}
	return fmt.Sprintf("Каталог журнала восстановлен автоматически. Прежнее содержимое сохранено в %s и остаётся недоверенным; оно не импортируется. Записи только из карантина автоматически не снимаются; для их восстановления нужна отдельная проверка происхождения.", record.Archive)
}

func lockStateDir() (*Lock, error) {
	lock, err := lockStateDirDefault()
	if err == nil || errors.Is(err, ErrLocked) || !isElevated() {
		return lock, err
	}
	pd, perr := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if perr != nil {
		return nil, err
	}
	path := filepath.Join(pd, "vpnsplit")
	// A failure to create a missing directory isn't a damaged existing one.
	if _, statErr := os.Lstat(path); statErr != nil {
		return nil, err
	}
	if checkProtectedDir(path) == nil {
		return nil, err
	} // e.g. lock file access denied
	lock, rerr := recoverJournalDirectory(path)
	if rerr != nil {
		return nil, fmt.Errorf("автоматическое восстановление журнала не завершено (исходная ошибка: %v): %w", err, rerr)
	}
	return lock, nil
}

// recoverJournalDirectory never changes the owner/ACL or reads journal files of an
// untrusted directory. Its contents remain untrusted after quarantine.
func recoverJournalDirectory(path string) (*Lock, error) {
	return recoverJournalDirectoryWith(path, createProtectedDir, checkProtectedDir)
}

// The injected operations let transaction tests use ordinary temporary
// directories; production always uses the real owner and DACL checks above.
func recoverJournalDirectoryWith(path string, create func(string) error, check func(string) error) (*Lock, error) {
	if err := noReparseOnWay(path); err != nil {
		return nil, err
	}
	if err := checkDir(path); err != nil {
		return nil, err
	}
	// A separate protected directory serializes repair across processes and
	// sessions. Nothing in a user-controlled directory is used for this lock.
	recovery := path + "-recovery"
	if err := create(recovery); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil, err
	}
	if err := noReparseOnWay(recovery); err != nil {
		return nil, err
	}
	if err := check(recovery); err != nil {
		return nil, err
	}
	guard, err := lockDir(recovery)
	if err != nil {
		return nil, fmt.Errorf("восстановление уже выполняется или недоступно: %w", err)
	}
	defer guard.Release()
	// Another repair may have completed while we waited.
	if check(path) == nil {
		return lockDir(path)
	}
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		// A previous repair may have stopped between quarantine and creation.
		if err := create(path); err != nil {
			return nil, err
		}
		return lockDir(path)
	}
	// Pin and inspect the source object. No links are followed, and another
	// process cannot rename/replace the directory while this handle is open.
	h, err := openRecoveryDirectory(path)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	if checkProtectedDirHandle(h, path) == nil {
		return lockDir(path)
	}
	// Inspect the old lock, including when it must be created. Windows refuses
	// an ordinary directory rename with this child handle open, so close it
	// immediately before rename; a racing live opener makes rename fail safely.
	oldLock, err := acquireRecoveryOwner(filepath.Join(path, lockFile))
	if err != nil {
		return nil, err
	}
	if oldLock != nil {
		defer oldLock.Close()
	}
	archive := filepath.Join(recovery, "quarantine-"+rand.Text())
	// Record the destination BEFORE moving anything so interruption or a
	// later creation failure cannot hide where the old journal was preserved.
	record, err := json.Marshal(directoryRecoveryRecord{Archive: archive})
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(recovery, directoryRecoveryRecordName, record, 0o600, nil); err != nil {
		return nil, err
	}
	if err := unlockFile(oldLock); err != nil {
		return nil, err
	}
	if err := oldLock.Close(); err != nil {
		return nil, err
	}
	if err := renameDirectoryHandle(h, archive); err != nil {
		return nil, fmt.Errorf("сохранить каталог журнала без удаления (возможно, он используется другой программой): %w", err)
	}
	// Do not roll the archive back on failure: it is preserved and its path is
	// recorded in the recovery directory. Never replace a concurrently created path.
	if err := create(path); err != nil {
		return nil, fmt.Errorf("старый каталог сохранён в %s; создать новый: %w", archive, err)
	}
	return lockDir(path)
}

func openRecoveryDirectory(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, windows.DELETE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	var info windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s: автоматическое восстановление ссылок/reparse point и файлов запрещено", path)
	}
	return h, nil
}

func acquireRecoveryOwner(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_ALWAYS,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		f.Close()
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		f.Close()
		return nil, fmt.Errorf("%s: небезопасный файл блокировки", path)
	}
	if err := lockFileExclusive(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("закройте работающий экземпляр vpnsplit перед восстановлением: %w", err)
	}
	return f, nil
}

// FILE_RENAME_INFO, with a variable UTF-16 tail. ReplaceIfExists remains false.
// https://learn.microsoft.com/windows/win32/api/winbase/ns-winbase-file_rename_info
func renameDirectoryHandle(h windows.Handle, target string) error {
	name, err := windows.UTF16FromString(target)
	if err != nil {
		return err
	}
	var layout struct {
		Flags          uint32
		RootDirectory  windows.Handle
		FileNameLength uint32
		FileName       [1]uint16
	}
	offset := unsafe.Offsetof(layout.FileName)
	buf := make([]byte, int(offset)+len(name)*2)
	info := (*struct {
		Flags          uint32
		RootDirectory  windows.Handle
		FileNameLength uint32
		FileName       [1]uint16
	})(unsafe.Pointer(&buf[0]))
	info.FileNameLength = uint32((len(name) - 1) * 2)
	copy(unsafe.Slice(&info.FileName[0], len(name)), name)
	return windows.SetFileInformationByHandle(h, windows.FileRenameInfo, &buf[0], uint32(len(buf)))
}
