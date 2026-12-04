//go:build windows

// Opens owner-only files and checks Windows access permissions.

package privfile

import (
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

func Open(path string, flags int) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	owner, err := currentOwner()
	if err != nil {
		return nil, err
	}
	var attrs *windows.SecurityAttributes
	access, disposition := uint32(windows.GENERIC_READ), uint32(windows.OPEN_EXISTING)
	if flags != os.O_RDONLY {
		sd, err := ownerOnlyDescriptor(owner)
		if err != nil {
			return nil, err
		}
		attrs = &windows.SecurityAttributes{SecurityDescriptor: sd}
		attrs.Length = uint32(unsafe.Sizeof(*attrs))
		if flags == CreateNew {
			access, disposition = windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES|windows.DELETE, windows.CREATE_NEW
		} else {
			access = windows.FILE_APPEND_DATA | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
			disposition = windows.OPEN_ALWAYS
		}
	}
	handle, err := windows.CreateFile(name, access|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, attrs,
		disposition, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open private file", Path: path, Err: err}
	}
	return validateHandle(handle, owner, path, disposition == windows.CREATE_NEW)
}

func CreateIn(dir *safefs.Dir, name string) (*os.File, error) {
	path := entryPath(dir, name)
	if dir == nil {
		return nil, &os.PathError{Op: "open private file", Path: path, Err: os.ErrInvalid}
	}
	if err := checkEntryName(name); err != nil {
		return nil, &os.PathError{Op: "open private file", Path: path, Err: err}
	}
	var file *os.File
	var cbErr error
	if err := dir.WithHandle(func(handle uintptr) error {
		file, cbErr = createAt(windows.Handle(handle), name, path)
		return nil
	}); err != nil {
		return nil, &os.PathError{Op: "open private file", Path: path, Err: err}
	}
	return file, cbErr
}

func RemoveIn(dir *safefs.Dir, name string) error {
	path := entryPath(dir, name)
	if dir == nil {
		return &os.PathError{Op: "remove", Path: path, Err: os.ErrInvalid}
	}
	if err := checkEntryName(name); err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	var cbErr error
	if err := dir.WithHandle(func(handle uintptr) error {
		cbErr = removeAt(windows.Handle(handle), name, path)
		return nil
	}); err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	return cbErr
}

func WriteFileIn(dir *safefs.Dir, name string, data []byte) error {
	path := entryPath(dir, name)
	if dir == nil {
		return &os.PathError{Op: "write private file", Path: path, Err: os.ErrInvalid}
	}
	if err := checkEntryName(name); err != nil {
		return &os.PathError{Op: "write private file", Path: path, Err: err}
	}
	var cbErr error
	if err := dir.WithHandle(func(handle uintptr) error {
		if err := validateParentHandle(windows.Handle(handle), dir.RealPath()); err != nil {
			cbErr = err
			return nil
		}
		parent := &parentDir{handle: windows.Handle(handle), path: dir.RealPath()}
		cbErr = writeInParent(parent, name, data)
		return nil
	}); err != nil {
		return &os.PathError{Op: "write private file", Path: path, Err: err}
	}
	return cbErr
}

func CreateFileIn(dir *safefs.Dir, name string, data []byte) error {
	path := entryPath(dir, name)
	if dir == nil {
		return &os.PathError{Op: "write private file", Path: path, Err: os.ErrInvalid}
	}
	if err := checkEntryName(name); err != nil {
		return &os.PathError{Op: "write private file", Path: path, Err: err}
	}
	var cbErr error
	if err := dir.WithHandle(func(handle uintptr) error {
		if err := validateParentHandle(windows.Handle(handle), dir.RealPath()); err != nil {
			cbErr = err
			return nil
		}
		cbErr = createInParent(&parentDir{handle: windows.Handle(handle), path: dir.RealPath()}, name, data)
		return nil
	}); err != nil {
		return &os.PathError{Op: "write private file", Path: path, Err: err}
	}
	return cbErr
}

func MkdirIn(dir *safefs.Dir, name string) error {
	path := entryPath(dir, name)
	if dir == nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: os.ErrInvalid}
	}
	if err := checkEntryName(name); err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	var cbErr error
	if err := dir.WithHandle(func(handle uintptr) error {
		cbErr = mkdirAt(windows.Handle(handle), name, path)
		return nil
	}); err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return cbErr
}

func ntError(err error) error {
	if status, ok := err.(windows.NTStatus); ok {
		if status == windows.STATUS_OBJECT_NAME_COLLISION {
			return windows.ERROR_FILE_EXISTS
		}
		return status.Errno()
	}
	return err
}

func createAt(dir windows.Handle, name, path string) (*os.File, error) {
	owner, err := currentOwner()
	if err != nil {
		return nil, err
	}
	sd, err := ownerOnlyDescriptor(owner)
	if err != nil {
		return nil, err
	}
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attrs := windows.OBJECT_ATTRIBUTES{
		RootDirectory:      dir,
		ObjectName:         objectName,
		Attributes:         windows.OBJ_CASE_INSENSITIVE,
		SecurityDescriptor: sd,
	}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var handle windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle,
		windows.FILE_GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.DELETE,
		&attrs, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_CREATE,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT, 0, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open private file", Path: path, Err: ntError(err)}
	}
	return validateHandle(handle, owner, path, true)
}

func removeAt(dir windows.Handle, name, path string) error {
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	attrs := windows.OBJECT_ATTRIBUTES{
		RootDirectory: dir,
		ObjectName:    objectName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var handle windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, windows.DELETE, &attrs, &iosb, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT, 0, 0)
	if err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: ntError(err)}
	}
	err = deleteHandle(handle, path)
	if cerr := windows.CloseHandle(handle); err == nil && cerr != nil {
		err = &os.PathError{Op: "remove", Path: path, Err: cerr}
	}
	return err
}

func checkFileName(name string) error {
	if err := checkWin32Name(name); err != nil {
		return err
	}
	if !filepath.IsLocal(name) {
		return errors.New("file name must not be a reserved Windows device name")
	}
	return nil
}

func currentOwner() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid, nil
}

func ownerOnlyDescriptor(owner *windows.SID) (*windows.SECURITY_DESCRIPTOR, error) {
	sid := owner.String()
	return windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
}

func validateHandle(handle windows.Handle, owner *windows.SID, path string, created bool) (*os.File, error) {
	if err := checkPrivateHandle(handle, owner); err != nil {
		err = &os.PathError{Op: "validate private file", Path: path, Err: err}
		if created {
			err = errors.Join(err, deleteHandle(handle, path))
		}
		windows.CloseHandle(handle)
		return nil, err
	}
	return os.NewFile(uintptr(handle), path), nil
}

func deleteHandle(handle windows.Handle, path string) error {
	deleteFile := byte(1)
	if err := windows.SetFileInformationByHandle(handle, windows.FileDispositionInfo, &deleteFile, 1); err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	return nil
}

func checkPrivateHandle(handle windows.Handle, owner *windows.SID) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return errors.New("expected a regular private file")
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	fileOwner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if fileOwner == nil || !owner.Equals(fileOwner) || dacl == nil || dacl.AceCount != 1 || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("expected an owner-only file DACL")
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		return err
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !owner.Equals((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
		return errors.New("expected an owner-only file DACL")
	}
	return nil
}

type parentDir struct {
	handle windows.Handle
	path   string
}

type fileRenameInformation struct {
	ReplaceIfExists uint32
	RootDirectory   windows.Handle
	FileNameLength  uint32
	FileName        [1]uint16
}

func mkdirAt(dir windows.Handle, name, path string) error {
	owner, err := currentOwner()
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	sd, err := ownerOnlyDescriptor(owner)
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	attrs := windows.OBJECT_ATTRIBUTES{
		RootDirectory:      dir,
		ObjectName:         objectName,
		Attributes:         windows.OBJ_CASE_INSENSITIVE,
		SecurityDescriptor: sd,
	}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var handle windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle,
		windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE,
		&attrs, &iosb, nil, windows.FILE_ATTRIBUTE_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_CREATE,
		windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT, 0, 0)
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: ntError(err)}
	}
	_ = windows.CloseHandle(handle)
	return nil
}

func validateParentHandle(handle windows.Handle, dir string) error {
	var info windows.ByHandleFileInformation
	err := windows.GetFileInformationByHandle(handle, &info)
	if err == nil && (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0) {
		err = errors.New("expected a directory that is not a reparse point")
	}
	if err != nil {
		return &os.PathError{Op: "validate private directory", Path: dir, Err: err}
	}
	return nil
}

func openParent(dir string) (*parentDir, error) {
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES|windows.FILE_TRAVERSE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open private directory", Path: dir, Err: err}
	}
	if err := validateParentHandle(handle, dir); err != nil {
		windows.CloseHandle(handle)
		return nil, err
	}
	return &parentDir{handle: handle, path: dir}, nil
}

func (p *parentDir) create(name string) (*os.File, error) {
	return createAt(p.handle, name, filepath.Join(p.path, name))
}

func (p *parentDir) publish(file *os.File, temp, base string) error {
	err := p.rename(file, temp, base)
	if err != nil {
		err = errors.Join(err, deleteHandle(windows.Handle(file.Fd()), filepath.Join(p.path, temp)))
	}
	return errors.Join(err, file.Close())
}

func (p *parentDir) discard(file *os.File, temp string) error {
	return errors.Join(deleteHandle(windows.Handle(file.Fd()), filepath.Join(p.path, temp)), file.Close())
}

func (p *parentDir) rename(file *os.File, from, to string) error {
	name, err := windows.UTF16FromString(to)
	if err != nil {
		return err
	}
	name = name[:len(name)-1]
	offset := unsafe.Offsetof(fileRenameInformation{}.FileName)
	size := unsafe.Sizeof(fileRenameInformation{}) + uintptr(len(name))*2
	buf := make([]byte, size)
	info := (*fileRenameInformation)(unsafe.Pointer(&buf[0]))
	info.ReplaceIfExists = 1
	info.RootDirectory = p.handle
	info.FileNameLength = uint32(len(name) * 2)
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[offset])), len(name)), name)
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtSetInformationFile(windows.Handle(file.Fd()), &iosb, &buf[0], uint32(size), windows.FileRenameInformation); err != nil {
		return &os.LinkError{Op: "rename", Old: filepath.Join(p.path, from), New: filepath.Join(p.path, to), Err: err}
	}
	return nil
}

func (p *parentDir) remove(name string) error {
	return removeAt(p.handle, name, filepath.Join(p.path, name))
}

func (p *parentDir) close() error {
	return windows.CloseHandle(p.handle)
}
