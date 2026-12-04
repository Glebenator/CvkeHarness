//go:build windows

// Opens owner-only files and checks Windows access permissions.

package privfile

import (
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func Open(path string, flags int) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	owner := user.User.Sid
	var attrs *windows.SecurityAttributes
	access, disposition := uint32(windows.GENERIC_READ), uint32(windows.OPEN_EXISTING)
	if flags != os.O_RDONLY {
		sid := owner.String()
		sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
		if err != nil {
			return nil, err
		}
		attrs = &windows.SecurityAttributes{SecurityDescriptor: sd}
		attrs.Length = uint32(unsafe.Sizeof(*attrs))
		if flags == CreateNew {
			access, disposition = windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES, windows.CREATE_NEW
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

	if err := checkPrivateHandle(handle, owner); err != nil {
		windows.CloseHandle(handle)
		err = &os.PathError{Op: "validate private file", Path: path, Err: err}
		if disposition == windows.CREATE_NEW {
			if rmErr := windows.DeleteFile(name); rmErr != nil {
				err = errors.Join(err, &os.PathError{Op: "remove", Path: path, Err: rmErr})
			}
		}
		return nil, err
	}
	return os.NewFile(uintptr(handle), path), nil
}

type parentDir struct {
	handle windows.Handle
	path   string
}

func openParent(dir string) (*parentDir, error) {
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open private directory", Path: dir, Err: err}
	}
	var info windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(handle, &info)
	if err == nil && (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0) {
		err = errors.New("expected a directory that is not a reparse point")
	}
	if err != nil {
		windows.CloseHandle(handle)
		return nil, &os.PathError{Op: "validate private directory", Path: dir, Err: err}
	}
	return &parentDir{handle: handle, path: dir}, nil
}

func (p *parentDir) create(name string) (*os.File, error) {
	return Open(filepath.Join(p.path, name), CreateNew)
}

func (p *parentDir) rename(from, to string) error {
	return os.Rename(filepath.Join(p.path, from), filepath.Join(p.path, to))
}

func (p *parentDir) remove(name string) error {
	return os.Remove(filepath.Join(p.path, name))
}

func (p *parentDir) close() error {
	return windows.CloseHandle(p.handle)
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
