//go:build windows

package authority

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openPrivate(path string, flags int) (*os.File, error) {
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
		// Windows ignores POSIX create modes. Set a protected owner-only
		// DACL at creation time so an inherited ACE cannot expose the file.
		sid := owner.String()
		sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
		if err != nil {
			return nil, err
		}
		attrs = &windows.SecurityAttributes{SecurityDescriptor: sd}
		attrs.Length = uint32(unsafe.Sizeof(*attrs))
		if flags == createKey {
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
		return nil, &os.PathError{Op: "validate private file", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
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
