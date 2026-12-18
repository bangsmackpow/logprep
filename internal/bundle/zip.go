package bundle

import (
	"archive/zip"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// ZipDir zips the contents of srcDir into zipPath with a top-level folder
// named after srcDir.
func ZipDir(srcDir, zipPath string) (err error) {
	f, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(zipPath)
		}
	}()
	zw := zip.NewWriter(f)
	base := filepath.Base(filepath.Clean(srcDir))
	walkErr := filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(srcDir, p)
		if rerr != nil {
			return rerr
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		hdr, herr := zip.FileInfoHeader(info)
		if herr != nil {
			return herr
		}
		hdr.Name = base + "/" + filepath.ToSlash(rel)
		hdr.Method = zip.Deflate
		w, cerr := zw.CreateHeader(hdr)
		if cerr != nil {
			return cerr
		}
		rf, oerr := os.Open(p)
		if oerr != nil {
			return oerr
		}
		_, cpyErr := io.Copy(w, rf)
		rf.Close()
		return cpyErr
	})
	if walkErr != nil {
		zw.Close()
		return walkErr
	}
	if cerr := zw.Close(); cerr != nil {
		return cerr
	}
	if cerr := f.Close(); cerr != nil {
		err = cerr
		return err
	}
	return nil
}
