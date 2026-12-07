/*
** ZIP-01 PoC harness: ext/misc/zipfile.c zipfileReadEOCD()/zipfileReadData()
** on a non-seekable file.
**
** On Linux (glibc and musl) the oversized fread() ends in a read()/readv()
** syscall with a length near SIZE_MAX, which the kernel rejects
** (EFAULT/EINVAL). No memory is written, and zipfile reports "error in fread()".
**
** FreeBSD/macOS libc (and the Windows CRT) do not hand the full length to
** the kernel. They refill the stdio buffer in chunks and memcpy each chunk into
** the destination until EOF. This harness reproduces that behaviour by mapping
** fread() to bsd_style_fread() inside zipfile.c ONLY, so ASan can show what
** happens to pTab->aBuffer on such a platform.
**
** Build: see build_zip01_harness.sh
*/
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Emulates FreeBSD lib/libc/stdio/fread.c's buffered loop:
**   while( resid > fp->_r ){ memcpy(p, fp->_p, fp->_r); ...; __srefill(fp); }
*/
size_t bsd_style_fread(void *buf, size_t size, size_t count, FILE *fp){
  size_t resid = size*count;     /* (long)-1 -> SIZE_MAX here */
  size_t total = 0;
  unsigned char chunk[4096];     /* stands in for the stdio buffer (BUFSIZ) */
  while( resid>0 ){
    ssize_t r = read(fileno(fp), chunk, resid<sizeof(chunk)?resid:sizeof(chunk));
    if( r<=0 ) break;            /* EOF: return partial count */
    memcpy((unsigned char*)buf + total, chunk, (size_t)r);
    total += (size_t)r;
    resid -= (size_t)r;
  }
  return size ? total/size : 0;
}

#define fread bsd_style_fread
#include "sqlite3.h"
#define SQLITE_CORE 1
#include "../../sqlite-src/ext/misc/zipfile.c"
#undef fread

int main(int argc, char **argv){
  sqlite3 *db;
  char *zErr = 0;
  const char *zPath = argc>1 ? argv[1] : "/dev/stdin";
  char *zSql;
  int rc;
  sqlite3_open(":memory:", &db);
  sqlite3_zipfile_init(db, 0, 0);
  zSql = sqlite3_mprintf("SELECT name FROM zipfile(%Q)", zPath);
  rc = sqlite3_exec(db, zSql, 0, 0, &zErr);
  printf("rc=%d err=%s\n", rc, zErr ? zErr : "(none)");
  sqlite3_free(zErr);
  sqlite3_free(zSql);
  sqlite3_close(db);
  return 0;
}
