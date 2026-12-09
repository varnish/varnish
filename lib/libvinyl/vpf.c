/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2005 Pawel Jakub Dawidek <pjd@FreeBSD.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHORS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHORS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * Derived from: FreeBSD: lib/libutil/pidfile.c
 */

#include "config.h"

#include <sys/param.h>
#include <sys/file.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>	//lint !e537
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "vdef.h"
#include "vas.h"
#include "vfl.h"
#include "vpf.h"

struct vpf_fh {
	int	pf_dirfd;
	int	pf_fd;
	char	pf_dir[MAXPATHLEN + 1];
	char	pf_filename[MAXPATHLEN + 1];
	dev_t	pf_dev;
	ino_t	pf_ino;
};

static int _VPF_Remove(struct vpf_fh *pfh, int freeit);

#ifndef HAVE_FUNLINKAT
static int
funlinkat(int dfd, const char *path, int fd, int flags)
{
	int retval;
	struct stat st1, st2;

	assert(flags == 0);
	memset(&st1, 0, sizeof st1);
	retval = fstat(fd, &st1);
	assert(retval == 0);
	memset(&st2, 0, sizeof st2);
	retval = fstatat(dfd, path, &st2, AT_SYMLINK_NOFOLLOW);
	if (retval)
		return (retval);
	if (st1.st_dev != st2.st_dev ||
	    st1.st_ino != st2.st_ino) {
		errno = EDEADLK;
		return (-1);
	}
	retval = unlinkat(dfd, path, 0);
	return (retval);
}
#endif

static int
vpf_verify(const struct vpf_fh *pfh)
{
	struct stat sb;

	if (pfh == NULL || pfh->pf_fd == -1)
		return (EINVAL);
	/*
	 * Check remembered descriptor.
	 */
	if (fstat(pfh->pf_fd, &sb) == -1)
		return (errno);
	if (sb.st_dev != pfh->pf_dev || sb.st_ino != pfh->pf_ino)
		return (EINVAL);
	return (0);
}

static int
vpf_read_impl(int dirfd, const char *filename, pid_t *pidptr)
{
	char buf[16], *endptr;
	int error, fd, i;

	fd = openat(dirfd, filename, O_RDONLY | O_CLOEXEC);
	if (fd == -1)
		return (errno);

	i = read(fd, buf, sizeof(buf) - 1);
	error = errno;	/* Remember errno in case close() wants to change it. */
	AZ(close(fd));
	if (i == -1)
		return (error);
	else if (i == 0)
		return (EAGAIN);
	if (i > 0 && buf[i - 1] == '\n')
		i--;
	buf[i] = '\0';

	*pidptr = strtol(buf, &endptr, 10);
	if (endptr != &buf[i])
		return (EINVAL);

	return (0);
}

static int
vpf_read(int dirfd, const char *filename, pid_t *pidptr)
{
	struct timespec rqtp;
	int count;

	count = 20;
	rqtp.tv_sec = 0;
	rqtp.tv_nsec = 5000000;
	for (;;) {
		errno = vpf_read_impl(dirfd, filename, pidptr);
		if (errno != EAGAIN || --count == 0)
			break;
		(void)nanosleep(&rqtp, 0);
	}
	if (errno == EAGAIN)
		*pidptr = -1;
	return (errno);
}

int
VPF_Read(const char *path, pid_t *pidptr)
{
	char buf[16], *endptr;
	int error, fd, i;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd == -1)
		return (errno);

	i = read(fd, buf, sizeof(buf) - 1);
	error = errno;
	closefd(&fd);
	if (i == -1)
		return (error);
	else if (i == 0)
		return (EAGAIN);
	if (i > 0 && buf[i - 1] == '\n')
		i--;
	buf[i] = '\0';

	*pidptr = strtol(buf, &endptr, 10);
	if (endptr != &buf[i])
		return (EINVAL);

	return (0);
}

struct vpf_fh *
VPF_Open(const char *pathp, mode_t mode, pid_t *pidptr)
{
	char path[MAXPATHLEN], *tmp;
	struct vpf_fh *pfh;
	struct stat sb;
	size_t dirlen, filenamelen;
	int error, fd, dirfd;

	pfh = malloc(sizeof(*pfh));
	if (pfh == NULL)
		return (NULL);

	assert(pathp != NULL);
	if (pathp == NULL) {	//lint !e774 presumaby intetional for upstream sync?
		/*
		dirlen = snprintf(pfh->pf_dir, sizeof(pfh->pf_dir),
		    "/var/run/");
		filenamelen = snprintf(pfh->pf_filename,
		    sizeof(pfh->pf_filename), "%s.pid", getprogname());
		*/
		return (NULL);
	} else {
		if (strlen(pathp) + 1 > sizeof(path)) {
			free(pfh);
			errno = ENAMETOOLONG;
			return (NULL);
		}

		bstrcpy(path, pathp);
		tmp = dirname(path);
		dirlen = strlen(tmp);
		assert(dirlen + 1 <= sizeof(pfh->pf_dir));
		(void)memcpy(pfh->pf_dir, tmp, dirlen + 1);

		bstrcpy(path, pathp);
		tmp = basename(path);
		filenamelen = strlen(tmp);
		assert(filenamelen + 1 <= sizeof(pfh->pf_filename));
		(void)memcpy(pfh->pf_filename, tmp, filenamelen + 1);
	}

	if (dirlen >= (int)sizeof(pfh->pf_dir) ||
	    filenamelen >= (int)sizeof(pfh->pf_filename)) {
		free(pfh);
		errno = ENAMETOOLONG;
		return (NULL);
	}

	dirfd = open(pfh->pf_dir, O_CLOEXEC | O_DIRECTORY | O_NONBLOCK);
	if (dirfd == -1) {
		error = errno;
		free(pfh);
		errno = error;
		return (NULL);
	}

	/*
	 * Open the PID file and obtain exclusive lock.
	 * We truncate PID file here only to remove old PID immediately,
	 * PID file will be truncated again in VPF_Write(), so
	 * VPF_Write() can be called multiple times.
	 */
	fd = VFL_Openat(dirfd, pfh->pf_filename,
	    O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NONBLOCK, mode);
	if (fd == -1) {
		if (errno == EWOULDBLOCK) {
			if (pidptr == NULL) {
				errno = EEXIST;
			} else {
				errno = vpf_read(dirfd,
				    pfh->pf_filename, pidptr);
				if (errno == 0 || errno == EAGAIN)
					errno = EEXIST;
			}
		}
		error = errno;
		AZ(close(dirfd));
		free(pfh);
		errno = error;
		return (NULL);
	}

	/*
	 * Remember file information, so in VPF_Write() we are sure we write
	 * to the proper descriptor.
	 */
	if (fstat(fd, &sb) != -1) {
		pfh->pf_dirfd = dirfd;
		pfh->pf_fd = fd;
		pfh->pf_dev = sb.st_dev;
		pfh->pf_ino = sb.st_ino;
		return (pfh);
	}

	error = errno;
	AZ(unlinkat(dirfd, pfh->pf_filename, 0));
	AZ(close(dirfd));
	AZ(close(fd));
	free(pfh);
	errno = error;
	return (NULL);
}

void
VPF_Write(struct vpf_fh *pfh)
{
	char pidstr[16];
	int error, fd;

	/*
	 * Check remembered descriptor, so we don't overwrite some other
	 * file if pidfile was closed and descriptor reused.
	 */
	AZ(vpf_verify(pfh));
	fd = pfh->pf_fd;

	/*
	 * Truncate PID file, so multiple calls of VPF_Write() are allowed.
	 */
	if (ftruncate(fd, 0) == -1) {
		error = errno;
		(void)_VPF_Remove(pfh, 0);
		errno = error;
		WRONG("Truncating pid_file failed");
	}

	bprintf(pidstr, "%jd", (intmax_t)getpid());
	if (pwrite(fd, pidstr, strlen(pidstr), 0) != (ssize_t)strlen(pidstr)) {
		error = errno;
		(void)_VPF_Remove(pfh, 0);
		errno = error;
		WRONG("Writing pid_file failed");
	}
}

static int
_VPF_Remove(struct vpf_fh *pfh, int freeit)
{
	int error;

	error = vpf_verify(pfh);
	if (error != 0) {
		errno = error;
		return (-1);
	}

	if (funlinkat(pfh->pf_dirfd, pfh->pf_filename, pfh->pf_fd, 0) == -1) {
		if (errno == EDEADLK)
			return (-1);
		error = errno;
	}
	if (close(pfh->pf_fd) == -1 && error == 0)
		error = errno;
	if (close(pfh->pf_dirfd) == -1 && error == 0)
		error = errno;
	if (freeit)
		free(pfh);
	else
		pfh->pf_fd = -1;
	if (error != 0) {
		errno = error;
		return (-1);
	}
	return (0);
}

void
VPF_Remove(struct vpf_fh *pfh)
{

	(void)_VPF_Remove(pfh, 1);
}
