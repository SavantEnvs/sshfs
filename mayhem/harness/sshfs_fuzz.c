/*
 * sshfs_fuzz.c — file-input fuzz driver for the UNMODIFIED sshfs main().
 *
 * sshfs.c is compiled with -Dmain=sshfs_main and linked with this file and
 * with -Wl,--wrap for five libfuse calls.  The wraps mock the kernel side of
 * FUSE (there is no /dev/fuse in a fuzzing container): fuse_new is the real
 * one (it only records the operation table), fuse_mount/fuse_unmount do not
 * touch the kernel, and fuse_loop/fuse_loop_mt run a fixed script of
 * filesystem operations through sshfs's own fuse_operations instead of
 * waiting for kernel requests.  No sshfs code is replaced.
 *
 * Modes (argv[1]):
 *
 *   sftp  FILE [sshfs args...]
 *       FILE is the byte stream an SFTP server sends back.  sshfs runs with
 *       `-o passive` (SFTP on stdin/stdout); fd 0/1 are a socketpair whose
 *       other end is served by a feeder thread.  The feeder reads one request
 *       sshfs sends, then answers it with the next packet of FILE.  A packet
 *       in FILE is `u32 BE length` + that many bytes (type, body); the length
 *       word is passed through as written, so malformed lengths reach
 *       sftp_read.  The reply's request id (body bytes 1..4) is set to the id
 *       of the request being answered, so the fuzzer does not need to guess
 *       sshfs's request counter.  The answer to INIT is everything up to the
 *       end of the first VERSION packet, as sshfs skips bytes before it.
 *       At the end of FILE the feeder closes its end: sshfs sees the server
 *       disconnect and every later operation fails.
 *
 *   idmap FILE [sshfs args...]
 *       FILE is a uid/gid map file (`-o idmap=file,uidfile=,gidfile=`).
 *       sshfs refuses a map file that is not owned by the caller or that is
 *       group/other-writable, so FILE is copied into a private 0600 temp file
 *       first.  The SFTP stream is empty.
 *
 *   cli   FILE
 *       FILE is sshfs's command line: arguments separated by NUL or newline.
 *       fuse_mount fails, so sshfs exits before it connects anywhere (it
 *       never runs ssh or the given ssh_command).
 *
 * The operation results are logged to stderr (stdout is the SFTP channel);
 * mayhem/test.sh checks them.
 */
#define FUSE_USE_VERSION 31
#include <errno.h>
#include <fcntl.h>
#include <fuse.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

int sshfs_main(int argc, char *argv[]);
int main(int argc, char *argv[]);

/* fuse.h maps fuse_new() and fuse_loop_mt() to versioned symbols */
struct fuse *__real__fuse_new_31(struct fuse_args *args,
				 const struct fuse_operations *op,
				 size_t op_size, struct libfuse_version *version,
				 void *private_data);

static const struct fuse_operations *ops;
static int mount_fails;

static unsigned char *input;
static size_t input_len;

/* ---------- fake kernel side of FUSE ---------- */

struct fuse *__wrap__fuse_new_31(struct fuse_args *args,
				 const struct fuse_operations *op,
				 size_t op_size, struct libfuse_version *version,
				 void *private_data);
struct fuse *__wrap__fuse_new_31(struct fuse_args *args,
				 const struct fuse_operations *op,
				 size_t op_size, struct libfuse_version *version,
				 void *private_data)
{
	ops = op;
	return __real__fuse_new_31(args, op, op_size, version, private_data);
}

int __wrap_fuse_mount(struct fuse *f, const char *mountpoint);
int __wrap_fuse_mount(struct fuse *f, const char *mountpoint)
{
	(void) f;
	(void) mountpoint;
	return mount_fails ? -1 : 0;
}

void __wrap_fuse_unmount(struct fuse *f);
void __wrap_fuse_unmount(struct fuse *f)
{
	(void) f;
}

static int fill(void *buf, const char *name, const struct stat *st,
		off_t off, enum fuse_fill_dir_flags flags)
{
	(void) buf;
	(void) off;
	(void) flags;
	fprintf(stderr, "readdir entry: %s mode=%o\n", name,
		st ? (unsigned) st->st_mode : 0u);
	return 0;
}

static void log_stat(const char *op, const char *path, int res,
		     const struct stat *st)
{
	if (res == 0)
		fprintf(stderr, "%s %s = 0 mode=%o size=%lld uid=%u gid=%u\n",
			op, path, (unsigned) st->st_mode,
			(long long) st->st_size, (unsigned) st->st_uid,
			(unsigned) st->st_gid);
	else
		fprintf(stderr, "%s %s = %d\n", op, path, res);
}

static void run_script(void)
{
	struct fuse_conn_info conn;
	struct fuse_config cfg;
	struct fuse_file_info fi, c;
	struct stat st;
	struct statvfs sv;
	struct timespec tv[2] = { { 1, 0 }, { 2, 0 } };
	char buf[8192];
	int res;

	memset(&conn, 0, sizeof(conn));
	memset(&cfg, 0, sizeof(cfg));
	if (ops->init)
		ops->init(&conn, &cfg);

	memset(&st, 0, sizeof(st));
	res = ops->getattr("/", &st, NULL);
	log_stat("getattr", "/", res, &st);

	memset(&fi, 0, sizeof(fi));
	res = ops->opendir("/", &fi);
	fprintf(stderr, "opendir / = %d\n", res);
	if (res == 0) {
		/* offset 0: the kernel only passes other offsets after a
		 * previous readdir returned them, which this never does */
		/* like libfuse, each call gets its own copy of the open's
		 * fuse_file_info (cache.c changes fh in the copy) */
		c = fi;
		res = ops->readdir("/", NULL, fill, 0, &c, 0);
		fprintf(stderr, "readdir / = %d\n", res);
		c = fi;
		ops->releasedir("/", &c);
	}

	memset(&st, 0, sizeof(st));
	res = ops->getattr("/file", &st, NULL);
	log_stat("getattr", "/file", res, &st);

	memset(buf, 0, sizeof(buf));
	res = ops->readlink("/link", buf, 256);
	fprintf(stderr, "readlink /link = %d %s\n", res, res == 0 ? buf : "");

	memset(&fi, 0, sizeof(fi));
	fi.flags = O_RDONLY;
	res = ops->open("/file", &fi);
	fprintf(stderr, "open /file = %d\n", res);
	if (res == 0) {
		res = (c = fi, ops->read("/file", buf, 4096, 0, &c));
		fprintf(stderr, "read /file = %d", res);
		if (res > 0)
			fprintf(stderr, " data=%.*s", res > 64 ? 64 : res, buf);
		fprintf(stderr, "\n");
		res = (c = fi, ops->read("/file", buf, 8192, 4096, &c));
		fprintf(stderr, "read2 /file = %d\n", res);
		memset(&st, 0, sizeof(st));
		res = (c = fi, ops->getattr("/file", &st, &c));
		log_stat("fgetattr", "/file", res, &st);
		(c = fi, ops->release("/file", &c));
	}

	memset(&sv, 0, sizeof(sv));
	res = ops->statfs("/", &sv);
	fprintf(stderr, "statfs / = %d bsize=%lu blocks=%llu\n", res,
		(unsigned long) sv.f_bsize, (unsigned long long) sv.f_blocks);

	memset(&fi, 0, sizeof(fi));
	fi.flags = O_WRONLY | O_CREAT | O_TRUNC;
	res = ops->create("/new", 0644, &fi);
	fprintf(stderr, "create /new = %d\n", res);
	if (res == 0) {
		res = (c = fi, ops->write("/new", "hello", 5, 0, &c));
		fprintf(stderr, "write /new = %d\n", res);
		res = (c = fi, ops->truncate("/new", 3, &c));
		fprintf(stderr, "ftruncate /new = %d\n", res);
		res = (c = fi, ops->flush("/new", &c));
		fprintf(stderr, "flush /new = %d\n", res);
		res = (c = fi, ops->fsync("/new", 0, &c));
		fprintf(stderr, "fsync /new = %d\n", res);
		(c = fi, ops->release("/new", &c));
	}

	fprintf(stderr, "mkdir /d = %d\n", ops->mkdir("/d", 0755));
	fprintf(stderr, "symlink = %d\n", ops->symlink("target", "/s"));
	fprintf(stderr, "link = %d\n", ops->link("/file", "/h"));
	fprintf(stderr, "rename = %d\n", ops->rename("/new", "/new2", 0));
	fprintf(stderr, "chmod = %d\n", ops->chmod("/new2", 0600, NULL));
	fprintf(stderr, "chown = %d\n", ops->chown("/new2", 0, 0, NULL));
	fprintf(stderr, "truncate = %d\n", ops->truncate("/new2", 0, NULL));
	fprintf(stderr, "utimens = %d\n", ops->utimens("/new2", tv, NULL));
	fprintf(stderr, "access = %d\n", ops->access("/new2", R_OK));
	fprintf(stderr, "unlink = %d\n", ops->unlink("/new2"));
	fprintf(stderr, "rmdir = %d\n", ops->rmdir("/d"));
	fprintf(stderr, "mknod = %d\n", ops->mknod("/n", S_IFREG | 0644, 0));
}

int __wrap_fuse_loop(struct fuse *f);
int __wrap_fuse_loop(struct fuse *f)
{
	(void) f;
	run_script();
	return 0;
}

int __wrap_fuse_loop_mt_31(struct fuse *f, int clone_fd);
int __wrap_fuse_loop_mt_31(struct fuse *f, int clone_fd)
{
	(void) f;
	(void) clone_fd;
	run_script();
	return 0;
}

/* ---------- fake SFTP server ---------- */

static int read_full(int fd, unsigned char *p, size_t n)
{
	while (n) {
		ssize_t r = read(fd, p, n);
		if (r <= 0)
			return -1;
		p += r;
		n -= (size_t) r;
	}
	return 0;
}

static void write_full(int fd, const unsigned char *p, size_t n)
{
	while (n) {
		ssize_t r = send(fd, p, n, MSG_NOSIGNAL);
		if (r <= 0)
			return;
		p += r;
		n -= (size_t) r;
	}
}

static uint32_t get_be32(const unsigned char *p)
{
	return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) |
	       ((uint32_t) p[2] << 8) | p[3];
}

#define SSH_FXP_INIT 1
#define SSH_FXP_VERSION 2
#define SSHFS_MAX_REPLY_LEN (1 << 17)	/* MAX_REPLY_LEN in sshfs.c */

static void *feeder(void *arg)
{
	int fd = *(int *) arg;
	size_t pos = 0;
	unsigned char hdr[4];
	unsigned char *req = NULL;

	for (;;) {
		uint32_t rlen, plen;
		size_t avail;
		unsigned char *pkt;

		/* one request from sshfs */
		if (read_full(fd, hdr, 4) == -1)
			break;
		rlen = get_be32(hdr);
		free(req);
		req = malloc(rlen ? rlen : 1);
		if (!req || read_full(fd, req, rlen) == -1)
			break;

		/* the next reply packet from the input */
		if (input_len - pos < 4)
			break;
		if (rlen >= 1 && req[0] == SSH_FXP_INIT) {
			/*
			 * sshfs skips any bytes before the VERSION reply
			 * (sftp_find_init_reply), reading them without sending
			 * anything.  Send everything up to the end of the first
			 * packet it would accept: length 5..MAX_REPLY_LEN, type
			 * VERSION.
			 */
			size_t k, end = input_len;
			int found = 0;

			for (k = pos; k + 9 <= input_len; k++) {
				uint32_t l = get_be32(input + k);

				if (l >= 5 && l <= SSHFS_MAX_REPLY_LEN &&
				    input[k + 4] == SSH_FXP_VERSION) {
					found = 1;
					if (k + 4 + l < input_len)
						end = k + 4 + l;
					break;
				}
			}
			write_full(fd, input + pos, end - pos);
			pos = end;
			if (!found || input_len - pos < 4)
				break;
			continue;
		}
		plen = get_be32(input + pos);
		avail = input_len - pos - 4;
		/* a zero length still has its type byte read by sshfs */
		if ((plen ? plen : 1) < avail)
			avail = plen ? plen : 1;
		pkt = malloc(4 + avail);
		if (!pkt)
			break;
		memcpy(pkt, input + pos, 4 + avail);
		pos += 4 + avail;
		if (rlen >= 5 && req[0] != SSH_FXP_INIT && avail >= 5)
			memcpy(pkt + 5, req + 1, 4);
		write_full(fd, pkt, 4 + avail);
		free(pkt);
		/*
		 * sshfs reads 5 bytes (length + type) before it checks the
		 * length, and drops the connection on a length outside
		 * 1..MAX_REPLY_LEN (sshfs.c); a packet cut short by the end of
		 * the input will never be completed.  In all three cases the
		 * server hangs up here instead of waiting for a request that
		 * cannot come.
		 */
		if (plen < 1 || plen > SSHFS_MAX_REPLY_LEN || avail < (plen ? plen : 1) ||
		    input_len - pos < 4)
			break;
	}
	free(req);
	/* end of input: the server hangs up */
	shutdown(fd, SHUT_WR);
	return NULL;
}

static int load_file(const char *path)
{
	FILE *f = fopen(path, "rb");
	long n;

	if (!f)
		return -1;
	if (fseek(f, 0, SEEK_END) || (n = ftell(f)) < 0 ||
	    fseek(f, 0, SEEK_SET)) {
		fclose(f);
		return -1;
	}
	input = malloc((size_t) n + 1);
	if (!input || fread(input, 1, (size_t) n, f) != (size_t) n) {
		fclose(f);
		return -1;
	}
	input[n] = 0;
	input_len = (size_t) n;
	fclose(f);
	return 0;
}

static char map_path[4096];

static void remove_map(void)
{
	unlink(map_path);
}

/*
 * When the server hangs up, sshfs's processing thread sends itself SIGTERM
 * (process_requests), which with the kernel FUSE loop only makes fuse_loop
 * return.  The fake loop already returns on its own, but the thread can race
 * main() past fuse_remove_signal_handlers(), and the default action would
 * report every disconnect as a SIGTERM death.  A handler installed first is
 * kept by fuse_set_signal_handlers() and left alone by its removal.
 */
static void on_sigterm(int sig)
{
	(void) sig;
}

static void usage(void)
{
	fprintf(stderr, "usage: sshfs-fuzz sftp|idmap|cli FILE [sshfs args...]\n");
	exit(2);
}

int main(int argc, char *argv[])
{
	static int sp[2];
	pthread_t th;
	char **av;
	int ac = 0, i;
	char mapopt[4200];

	if (argc < 3)
		usage();
	signal(SIGTERM, on_sigterm);
	if (load_file(argv[2]) == -1) {
		perror(argv[2]);
		return 2;
	}

	if (strcmp(argv[1], "cli") == 0) {
		size_t n = 1;
		char *p;

		for (i = 0; (size_t) i < input_len; i++)
			if (input[i] == '\n' || input[i] == '\0')
				n++;
		av = calloc(n + 2, sizeof(*av));
		av[ac++] = "sshfs";
		p = (char *) input;
		for (i = 0; (size_t) i <= input_len; i++) {
			if ((size_t) i == input_len || input[i] == '\n' ||
			    input[i] == '\0') {
				/* a final separator ends the last argument;
				 * it does not start an empty one */
				if ((size_t) i == input_len && i > 0 &&
				    input[i - 1] == '\0')
					break;
				input[i] = '\0';
				av[ac++] = p;
				p = (char *) input + i + 1;
			}
		}
		av[ac] = NULL;
		mount_fails = 1;
		close(STDIN_FILENO);
		open("/dev/null", O_RDONLY);
		return sshfs_main(ac, av);
	}

	av = calloc((size_t) argc + 16, sizeof(*av));
	av[ac++] = "sshfs";
	av[ac++] = "-o";
	av[ac++] = "passive";
	av[ac++] = "-f";
	av[ac++] = "-s";

	if (strcmp(argv[1], "idmap") == 0) {
		const char *tmp = getenv("TMPDIR");
		char path[4096];
		int fd;

		snprintf(path, sizeof(path), "%s/sshfs-idmap-XXXXXX",
			 tmp && *tmp ? tmp : "/tmp");
		fd = mkstemp(path);
		if (fd == -1) {
			perror("mkstemp");
			return 2;
		}
		if (write(fd, input, input_len) != (ssize_t) input_len) {
			perror("write");
			unlink(path);
			return 2;
		}
		close(fd);
		snprintf(mapopt, sizeof(mapopt),
			 "idmap=file,uidfile=%s,gidfile=%s,nomap=ignore",
			 path, path);
		av[ac++] = "-o";
		av[ac++] = mapopt;
		input_len = 0;
		/* sshfs may exit() anywhere, so the copy goes at exit */
		strcpy(map_path, path);
		atexit(remove_map);
	} else if (strcmp(argv[1], "sftp") != 0) {
		usage();
	}

	for (i = 3; i < argc; i++)
		av[ac++] = argv[i];
	av[ac++] = "fuzzhost:/";
	av[ac++] = ".";
	av[ac] = NULL;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == -1) {
		perror("socketpair");
		return 2;
	}
	dup2(sp[0], STDIN_FILENO);
	dup2(sp[0], STDOUT_FILENO);
	close(sp[0]);
	if (pthread_create(&th, NULL, feeder, &sp[1]) != 0)
		return 2;

	return sshfs_main(ac, av);
}
