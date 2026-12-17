/*
 * libmavis_external.c
 * (C)2001-2015 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 * 
 * $Id$
 */

#define MAVIS_name "external"

#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <dlfcn.h>
#include <sys/time.h>
#include <unistd.h>
#include <pwd.h>
#include <grp.h>

#include "misc/memops.h"
#include "debug.h"
#include "log.h"
#include "misc/strops.h"
#include "misc/crc32.h"
#include "misc/rb.h"
#include "misc/io.h"
#include "misc/io_sched.h"
#include "misc/io_child.h"
#include "misc/ostype.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

#define REAPMAX 30		/* terminated child history table size */
#define REAPINT 30		/* terminated child interval (seconds) */

#define MAVIS_CTX_PRIVATE			\
  struct io_context *io_context_local;		\
  struct io_context *io_context_parent;		\
  char *path;					\
  char **argv;					\
  int argc;					\
  int child_cur;				\
  int child_min;				\
  int child_max;				\
  int ncx;					\
  struct context **cx;				\
  struct context_stat *cx_stat;			\
  int usage;					\
  u_long counter;				\
  rb_tree_t *backlog_fifo;			\
  rb_tree_t *backlog_app_ctx;			\
  rb_tree_t *outgoing;				\
  rb_tree_t *junkcontexts;			\
  time_t lastdump;				\
  u_long backlog_cur;				\
  u_long backlog_max;				\
  u_long backlog_max_p;				\
  int envcount;					\
  char **env;					\
  struct mavis_setenv *setenv;			\
  uid_t uid;					\
  gid_t gid;					\
  char *home;					\
  int reapcur;					\
  time_t reaphist[REAPMAX];			\
  time_t startup_time;				\
  long backlog_timeout;			/* ms, 0: none */ \
  int in_answer;				\
  struct backlog_counters {			\
    mavis_ctx *mcx;				\
    u_long expired[2];			/* [0]: auth, [1]: info */ \
    u_long abandoned[2];			\
    u_long seq;				/* lines logged */ \
    int armed;					\
    int changed;				\
  } backlog_counters;

#include "mavis.h"

struct context {
    mavis_ctx *mcx;
    pid_t pid;
    char *b_in;
    char b_out[66536];
    char b_err[8192];
    size_t b_in_size;
    size_t b_in_len;
    size_t b_out_len;
    size_t b_err_len;
    int b_err_skip;
    size_t b_in_off;
    size_t b_out_off;
    int fd_in;
    int fd_out;
    int fd_err;
    u_int in_use:1;
    u_int canceled:1;
    av_ctx *ac;
    int index;
    int result;
    unsigned long long counter;
};
struct context_stat {
    unsigned long startup;
    unsigned long startup_p;
    unsigned long long counter;
    unsigned long long counter_p;
};

static int fork_child(mavis_ctx *, int);

struct query {
    mavis_ctx *mcx;
    av_ctx *ac;
    struct timeval when;
    u_long counter;
    u_int serial_crc;
    int result;
    int first;			// sent from an answer callback, with "backlog timeout": before the other requests
};

// the order of arrival; not the time of arrival, which a step of the clock can turn back
static int compare_fifo(const void *v1, const void *v2)
{
    if (((struct query *) v1)->first != ((struct query *) v2)->first)
	return ((struct query *) v1)->first ? -1 : +1;
    if (((struct query *) v1)->counter < ((struct query *) v2)->counter)
	return -1;
    if (((struct query *) v1)->counter > ((struct query *) v2)->counter)
	return +1;
    if (((struct query *) v1)->serial_crc < ((struct query *) v2)->serial_crc)
	return -1;
    if (((struct query *) v1)->serial_crc > ((struct query *) v2)->serial_crc)
	return +1;
    if (((struct query *) v1)->ac->app_ctx < ((struct query *) v2)->ac->app_ctx)
	return -1;
    if (((struct query *) v1)->ac->app_ctx > ((struct query *) v2)->ac->app_ctx)
	return +1;
    return 0;
}

static int compare_app_ctx(const void *v1, const void *v2)
{
    if (((struct query *) v1)->ac->app_ctx < ((struct query *) v2)->ac->app_ctx)
	return -1;
    if (((struct query *) v1)->ac->app_ctx > ((struct query *) v2)->ac->app_ctx)
	return +1;
    return 0;
}

static int compare_ctx(const void *v1, const void *v2)
{
    if (v1 < v2)
	return -1;
    if (v1 > v2)
	return +1;
    return 0;
}

static void free_payload(void *p)
{
    av_free(((struct query *) p)->ac);
    free(p);
}

static void free_context(void *c)
{
    struct context *ctx = (struct context *) c;

    if (ctx->fd_err > -1)
	io_close(ctx->mcx->io, ctx->fd_err);
    if (ctx->fd_in > -1)
	io_close(ctx->mcx->io, ctx->fd_in);
    if (ctx->fd_out > -1)
	io_close(ctx->mcx->io, ctx->fd_out);
    free(ctx->b_in);
    free(ctx);
}

static void write_to_child(struct context *, int);

// "backlog timeout = Seconds": up to 3 decimals (4, 1.5, 0.25); 0 is no limit
static long parse_backlog_timeout(struct sym *sym)
{
    const char *s = sym->buf;
    long ms = 0;
    int digits = 0;

    for (; isdigit((int) *s) && digits < 6; s++, digits++)
	ms = ms * 10 + (*s - '0');
    ms *= 1000;
    if (digits && *s == '.') {
	long scale = 100;
	int decimals = 0;
	for (s++; isdigit((int) *s) && decimals < 3; s++, decimals++, scale /= 10)
	    ms += (*s - '0') * scale;
	if (!decimals)
	    digits = 0;
    }
    if (!digits || *s)
	parse_error(sym, "Expected seconds from 0 to 999999.999, but got \"%s\"", sym->buf);
    sym_get(sym);
    return ms;
}

// the request waited longer than "backlog timeout"; when the clock went back, it waited 0 ms
static int backlog_expired(mavis_ctx *mcx, struct query *qp)
{
    if (!mcx->backlog_timeout)
	return 0;
    long long age = (long long) (io_now.tv_sec - qp->when.tv_sec) * 1000 + (io_now.tv_usec - qp->when.tv_usec) / 1000;
    return age > mcx->backlog_timeout;
}

// 0: auth (every request but TACTYPE INFO), 1: info
static int backlog_type(av_ctx *ac)
{
    char *t = av_get(ac, AV_A_TACTYPE);
    return (t && !strcmp(t, AV_V_TACTYPE_INFO)) ? 1 : 0;
}

// the totals since the module started; seq numbers the lines, so a reader can tell a new process from a known one
static void backlog_log(mavis_ctx *mcx)
{
    struct backlog_counters *b = &mcx->backlog_counters;
    b->seq++;
    b->changed = 0;
    logmsg("MAVIS external backlog: seq=%lu expired auth=%lu info=%lu; abandoned auth=%lu info=%lu; module=%.64s",
	   b->seq, b->expired[0], b->expired[1], b->abandoned[0], b->abandoned[1],
	   mcx->identity_source_name ? mcx->identity_source_name : mcx->identifier);
}

// keyed on the counters, not on mcx: answer_outgoing() drops the timers of mcx
static void backlog_log_timer(struct backlog_counters *b, int cur __attribute__((unused)))
{
    io_sched_drop(b->mcx->io, b);
    b->armed = 0;
    if (b->changed)
	backlog_log(b->mcx);
}

// one line 10 s after the first change, then no more until the next change
static void backlog_count(mavis_ctx *mcx, u_long *counter)
{
    struct backlog_counters *b = &mcx->backlog_counters;
    (*counter)++;
    b->changed = 1;
    if (!b->armed && mcx->io_context_parent) {
	b->armed = 1;
	b->mcx = mcx;
	io_sched_add(mcx->io, b, (void *) backlog_log_timer, 10, 0);
    }
}

#define HAVE_mavis_init_in
static int mavis_init_in(mavis_ctx *mcx)
{
    DebugIn(DEBUG_MAVIS);

    mcx->lastdump = mcx->startup_time = time(NULL);

    if (!mcx->path)
	logmsg("Warning: %s: module lacks path definition", MAVIS_name);
    else if (!mcx->argv[0]) {
	mcx->argv[0] = Xstrdup(basename(mcx->path));
	mcx->argv[1] = NULL;
    }

    mavis_setenv_init(&mcx->env, mcx->setenv, mcx->envcount);

    if (mcx->child_min > mcx->child_max)
	mcx->child_min = mcx->child_max;

    if (!mcx->io_context_parent)
	mcx->io_context_local = mcx->io = io_init();
    mcx->cx = Xcalloc(mcx->child_max, sizeof(struct context *));
    mcx->cx_stat = Xcalloc(mcx->child_max, sizeof(struct context_stat));
    for (int i = 0; i < mcx->child_min; i++)
	fork_child(mcx, i);

    mcx->backlog_app_ctx = RB_tree_new(compare_app_ctx, NULL);
    mcx->backlog_fifo = RB_tree_new(compare_fifo, free_payload);
    mcx->outgoing = RB_tree_new(compare_app_ctx, free_payload);
    mcx->junkcontexts = RB_tree_new(compare_ctx, free_context);

    DebugOut(DEBUG_MAVIS);
    return MAVIS_INIT_OK;
}

/*
exec = path argv0 argv1 argv2...
setenv a = b
childs min = n
childs max = n
home = dir
user-id = uid
group-id = gid
*/
#define HAVE_mavis_parse_in
static int mavis_parse_in(mavis_ctx *mcx, struct sym *sym)
{
    struct stat st;

    while (1) {
	switch (sym->code) {
	case S_script:
	    mavis_script_parse(mcx, NULL, sym);
	    continue;
	case S_userid:
	    parse_userid(sym, &mcx->uid, &mcx->gid);
	    continue;
	case S_groupid:
	    parse_groupid(sym, &mcx->gid);
	    continue;
	case S_home:
	    sym_get(sym);
	    parse(sym, S_equal);
	    strset(&mcx->home, sym->buf);
	    sym_get(sym);
	    continue;
	case S_childs:
	    sym_get(sym);
	    switch (sym->code) {
	    case S_min:
		sym_get(sym);
		parse(sym, S_equal);
		mcx->child_min = parse_int(sym);
		continue;
	    case S_max:
		sym_get(sym);
		parse(sym, S_equal);
		mcx->child_max = parse_int(sym);
		continue;
	    default:
		parse_error_expect(sym, S_min, S_max, S_unknown);
	    }
	case S_setenv:
	    mavis_setenv_parse(sym, &mcx->setenv, &mcx->envcount);
	    continue;
	case S_backlog:
	    sym_get(sym);
	    parse(sym, S_timeout);
	    parse(sym, S_equal);
	    mcx->backlog_timeout = parse_backlog_timeout(sym);
	    continue;
	case S_exec:{
		char buf[MAX_INPUT_LINE_LEN];
		sym_get(sym);
		parse(sym, S_equal);
		mcx->argv = calloc(1, sizeof(char *));
		ostypef(sym->buf, buf, sizeof(buf));
#define S "$CONFDIR/"
		if (!strncmp(buf, S, sizeof(S) - 1)) {
		    char *slash = buf + sizeof(S) - 2;
		    size_t confdir_len = strlen(common_data.confdir);
		    size_t slash_len = strlen(slash);
		    size_t total_len = confdir_len + slash_len + 1;
		    if (sizeof(buf) < total_len)
			parse_error(sym, "Path too long.");
		    char buf_tmp[total_len];
		    memcpy(buf_tmp, common_data.confdir, confdir_len);
		    memcpy(buf_tmp + confdir_len, slash, slash_len);
		    buf_tmp[confdir_len + slash_len] = 0;
		    memcpy(buf, buf_tmp, total_len);
		}
#undef S
		if (stat(buf, &st))
		    parse_error(sym, "%s: %s", buf, strerror(errno));
		strset(&mcx->path, buf);
		sym_get(sym);
		while (sym->code == S_string) {
		    mcx->argv = realloc(mcx->argv, (mcx->argc + 2) * sizeof(char *));
		    mcx->argv[mcx->argc] = strdup(sym->buf);
		    mcx->argc++;
		    mcx->argv[mcx->argc] = NULL;
		    sym_get(sym);
		}
		if (!mcx->argv[0]) {
		    mcx->argv = realloc(mcx->argv, 2 * sizeof(char *));
		    mcx->argv[0] = strdup(mcx->path);
		    mcx->argv[1] = NULL;
		}
		continue;
	    }
	case S_eof:
	case S_closebra:
	    if (!mcx->argv)
		parse_error(sym, "Missing \"exec\" declaration.");
	    return MAVIS_CONF_OK;
	case S_action:
	    mavis_module_parse_action(mcx, sym);
	    continue;
	default:
	    parse_error_expect(sym, S_script, S_userid, S_groupid, S_home, S_childs, S_setenv, S_backlog, S_exec, S_action, S_closebra, S_unknown);
	}
    }
}

static void drain_stderr(struct context *);

#define HAVE_mavis_drop_in
static void mavis_drop_in(mavis_ctx *mcx)
{
    if (mcx->backlog_counters.armed)
	io_sched_drop(mcx->io, &mcx->backlog_counters);
    if (mcx->backlog_counters.changed)
	backlog_log(mcx);

    // no event loop reads the stderr pipes any more: log what is in them (an exec error) while argv[0] is set
    for (int i = 0; i < mcx->child_max; i++)
	if (mcx->cx[i])
	    drain_stderr(mcx->cx[i]);
    for (rb_node_t * rbn; (rbn = RB_first(mcx->junkcontexts));) {
	struct context *ctx = RB_payload(rbn, struct context *);
	RB_delete_but_keep_data(mcx->junkcontexts, rbn);
	drain_stderr(ctx);
	free_context(ctx);
    }

    free(mcx->path);

    for (int i = 0; mcx->argv[i]; i++)
	Xfree(&mcx->argv[i]);

    for (int i = 0; i < mcx->child_max; i++)
	if (mcx->cx[i]) {
	    if (mcx->cx[i]->fd_in > -1)
		io_close(mcx->io, mcx->cx[i]->fd_in);
	    if (mcx->cx[i]->fd_out > -1)
		io_close(mcx->io, mcx->cx[i]->fd_out);
	    if (mcx->cx[i]->fd_err > -1)
		io_close(mcx->io, mcx->cx[i]->fd_err);
	    if (mcx->cx[i]) {
		kill(mcx->cx[i]->pid, SIGTERM);
	    }

	    av_free(mcx->cx[i]->ac);

	    free(mcx->cx[i]->b_in);
	    free(mcx->cx[i]);
	}

    RB_tree_delete(mcx->junkcontexts);

    RB_tree_delete(mcx->backlog_app_ctx);
    RB_tree_delete(mcx->backlog_fifo);
    io_sched_drop(mcx->io, mcx);
    RB_tree_delete(mcx->outgoing);

    if (mcx->env) {
	for (int i = 0; i < mcx->envcount; i++)
	    free(mcx->env[i]);
	free(mcx->env);
    }
    mavis_setenv_free(mcx->setenv, mcx->envcount);

    free(mcx->cx);
    free(mcx->cx_stat);

    io_destroy(mcx->io_context_local, NULL);
}

static void child_closed_stderr(struct context *ctx, int cur __attribute__((unused)))
{
    if (ctx->b_err_len) {
	logmsg("%s: %lu: %s", ctx->mcx->argv[0], (u_long) ctx->pid, ctx->b_err);
	ctx->b_err_len = 0;
    }
    ctx->b_err_skip = 0;
    if (ctx->fd_err > -1)
	io_close(ctx->mcx->io, ctx->fd_err);
    ctx->fd_err = -1;
    RB_search_and_delete(ctx->mcx->junkcontexts, ctx);
}

static void write_to_child(struct context *, int);
static int start_query(struct context *);
static int mavis_send_in(mavis_ctx *, av_ctx **);

static void answer_outgoing(mavis_ctx *mcx, int cur __attribute__((unused)))
{
    rb_node_t *r;

    io_sched_drop(mcx->io, mcx);
    int in_answer = mcx->in_answer;
    mcx->in_answer = 1;
    while ((r = RB_first(mcx->outgoing))) {
	struct query *q = RB_payload(r, struct query *);
	((void (*)(void *)) q->ac->app_cb) (q->ac->app_ctx);
    }
    mcx->in_answer = in_answer;
}

// no child takes the request: a backend error, sent from the event loop as child_died() can run in mavis_send_in()
static void answer_error(mavis_ctx *mcx, struct query *q)
{
    q->result = MAVIS_FINAL;
    av_set(q->ac, AV_A_RESULT, AV_V_RESULT_ERROR);
    RB_insert(mcx->outgoing, q);
    if (mcx->io_context_parent) {
	io_sched_drop(mcx->io, mcx);
	io_sched_add(mcx->io, mcx, (void *) answer_outgoing, 0, 0);
    }
}

static void child_died(struct context *ctx, int cur __attribute__((unused)))
{
    if (ctx->fd_in > -1) {
	io_close(ctx->mcx->io, ctx->fd_in);
	ctx->fd_in = -1;
    }
    if (ctx->fd_out > -1) {
	io_close(ctx->mcx->io, ctx->fd_out);
	ctx->fd_out = -1;
    }

    int i = ctx->index;
    if (ctx->ac || !ctx->mcx->cx[i]->counter) {	// might be called multiple times else
	DebugIn(DEBUG_PROC);

	if (ctx->mcx->cx[i]->counter < 2) {
	    logmsg("%s: %lu: terminated before finishing first request", ctx->mcx->argv[0], (u_long) ctx->pid);
	    ctx->mcx->reaphist[ctx->mcx->reapcur] = io_now.tv_sec + REAPINT;
	    ctx->mcx->reapcur++;
	    ctx->mcx->reapcur %= REAPMAX;
	} else {
	    logmsg("%s: %lu: terminated after processing %llu requests", ctx->mcx->argv[0], (u_long) ctx->pid, ctx->mcx->cx[i]->counter);
	    ctx->mcx->cx[i]->counter = 2;
	}

	ctx->mcx->cx[i]->counter = 0;

	io_child_set(ctx->pid, NULL, NULL);

	ctx->index = -1;

	if (ctx->fd_err > -1)
	    RB_insert(ctx->mcx->junkcontexts, ctx);

#ifdef DEBUG_RB
	fprintf(stderr, "EXT insert junkcontexts %p\n", ctx);
#endif

	ctx->mcx->cx[i] = NULL;
	ctx->mcx->child_cur--;

	fork_child(ctx->mcx, i);

	if (ctx->mcx->cx[i]) {
	    ctx->mcx->cx[i]->ac = ctx->ac;
	    ctx->mcx->cx[i]->canceled = ctx->canceled;
	    ctx->ac = NULL;

	    ctx->mcx->cx_stat[i].counter++;
	    ctx->mcx->cx_stat[i].counter_p++;
	    start_query(ctx->mcx->cx[i]);
	} else if (ctx->ac) {
	    mavis_ctx *mcx = ctx->mcx;
	    mcx->usage--;
	    if (ctx->canceled)
		av_free(ctx->ac);
	    else {
		struct query *q = Xcalloc(1, sizeof(struct query));
		q->ac = ctx->ac;
		answer_error(mcx, q);
	    }
	    ctx->ac = NULL;
	    // no child works on a request, so no answer takes the next request from the backlog
	    while (!mcx->usage && !RB_empty(mcx->backlog_fifo)) {
		rb_node_t *rbn = RB_first(mcx->backlog_fifo);
		struct query *q = RB_payload(rbn, struct query *);
		RB_search_and_delete(mcx->backlog_app_ctx, q);
		RB_delete_but_keep_data(mcx->backlog_fifo, rbn);
		mcx->backlog_cur--;
		answer_error(mcx, q);
	    }
	}

	if (ctx->fd_err < 0) {
	    free(ctx->b_in);
	    free(ctx);
	}

	DebugOut(DEBUG_PROC);
    }
}

static void read_from_child(struct context *ctx, int cur)
{
    ssize_t len;
    DebugIn(DEBUG_MAVIS);

    // an answer can be larger than 64 KB (a user in many groups): grow the buffer, never read 0 bytes
    if (ctx->b_in_size - ctx->b_in_len < 2) {
	ctx->b_in_size = ctx->b_in_size ? 2 * ctx->b_in_size : 65536;
	ctx->b_in = Xrealloc(ctx->b_in, ctx->b_in_size);
    }
    len = Read(ctx->fd_in, ctx->b_in + ctx->b_in_len, ctx->b_in_size - ctx->b_in_len - 1);

    if (len > 0) {
	char *t;
	int matchlevel = 0;

	Debug((DEBUG_PROC, "%s:%d %s\n", __FILE__, __LINE__, ctx->mcx->path));
	ctx->b_in_len += len;
	ctx->b_in[ctx->b_in_len] = 0;

	for (t = ctx->b_in + ctx->b_in_len - 1; t > ctx->b_in; t--)
	    switch (matchlevel) {
	    case 0:
		if (*t != '\n') {
		    DebugOut(DEBUG_MAVIS);
		    return;
		}
		matchlevel++;
		break;
	    case 1:
		if (!isdigit((int) *t)) {
		    DebugOut(DEBUG_MAVIS);
		    return;
		}
		matchlevel++;
		break;
	    case 2:
		if (!isdigit((int) *t) && *t != '-' && *t != '=') {
		    DebugOut(DEBUG_MAVIS);
		    return;
		}
		if (*t == '=') {
		    // "=" in the last attribute line: the trailer is still to come
		    if (t[-1] != '\n') {
			DebugOut(DEBUG_MAVIS);
			return;
		    }
		    matchlevel++;
		}
		break;
	    case 3:
		if (*t == '\n') {
		    struct query *q;
		    char *serial = av_get(ctx->ac, AV_A_SERIAL);
		    size_t serial_size = strlen(serial) + 1;
		    char serial_old[serial_size];

		    memcpy(serial_old, serial, serial_size);

		    io_clr_i(ctx->mcx->io, ctx->fd_in);

		    // Parse the answer into a fresh context instead of over
		    // ctx->ac. ctx->ac holds the request this child is working
		    // on; if the serial does not match it -- a child that
		    // answered an earlier request twice sends the stale answer
		    // here -- we must keep the request so child_died() can hand
		    // it to a new child, exactly as for a child that dies before
		    // answering. Clearing ctx->ac first (as before) lost the
		    // request and the client waited forever.
		    av_ctx *ans = av_new(ctx->ac->app_cb, ctx->ac->app_ctx);
		    *++t = 0;
		    // av_char_to_array() skips what is not a whole attribute line: such an answer is the request, refused
		    int bad = av_wire_to_array(ans, ctx->b_in, (size_t) (t - ctx->b_in));
		    int result = bad ? MAVIS_FINAL : atoi(++t);
		    // only the module sets MAVIS_EXPIRED: from a child it is an unknown code
		    if (result == MAVIS_EXPIRED)
			result = -1;
		    if (bad && av_get(ans, AV_A_SERIAL) && !strcmp(av_get(ans, AV_A_SERIAL), serial_old)) {
			logmsg("%s: %lu: malformed answer", ctx->mcx->argv[0], (u_long) ctx->pid);
			av_copy(ans, ctx->ac);
			av_list_set_malformed(ans, AV_A_MEMBEROF, ctx->mcx->identifier);
		    }

		    serial = av_get(ans, AV_A_SERIAL);

		    if (!serial || strcmp(serial, serial_old)) {
			if (serial)
			    logmsg("%s: %lu: out of sync: " "got %s, expected %s. Terminating.", ctx->mcx->argv[0], (u_long) ctx->pid, serial, serial_old);
			else
			    logmsg("%s: %lu: missing serial. Terminating.", ctx->mcx->argv[0], (u_long) ctx->pid);
			av_free(ans);
			kill(ctx->pid, SIGTERM);
			child_died(ctx, ctx->fd_in);
			DebugOut(DEBUG_MAVIS);
			return;
		    }

		    if (!bad && ctx->mcx->io_context_parent && !mavis_av_valid(ans)) {
			// mavis_send_answer() would refuse the answer: the request gets a backend error
			logmsg("%s: %lu: invalid answer", ctx->mcx->argv[0], (u_long) ctx->pid);
			av_copy(ans, ctx->ac);
			av_set(ans, AV_A_RESULT, AV_V_RESULT_ERROR);
			result = MAVIS_FINAL;
		    }

		    av_free(ctx->ac);
		    ctx->ac = ans;
		    ctx->in_use = 0;
		    ctx->mcx->usage--;
		    if (result == MAVIS_FINAL) {
			char *r = av_get(ctx->ac, AV_A_RESULT);
			if (r && (!strcmp(r, AV_V_RESULT_OK) || !strcmp(r, AV_V_RESULT_FAIL)))
			    av_set(ctx->ac, AV_A_IDENTITY_SOURCE, ctx->mcx->identity_source_name);
		    }

		    if (ctx->canceled) {
			// the application dropped the request: the answer goes to no one
			av_free(ctx->ac);
			ctx->canceled = 0;
		    } else {
			q = Xcalloc(1, sizeof(struct query));
			q->ac = ctx->ac;
			q->result = result;
			RB_insert(ctx->mcx->outgoing, q);
#ifdef DEBUG_RB
			fprintf(stderr, "EXT insert outgoing %p\n", q);
#endif
		    }
		    ctx->ac = NULL;

		    if (ctx->mcx->io_context_parent) {
			mavis_ctx *mcx = ctx->mcx;	// start_query() can free ctx
			// a request too long for the child gets its answer, and the child takes the next one
			while (!RB_empty(mcx->backlog_fifo)) {
			    rb_node_t *rbn = RB_first(mcx->backlog_fifo);
			    struct query *qp = RB_payload(rbn, struct query *);
			    Debug((DEBUG_PROC, "%s:%d\n", __FILE__, __LINE__));
			    RB_search_and_delete(mcx->backlog_app_ctx, qp);
			    RB_delete_but_keep_data(mcx->backlog_fifo, rbn);
#ifdef DEBUG_RB
			    fprintf(stderr, "EXT remove backlog_fifo %p\n", qp);
#endif
			    mcx->backlog_cur--;
			    // the client has likely given up: no child gets it, and the application sends no reply
			    if (backlog_expired(mcx, qp)) {
				backlog_count(mcx, &mcx->backlog_counters.expired[backlog_type(qp->ac)]);
				qp->result = MAVIS_EXPIRED;
				RB_insert(mcx->outgoing, qp);
				continue;
			    }
			    ctx->ac = qp->ac;
			    free(qp);
			    mcx->usage++;
			    mcx->cx_stat[ctx->index].counter++;
			    mcx->cx_stat[ctx->index].counter_p++;
			    if (!start_query(ctx))
				break;
			}

			answer_outgoing(mcx, -1);
		    }
		    DebugOut(DEBUG_MAVIS);
		    return;
		}
	    }
    } else			//if(errno != EAGAIN)
	child_died(ctx, cur);
    DebugOut(DEBUG_MAVIS);
}

static void write_to_child(struct context *ctx, int cur)
{
    ssize_t len;
    DebugIn(DEBUG_PROC);

    len = Write(ctx->fd_out, ctx->b_out + ctx->b_out_off, ctx->b_out_len - ctx->b_out_off);

    if (len > 0) {
	ctx->b_out_off += len;
	if (ctx->b_out_len == ctx->b_out_off) {
	    io_clr_o(ctx->mcx->io, ctx->fd_out);
	    io_set_i(ctx->mcx->io, ctx->fd_in);
	} else
	    io_set_o(ctx->mcx->io, ctx->fd_out);
    } else			//if(errno != EAGAIN)
	child_died(ctx, cur);

    DebugOut(DEBUG_PROC);
}

static void read_err_from_child(struct context *ctx, int cur __attribute__((unused)))
{
    ssize_t len;

    DebugIn(DEBUG_PROC);

    len = Read(ctx->fd_err, ctx->b_err + ctx->b_err_len, sizeof(ctx->b_err) - ctx->b_err_len - 1);

    Debug((DEBUG_PROC, " fd %d: read %d bytes (errno: %d, pid: %d\n", cur, (int) len, errno, (int) ctx->pid));

    Debug((DEBUG_ALL, ">>>%.*s<<<\n", (int) len, ctx->b_err + ctx->b_err_len));

    if (len > 0) {
	char *linestart = ctx->b_err;
	char *lineend;
	size_t off;

	ctx->b_err_len += len;
	ctx->b_err[ctx->b_err_len] = 0;

	// drop the rest of a line that was logged truncated
	if (ctx->b_err_skip) {
	    lineend = memchr(linestart, '\n', ctx->b_err_len);
	    ctx->b_err_skip = !lineend;
	    linestart = lineend ? lineend + 1 : linestart + ctx->b_err_len;
	}

	// memchr(): a NUL in a line does not hide the line end
	while ((lineend = memchr(linestart, '\n', ctx->b_err + ctx->b_err_len - linestart))) {
	    *lineend = 0;
	    logmsg("%s: %lu: %s", ctx->mcx->argv[0], (u_long) ctx->pid, linestart);
	    linestart = lineend + 1;
	}

	off = linestart - ctx->b_err;
	if (off)
	    memmove(ctx->b_err, linestart, ctx->b_err_len - off + 1);
	ctx->b_err_len -= off;

	// a full buffer without a line end: a read of 0 bytes would look like EOF
	if (ctx->b_err_len == sizeof(ctx->b_err) - 1) {
	    logmsg("%s: %lu: [truncated] %s", ctx->mcx->argv[0], (u_long) ctx->pid, ctx->b_err);
	    ctx->b_err_len = 0;
	    ctx->b_err_skip = 1;
	}
    } else			//if (errno != EAGAIN)
	child_closed_stderr(ctx, cur);

    DebugOut(DEBUG_PROC);
}

// Logs the stderr bytes of a child that are in the pipe; fd_err is non-blocking. ctx must not be in junkcontexts.
static void drain_stderr(struct context *ctx)
{
    // 256 reads cover 1 MiB, the default largest pipe of an unprivileged process (Linux)
    for (int i = 0; i < 256 && ctx->fd_err > -1; i++)
	read_err_from_child(ctx, ctx->fd_err);
    if (ctx->fd_err > -1)
	child_closed_stderr(ctx, -1);
}

static int fork_child(mavis_ctx *mcx, int i)
{
    int fi[2], fo[2], fe[2];
    pid_t childpid;

    if (mcx->reaphist[mcx->reapcur] >= io_now.tv_sec) {
	logmsg("%s: %s respawning too fast; throttling for %ld seconds.", MAVIS_name, mcx->path, (u_long) (mcx->reaphist[mcx->reapcur] - io_now.tv_sec));
	return -1;
    }

    Debug((DEBUG_PROC, "forking child number %d\n", i));

    signal(SIGPIPE, SIG_IGN);

    if (pipe(fi) < 0) {
	logerr("pipe (%s:%d)", __FILE__, __LINE__);
	return -1;
    }
    if (pipe(fo) < 0) {
	logerr("pipe (%s:%d)", __FILE__, __LINE__);
	close(fi[0]);
	close(fi[1]);
	return -1;
    }
    if (pipe(fe) < 0) {
	logerr("pipe (%s:%d)", __FILE__, __LINE__);
	close(fi[0]);
	close(fi[1]);
	close(fo[0]);
	close(fo[1]);
	return -1;
    }
#ifdef DEBUG
    fflush(stderr);
#endif

    switch ((childpid = io_child_fork(NULL, NULL))) {
    case 0:
	signal(SIGCHLD, SIG_DFL);
	close(fi[1]);
	close(fo[0]);
	close(fe[0]);
	dup2(fi[0], 0);
	dup2(fo[1], 1);
	dup2(fe[1], 2);
	// the back-end gets only 0, 1 and 2, also fds without close-on-exec that the worker inherited
	io_child_closefrom(3);
	if (mcx->home && chdir(mcx->home)) {
	    dprintf(2, "chdir (%s): %s\n", mcx->home, strerror(errno));
	    //FIXME
	}
	if (mcx->gid)
	    UNUSED_RESULT(setgid(mcx->gid));
	if (mcx->uid)
	    UNUSED_RESULT(setuid(mcx->uid));

	if (mcx->env)
	    execve(mcx->path, mcx->argv, mcx->env);
	else
	    execv(mcx->path, mcx->argv);

	// the worker logs each stderr line of the child; syslog() of the worker is not safe here
	dprintf(2, "exec (%s): %s\n", mcx->path, strerror(errno));
	exit(0);
    case -1:
	logerr("fork (%s:%d)", __FILE__, __LINE__);
	close(fi[0]);
	close(fo[0]);
	close(fe[0]);
	close(fi[1]);
	close(fo[1]);
	close(fe[1]);
	return -1;
    }
    signal(SIGCHLD, SIG_IGN);

    close(fi[0]);
    close(fo[1]);
    close(fe[1]);

#ifdef SO_NOSIGPIPE
    {
	int one = 1;
	setsockopt(fi[1], SOL_SOCKET, SO_NOSIGPIPE, (const char *) &one, sizeof(one));
	setsockopt(fo[0], SOL_SOCKET, SO_NOSIGPIPE, (const char *) &one, sizeof(one));
	setsockopt(fe[0], SOL_SOCKET, SO_NOSIGPIPE, (const char *) &one, sizeof(one));
    }
#endif

    fcntl(fi[1], F_SETFD, FD_CLOEXEC);
    fcntl(fo[0], F_SETFD, FD_CLOEXEC);
    fcntl(fe[0], F_SETFD, FD_CLOEXEC);

    fcntl(fi[1], F_SETFL, O_NONBLOCK);
    fcntl(fo[0], F_SETFL, O_NONBLOCK);
    fcntl(fe[0], F_SETFL, O_NONBLOCK);

    mcx->cx[i] = Xcalloc(1, sizeof(struct context));
    mcx->cx[i]->mcx = mcx;
    mcx->cx[i]->index = i;
    mcx->cx[i]->pid = childpid;
    mcx->cx[i]->fd_out = fi[1];
    mcx->cx[i]->fd_in = fo[0];
    mcx->cx[i]->fd_err = fe[0];

    mcx->child_cur++;

    io_register(mcx->io, mcx->cx[i]->fd_out, mcx->cx[i]);
    io_set_cb_o(mcx->io, mcx->cx[i]->fd_out, (void *) write_to_child);
    io_clr_cb_i(mcx->io, mcx->cx[i]->fd_out);
    io_set_cb_h(mcx->io, mcx->cx[i]->fd_out, (void *) child_died);
    io_set_cb_e(mcx->io, mcx->cx[i]->fd_out, (void *) child_died);

    io_register(mcx->io, mcx->cx[i]->fd_in, mcx->cx[i]);
    io_clr_cb_o(mcx->io, mcx->cx[i]->fd_in);
    io_set_cb_i(mcx->io, mcx->cx[i]->fd_in, (void *) read_from_child);
    io_set_cb_h(mcx->io, mcx->cx[i]->fd_in, (void *) child_died);
    io_set_cb_e(mcx->io, mcx->cx[i]->fd_in, (void *) child_died);

    io_register(mcx->io, mcx->cx[i]->fd_err, mcx->cx[i]);
    io_clr_cb_o(mcx->io, mcx->cx[i]->fd_err);
    io_set_cb_i(mcx->io, mcx->cx[i]->fd_err, (void *) read_err_from_child);
    io_set_cb_h(mcx->io, mcx->cx[i]->fd_err, (void *) child_closed_stderr);
    io_set_cb_e(mcx->io, mcx->cx[i]->fd_err, (void *) child_closed_stderr);
    io_set_i(mcx->io, mcx->cx[i]->fd_err);
    mcx->cx_stat[i].startup++;
    mcx->cx_stat[i].startup_p++;

    return 0;
}

// -1: the request is too long for the buffer; it got a backend error, and the child is free
static int start_query(struct context *ctx)
{
    if (ctx && ctx->ac) {
	Debug((DEBUG_PROC, "starting query on child %d (%s)\n", ctx->index, av_get(ctx->ac, AV_A_SERIAL)));

	ctx->b_in_len = ctx->b_in_off = ctx->b_out_len = ctx->b_out_off = 0;
	int l = av_array_to_char(ctx->ac, ctx->b_out, sizeof(ctx->b_out) - 3, NULL);
	if (l < 0) {
	    logmsg("%s: query too long", MAVIS_name);
	    struct query *q = Xcalloc(1, sizeof(struct query));
	    q->ac = ctx->ac;
	    ctx->ac = NULL;
	    ctx->mcx->usage--;
	    answer_error(ctx->mcx, q);
	    return -1;
	}
	// child_died() takes a child with a counter below 2 as one that exited at its first request
	ctx->counter++;
	ctx->in_use = 1;
	ctx->b_out[l++] = '=';
	ctx->b_out[l++] = '\n';
	ctx->b_out_len = l;
	write_to_child(ctx, ctx->fd_out);
    }
    return 0;
}

#define HAVE_mavis_send_in
static int mavis_send_in(mavis_ctx *mcx, av_ctx **ac)
{
    int i = -1;
    int res = MAVIS_DEFERRED;

    char *t = av_get(*ac, AV_A_TYPE);
    if (t && !strcasecmp(t, AV_V_TYPE_LOGSTATS)) {
	unsigned long long counter = 0;
	unsigned long long counter_p = 0;
	u_long startup = 0;
	u_long startup_p = 0;

	for (i = 0; i < mcx->child_max; i++)
	    if (mcx->cx[i]) {
		logmsg("STAT %s: %d: Q=%llu F=%lu q=%llu f=%lu",
		       MAVIS_name, i, mcx->cx_stat[i].counter, mcx->cx_stat[i].startup, mcx->cx_stat[i].counter_p, mcx->cx_stat[i].startup_p);

		counter += mcx->cx_stat[i].counter;
		counter_p += mcx->cx_stat[i].counter_p;
		startup += mcx->cx_stat[i].startup;
		startup_p += mcx->cx_stat[i].startup_p;
		mcx->cx_stat[i].counter_p = 0;
		mcx->cx_stat[i].startup_p = 0;
	    }

	logmsg
	    ("STAT %s: Q=%llu F=%lu B=%lu T=%d q=%llu f=%lu b=%lu t=%d",
	     MAVIS_name, counter, startup, mcx->backlog_max,
	     (int) (io_now.tv_sec - mcx->startup_time), counter_p, startup_p, mcx->backlog_max_p, (int) (io_now.tv_sec - mcx->lastdump));

	mcx->backlog_max_p = mcx->backlog_cur;
	mcx->lastdump = io_now.tv_sec;

	res = MAVIS_DOWN;
    } else if (mcx->usage == mcx->child_max) {
	struct query *q = Xcalloc(1, sizeof(struct query));
	char *serial = av_get(*ac, AV_A_SERIAL);
	q->mcx = mcx;
	q->ac = *ac;
	*ac = NULL;

	q->serial_crc = crc32_update(INITCRC32, (u_char *) serial, strlen(serial));
	q->when = io_now;
	q->counter = mcx->counter++;
	// the next lookup for a request that an answer just went to (PAP after the user profile): its client has waited
	// in the backlog once already, and another wait could exceed the timeout of the client. tac_plus-ng sends at most
	// one per answer.
	q->first = mcx->in_answer && mcx->backlog_timeout;

	RB_insert(mcx->backlog_fifo, q);
#ifdef DEBUG_RB
	fprintf(stderr, "EXT insert backlog_fifo %p\n", q);
#endif
	RB_insert(mcx->backlog_app_ctx, q);
#ifdef DEBUG_RB
	fprintf(stderr, "EXT insert backlog_app_ctx %p\n", q);
#endif

	mcx->backlog_cur++;
	if (mcx->backlog_cur > mcx->backlog_max)
	    mcx->backlog_max = mcx->backlog_cur;
	if (mcx->backlog_cur > mcx->backlog_max_p)
	    mcx->backlog_max_p = mcx->backlog_cur;
    } else {
	/* First, look for active childs that are idle */
	for (i = 0; i < mcx->child_max && (!mcx->cx[i] || mcx->cx[i]->in_use); i++);

	/* If none found: fork a new child process */
	if (i == mcx->child_max) {
	    for (i = 0; i < mcx->child_max && mcx->cx[i]; i++);
	    if (0 > fork_child(mcx, i)) {
		av_set(*ac, AV_A_RESULT, AV_V_RESULT_ERROR);
		return MAVIS_FINAL;
	    }
	}

	mcx->cx[i]->ac = *ac;
	*ac = NULL;

	mcx->usage++;
	mcx->cx_stat[i].counter++;
	mcx->cx_stat[i].counter_p++;
	start_query(mcx->cx[i]);

	if (!mcx->io_context_parent) {
	    rb_node_t *r;

	    while (mcx->cx[i] && mcx->cx[i]->in_use)
		io_poll(mcx->io, -1);

	    r = RB_first(mcx->outgoing);
	    if (r) {
		struct query *q = RB_payload(r, struct query *);
		*ac = q->ac;
		q->ac = NULL;
		res = q->result;
		RB_delete_but_keep_data(mcx->outgoing, r);
		free(q);
#ifdef DEBUG_RB
		fprintf(stderr, "EXT delete outgoing %p\n", r);
#endif
	    } else
		res = MAVIS_IGNORE;
	}
    }
    return res;
}

#define HAVE_mavis_cancel_in
static int mavis_cancel_in(mavis_ctx *mcx, void *app_ctx)
{
    struct query q;
    rb_node_t *r;
    int res = MAVIS_DOWN;
    int i;

    q.ac = av_new(NULL, app_ctx);

    if ((r = RB_search(mcx->backlog_app_ctx, &q))) {
	struct query *qp = RB_payload(r, struct query *);
	// a client that gave up while its request waited; the type before backlog_fifo frees the query
	if (mcx->backlog_timeout)
	    backlog_count(mcx, &mcx->backlog_counters.abandoned[backlog_type(qp->ac)]);
	mcx->backlog_cur--;
	RB_delete(mcx->backlog_app_ctx, r);
	// backlog_fifo frees the query, so it goes last
	RB_search_and_delete(mcx->backlog_fifo, qp);
    } else if ((r = RB_search(mcx->outgoing, &q))) {
	RB_delete(mcx->outgoing, r);
#ifdef DEBUG_RB
	fprintf(stderr, "EXT delete outgoing %p\n", r);
#endif
	res = MAVIS_FINAL;
    }

    for (i = 0; i < mcx->child_max; i++)
	// a child with the canceled flag works for an older session at the same address
	if (mcx->cx[i] && mcx->cx[i]->ac && !mcx->cx[i]->canceled && mcx->cx[i]->ac->app_ctx == app_ctx) {
	    mcx->cx[i]->canceled = 1;
	    break;
	}

    av_free(q.ac);
    return res;
}

#define HAVE_mavis_recv_in
#define MAVIS_ANSWERS_LATER	// mavis_glue.c: the answer comes through mavis_recv_in()
static int mavis_recv_in(mavis_ctx *mcx, av_ctx **ac, void *app_ctx)
{
    struct query q;
    rb_node_t *r;
    int res = MAVIS_DOWN;

    DebugIn(DEBUG_MAVIS);

    q.ac = av_new(NULL, app_ctx);
    r = RB_search(mcx->outgoing, &q);
    av_free(q.ac);

    if (r) {
	struct query *qp = RB_payload(r, struct query *);
	res = qp->result;
	mcx->last_result = res;
	*ac = qp->ac;
	av_set(*ac, AV_A_CURRENT_MODULE, mcx->identifier);
#ifdef DEBUG_RB
	fprintf(stderr, "EXT delete outgoing %p\n", r);
#endif
	RB_delete_but_keep_data(mcx->outgoing, r);
	free(qp);
	res = mavis_send_answer(mcx, ac);
	if (res == MAVIS_FINAL)
	    res = MAVIS_FINAL_DEFERRED;
    }

    DebugOut(DEBUG_MAVIS);
    return res;
}

#define HAVE_mavis_new
static void mavis_new(mavis_ctx *mcx)
{
    if (mcx->io)
	mcx->child_min = 4, mcx->child_max = 20;
    else
	mcx->child_min = 1, mcx->child_max = 1;
    mcx->io_context_parent = mcx->io;
}

#include "mavis_glue.c"
