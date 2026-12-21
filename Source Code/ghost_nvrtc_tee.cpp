// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

/* ============================================================================
   GHOST NVRTC TEE -- drop-in nvrtc64_112_0.dll (CUDA 11.2 NVRTC shim)

   Deployed next to Isaac Sim's nrend.dll. nrend LoadLibrary("nvrtc") resolves
   to us; we transparently forward every NVRTC call to the real NVIDIA compiler
   (deployment renames it to nvrtc64_112_0.real.dll in the same directory) and
   tee the interesting payloads to disk for reverse engineering:

       prog_0000_source.cu             full CUDA source handed to NVRTC
       prog_0000_headers.txt           header manifest (len, first/last 128)
       prog_0000_hdr_00_<name>.h.txt   full header bodies
       prog_0000_options.txt           compile options, one per line (append)
       prog_0000.ptx                   full PTX blob
       prog_0000_log.txt               NVRTC program log (if size > 1)
       capture_log.txt                 session log: timestamps, sizes, hashes

   Real-NVRTC resolution order (first hit wins, attempted once per process):
     1. env GHOST_NVRTC_REAL (full path)
     2. nvrtc64_112_0.real.dll next to THIS dll (LoadLibraryExW +
        LOAD_WITH_ALTERED_SEARCH_PATH so the real dll finds its own
        nvrtc-builtins64_*.dll sibling by itself -- we leave that alone)
     3. nvrtc64_112_0.dll via normal resolution -- skipped when it resolves
        back to ourselves.

   Build:
     cl /std:c++17 /O2 /LD /MT ghost_nvrtc_tee.cpp /Fe:nvrtc64_112_0.dll

   Env:
     GHOST_NVRTC_REAL         full path of the real NVRTC dll
     GHOST_NVRTC_CAPTURE_DIR  output dir (default %TEMP%\ghost_nvrtc_capture)
     GHOST_NVRTC_TEE_QUIET=1  suppress ALL file writes (pure forwarding)

   Error policy (behavioral honesty -- never fake success):
     real dll missing           -> return 6   (per spec)
     export missing in real dll -> return 12  (distinctive: real nvrtcResult
                                               stops at 11, so 12 never occurs
                                               in genuine NVRTC output)
   Dependencies: windows.h + ANSI CRT only. No ghost_tracer.h on purpose.
   NVRTC handles are opaque; we never dereference them, only store/compare.
   ============================================================================ */
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>

/* ---------------------------------------------------------------- constants */
#define GHOST_NVRTC_OK            0    /* NVRTC_SUCCESS                        */
#define GHOST_NVRTC_ERR_NODLL     6    /* per task spec                        */
#define GHOST_NVRTC_ERR_NOEXPORT  12   /* distinctive, beyond real enum range */

#define REAL_DLL_NAME_W   L"nvrtc64_112_0.dll"
#define REAL_RENAMED_W    L"nvrtc64_112_0.real.dll"
/* No hardcoded capture dir: GHOST_NVRTC_CAPTURE_DIR or %TEMP%\ghost_nvrtc_capture. */

#define MAX_PROGS         256
#define PATHBUF           2048                            /* char  paths      */
#define PATHBUF_W         1024                            /* wchar paths      */
#define SRC_CAP           ((size_t)64u*1024u*1024u)       /* capture caps     */
#define PTX_CAP           ((size_t)256u*1024u*1024u)
#define LOG_CAP           ((size_t)64u*1024u*1024u)
#define HDR_CAP           ((size_t)32u*1024u*1024u)
#define OPT_CAP           ((size_t)1u*1024u*1024u)
#define HDR_CNT_CAP       1024

/* ------------------------------------------------------------------ globals */
static HINSTANCE        g_self_inst = NULL;
static wchar_t          g_self_w[PATHBUF_W];        /* our own dll path       */
static CRITICAL_SECTION g_cs;                       /* one lock for all state */

static HMODULE          g_real      = NULL;         /* real NVRTC handle      */
static volatile int     g_load_done = 0;            /* published LAST (x64 TSO
                                                     * + MSVC volatile acquire/
                                                     * release make the double-
                                                     * checked fast path safe)  */

static char             g_capdir[PATHBUF];
static volatile int     g_cap_done  = 0;            /* published after init   */
static int              g_cap_ready = 0;            /* capture dir usable     */
static int              g_cap_quiet = 0;            /* TEE_QUIET=1            */
static FILE*            g_sess      = NULL;         /* capture_log.txt        */
static unsigned         g_serial    = 0;            /* prog index serial      */

typedef struct {
    void*    prog;                                  /* opaque handle key      */
    unsigned idx;
    size_t   ptx_size;                              /* last GetPTXSize value  */
    size_t   log_size;                              /* last GetLogSize value  */
} PROG_SLOT;
static PROG_SLOT g_progs[MAX_PROGS];

/* ------------------------------------------------- small wide-string helpers
   (in-house so includes stay exactly windows/stdio/stdint/stdarg/string)     */
static size_t wlen_(const wchar_t* s) { size_t n = 0; if (!s) return 0; while (s[n]) n++; return n; }

static void wcpy_(wchar_t* d, size_t dcap, const wchar_t* s) {
    size_t i = 0;
    if (!d || !dcap) return;
    d[0] = 0;
    if (!s) return;
    for (; i + 1 < dcap && s[i]; i++) d[i] = s[i];
    d[i] = 0;
}

static wchar_t wlo_(wchar_t c) { return (c >= L'A' && c <= L'Z') ? (wchar_t)(c + 32) : c; }

static int wcmpi_(const wchar_t* a, const wchar_t* b) {
    size_t i = 0;
    if (!a || !b) return (a == b) ? 0 : 1;
    while (a[i] && b[i]) {
        wchar_t x = wlo_(a[i]), y = wlo_(b[i]);
        if (x != y) return (int)x - (int)y;
        i++;
    }
    return (int)wlo_(a[i]) - (int)wlo_(b[i]);
}

/* narrow copy of a wide path for logging only ('?' for non-ascii) */
static void w2a_(const wchar_t* w, char* a, size_t acap) {
    size_t i = 0;
    if (!a || !acap) return;
    a[0] = 0;
    if (!w) return;
    for (; i + 1 < acap && w[i]; i++) a[i] = (w[i] < 128) ? (char)w[i] : '?';
    a[i] = 0;
}

/* --------------------------------------------------------------- safe reads
   Callers own these pointers; real NVRTC has already dereferenced them by the
   time we read, and every read is additionally SEH-guarded and bounded.      */
static size_t safe_strnlen_(const char* s, size_t cap) {
    size_t n = 0;
    if (!s) return 0;
    __try { while (n < cap && s[n]) n++; }
    __except (EXCEPTION_EXECUTE_HANDLER) { }
    return n;
}

static void safe_copy_(char* d, size_t dcap, const char* s, size_t max_src) {
    size_t i = 0;
    if (!d || !dcap) return;
    d[0] = 0;
    if (!s) return;
    if (max_src > dcap - 1) max_src = dcap - 1;
    __try { for (; i < max_src && s[i]; i++) d[i] = s[i]; }
    __except (EXCEPTION_EXECUTE_HANDLER) { /* keep partial prefix */ }
    d[i] = 0;
}

/* FNV-1a 64 over a buffer whose size real NVRTC already reported */
static uint64_t fnv1a64_(const void* p, size_t n) {
    const unsigned char* c = (const unsigned char*)p;
    uint64_t h = (uint64_t)14695981039346656037ull;
    size_t i;
    if (!p) return h;
    for (i = 0; i < n; i++) { h ^= c[i]; h *= (uint64_t)1099511628211ull; }
    return h;
}

/* ------------------------------------------------------------- session log
   Called with g_cs held. Formats are always literals; user data only ever
   appears as bounded %s arguments.                                           */
static void slog(const char* fmt, ...) {
    SYSTEMTIME st;
    va_list ap;
    if (g_cap_quiet || !g_cap_ready) return;
    if (!g_sess) {
        char p[PATHBUF];
        int r = _snprintf_s(p, sizeof(p), _TRUNCATE, "%s\\capture_log.txt", g_capdir);
        if (r < 0) return;
        g_sess = fopen(p, "ab");
        if (!g_sess) return;
    }
    GetLocalTime(&st);
    fprintf(g_sess, "[%02u:%02u:%02u.%03u] ", (unsigned)st.wHour, (unsigned)st.wMinute,
            (unsigned)st.wSecond, (unsigned)st.wMilliseconds);
    va_start(ap, fmt);
    vfprintf(g_sess, fmt, ap);
    va_end(ap);
    fputc('\n', g_sess);
    fflush(g_sess);
}

/* note-per-name registry: even under thread storms each missing export is
   logged exactly once. By the time this runs, ghost_sym -> real_dll ->
   ghost_cap_once has always executed, so the capture state is initialized. */
#define MAX_NOTED 64
static char g_noted[MAX_NOTED][64];
static int  g_noted_n = 0;

static void note_missing(const char* name) {
    int i, dup = 0;
    size_t k;
    if (!name) return;
    EnterCriticalSection(&g_cs);
    for (i = 0; i < g_noted_n; i++)
        if (strncmp(g_noted[i], name, 63) == 0) { dup = 1; break; }
    if (!dup) {
        if (g_noted_n < MAX_NOTED) {
            k = strlen(name);
            if (k > 63) k = 63;
            memcpy(g_noted[g_noted_n], name, k);
            g_noted[g_noted_n][k] = 0;
            g_noted_n++;
        }
        if (g_cap_done && !g_cap_quiet && g_cap_ready)
            slog("resolve: %s missing in real dll", name);
    }
    LeaveCriticalSection(&g_cs);
}

/* recursive CreateDirectory; every failure ignored by design */
static void mkdirs_(const char* path) {
    char tmp[PATHBUF];
    size_t n, i;
    if (!path) return;
    n = strlen(path);
    if (!n || n >= sizeof(tmp)) return;
    strcpy_s(tmp, sizeof(tmp), path);
    for (i = 0; i < n; i++) {
        if ((tmp[i] == '\\' || tmp[i] == '/') && i > 2) {
            char keep = tmp[i];
            tmp[i] = 0;
            (void)CreateDirectoryA(tmp, NULL);
            tmp[i] = keep;
        }
    }
    (void)CreateDirectoryA(tmp, NULL);
}

/* capture state init; idempotent; must be called withOUT g_cs held */
static void ghost_cap_once(void) {
    if (g_cap_done) return;                           /* fast path            */
    EnterCriticalSection(&g_cs);
    if (g_cap_done) { LeaveCriticalSection(&g_cs); return; }
    {
        char v[64];
        DWORD n = GetEnvironmentVariableA("GHOST_NVRTC_TEE_QUIET", v, (DWORD)sizeof(v));
        g_cap_quiet = (n > 0 && n < sizeof(v) && v[0] == '1');
    }
    if (!g_cap_quiet) {
        DWORD n = GetEnvironmentVariableA("GHOST_NVRTC_CAPTURE_DIR", g_capdir, (DWORD)sizeof(g_capdir));
        if (!n || n >= sizeof(g_capdir)) {
            char tmpd[PATHBUF] = {0};
            DWORD tn = GetTempPathA((DWORD)sizeof(tmpd), tmpd);
            if (tn > 0 && tn < (DWORD)sizeof(tmpd))
                _snprintf_s(g_capdir, sizeof(g_capdir), _TRUNCATE, "%sghost_nvrtc_capture", tmpd);
            else
                g_capdir[0] = 0;
        }
        if (g_capdir[0]) mkdirs_(g_capdir);
        {
            DWORD attr = GetFileAttributesA(g_capdir);
            g_cap_ready = (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) ? 1 : 0;
        }
        if (g_cap_ready) {
            char selfa[PATHBUF];
            SYSTEMTIME st;
            w2a_(g_self_w, selfa, sizeof(selfa));
            GetLocalTime(&st);
            slog("===== ghost_nvrtc_tee session %04u-%02u-%02u pid=%lu quiet=%d dll=%s",
                 (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
                 (unsigned long)GetCurrentProcessId(), g_cap_quiet, selfa);
        }
    }
    g_cap_done = 1;                                   /* publish after all state */
    LeaveCriticalSection(&g_cs);
}

/* ------------------------------------------------------- real dll resolution */
static int is_self_module(HMODULE h) {
    wchar_t p[PATHBUF_W];
    DWORD n;
    if (!h) return 0;
    n = GetModuleFileNameW(h, p, PATHBUF_W);
    if (!n || n >= PATHBUF_W) return 0;
    return (wcmpi_(p, g_self_w) == 0);
}

/* requires g_cs held (for the load notes) */
static HMODULE try_load_locked(const wchar_t* path, DWORD flags, const char* how) {
    HMODULE h;
    char pa[PATHBUF];
    DWORD gle;
    if (!path || !path[0]) return NULL;
    w2a_(path, pa, sizeof(pa));
    h = LoadLibraryExW(path, NULL, flags);
    gle = GetLastError();
    if (!h) { slog("load[%s] FAIL path=%s gle=%lu", how, pa, (unsigned long)gle); return NULL; }
    if (is_self_module(h)) { slog("load[%s] SKIP resolves-to-self path=%s", how, pa); return NULL; }
    slog("load[%s] OK path=%s", how, pa);
    return h;
}

static void try_load_all_locked(void) {
    wchar_t wp[PATHBUF_W];
    DWORD n;

    /* 1: env var full path */
    n = GetEnvironmentVariableW(L"GHOST_NVRTC_REAL", wp, PATHBUF_W);
    if (n > 0 && n < PATHBUF_W) {
        g_real = try_load_locked(wp, LOAD_WITH_ALTERED_SEARCH_PATH, "env");
        if (g_real) return;
    }

    /* 2: sibling nvrtc64_112_0.real.dll next to this dll */
    {
        size_t len = wlen_(g_self_w), i = len;
        wcpy_(wp, PATHBUF_W, g_self_w);
        while (i > 0 && wp[i - 1] != L'\\' && wp[i - 1] != L'/') i--;
        wp[i] = 0;
        wcpy_(wp + i, PATHBUF_W - i, REAL_RENAMED_W);
        g_real = try_load_locked(wp, LOAD_WITH_ALTERED_SEARCH_PATH, "sibling");
        if (g_real) return;
    }

    /* 3: canonical name, normal resolution (flags=0) -- usually ourselves */
    g_real = try_load_locked(REAL_DLL_NAME_W, 0, "fallback-canonical");
    if (g_real) return;

    slog("load: no real NVRTC found; shim returning rc=%d for all calls", GHOST_NVRTC_ERR_NODLL);
}

static HMODULE real_dll(void) {
    if (g_load_done) return g_real;                  /* fast path: fully set */
    ghost_cap_once();                                /* so load notes have log */
    EnterCriticalSection(&g_cs);
    if (!g_load_done) {
        try_load_all_locked();                       /* fills g_real or NULL */
        g_load_done = 1;                             /* publish AFTER g_real */
    }
    LeaveCriticalSection(&g_cs);
    return g_real;
}

static FARPROC ghost_sym(const char* name) {
    HMODULE h = real_dll();
    if (!h) return NULL;
    return GetProcAddress(h, name);                  /* GetProcAddress is TLS-safe */
}

static int missing_code(void) {
    return real_dll() ? GHOST_NVRTC_ERR_NOEXPORT : GHOST_NVRTC_ERR_NODLL;
}

/* resolve macro: caches ONLY successful resolutions in the static. A failure
   re-attempts GetProcAddress on the next call (cheap once the dll is cached),
   so a transient observe-during-load can never poison a function for the whole
   process. Concurrent successful stores write the identical FARPROC, which is
   benign (aligned 8-byte store on x64). */
#define GHOST_RESOLVE(name)                                                     \
    static FARPROC s_fp = NULL;                                                 \
    if (!s_fp) {                                                                \
        FARPROC f_ = ghost_sym(#name);                                          \
        if (!f_) { note_missing(#name); return missing_code(); }                \
        s_fp = f_;                                                              \
    }

/* ------------------------------------------------------------ program table
   All callers hold g_cs. Fixed 256 slots; create inserts, destroy frees.     */
static int map_find_(const void* prog) {
    int i;
    if (!prog) return -1;
    for (i = 0; i < MAX_PROGS; i++) if (g_progs[i].prog == prog) return i;
    return -1;
}

static int map_insert_(void* prog, unsigned idx) {
    int i, s = map_find_(prog);
    if (s >= 0) { g_progs[s].idx = idx; g_progs[s].ptx_size = 0; g_progs[s].log_size = 0; return s; }
    for (i = 0; i < MAX_PROGS; i++) {
        if (!g_progs[i].prog) {
            g_progs[i].prog     = prog;
            g_progs[i].idx      = idx;
            g_progs[i].ptx_size = 0;
            g_progs[i].log_size = 0;
            return i;
        }
    }
    return -1;
}

static void map_remove_(const void* prog) {
    int s = map_find_(prog);
    if (s >= 0) memset(&g_progs[s], 0, sizeof(g_progs[s]));
}

/* ------------------------------------------------------------ file helpers */
static int dump_file(const char* path, const void* data, size_t n) {
    FILE* f = fopen(path, "wb");
    size_t w = 0;
    if (!f) return 0;
    if (n && data) w = fwrite(data, 1, n, f);
    fclose(f);
    return (w == n) ? 1 : 0;
}

static int mkname(char* out, size_t cap, unsigned idx, const char* suffix) {
    int r = _snprintf_s(out, cap, _TRUNCATE, "%s\\prog_%04u%s", g_capdir, idx, suffix);
    return (r >= 0);
}

static void sanitize_(const char* in, char* out, size_t outsz) {
    size_t o = 0;
    if (!out || !outsz) return;
    out[0] = 0;
    if (!in) return;
    for (; in[0] && o + 1 < outsz; o++, in++) {
        unsigned char c = (unsigned char)*in;
        int okc = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        out[o] = okc ? (char)c : '_';
    }
    out[o] = 0;
    if (!o) { out[0] = 'x'; out[1] = 0; }
}

/* ------------------------------------------------------------ capture hooks
   Every hook is invoked strictly AFTER the real call was attempted, so any
   buffer we read has already been dereferenced by real NVRTC itself. Failures
   inside capture never alter the forwarded result. All file writes are gated
   on quiet/ready and run under g_cs.                                        */

/* -- after nvrtcCreateProgram --------------------------------------------- */
static void cap_create(void* prog, const char* src, const char* name, int numHeaders,
                       const char* const* headers, const char* const* includeNames, int rc)
{
    char path[PATHBUF];
    char nm[160];
    size_t sn;
    uint64_t h;
    unsigned idx;
    int slot, wr;

    ghost_cap_once();
    if (g_cap_quiet || !g_cap_ready) return;
    EnterCriticalSection(&g_cs);

    safe_copy_(nm, sizeof(nm), name ? name : "(null)", sizeof(nm) - 1);
    sn = safe_strnlen_(src, SRC_CAP);
    h  = fnv1a64_(src, sn);

    if (rc != GHOST_NVRTC_OK || !prog) {
        slog("create rc=%d (no program) name=%s src_len=%llu fnv=%016llx",
             rc, nm, (unsigned long long)sn, (unsigned long long)h);
        LeaveCriticalSection(&g_cs);
        return;
    }

    idx  = g_serial++;
    slot = map_insert_(prog, idx);

    if (mkname(path, sizeof(path), idx, "_source.cu")) {
        wr = dump_file(path, src ? src : "", sn);
        slog("create idx=%04u rc=%d prog=%p name=%s src_len=%llu%s fnv=%016llx slot=%d wr=%d",
             idx, rc, prog, nm, (unsigned long long)sn,
             (sn == SRC_CAP) ? "(cap)" : "", (unsigned long long)h, slot, wr);
    }
    if (slot < 0) slog("create idx=%04u WARN program table full; later events unmapped", idx);

    /* headers manifest + full bodies */
    if (headers && numHeaders > 0) {
        int i, ncap = (numHeaders < HDR_CNT_CAP) ? numHeaders : HDR_CNT_CAP;
        FILE* mf = NULL;
        if (mkname(path, sizeof(path), idx, "_headers.txt")) mf = fopen(path, "wb");
        if (mf) {
            fprintf(mf, "prog=%04u numHeaders=%d captured=%d\n", idx, numHeaders, ncap);
            for (i = 0; i < ncap; i++) {
                const char* hb = headers[i];
                const char* in = includeNames ? includeNames[i] : NULL;
                char hin[160], fbody[PATHBUF], sname[96];
                size_t hn, first;

                safe_copy_(hin, sizeof(hin), in ? in : "(null)", sizeof(hin) - 1);
                sanitize_(hin, sname, sizeof(sname));
                hn    = safe_strnlen_(hb, HDR_CAP);
                first = (hn < 128) ? hn : 128;
                fprintf(mf, "\n[%d] include=%s len=%llu%s\n--- first128 ---\n",
                        i, hin, (unsigned long long)hn, (hn == HDR_CAP) ? "(cap)" : "");
                if (hb && first) fwrite(hb, 1, first, mf);
                fprintf(mf, "\n--- last128 ---\n");
                if (hb && hn > 128) fwrite(hb + (hn - 128), 1, 128, mf);
                else fprintf(mf, "(same as first)\n");

                /* full body */
                if (_snprintf_s(fbody, sizeof(fbody), _TRUNCATE,
                                "%s\\prog_%04u_hdr_%02d_%s.h.txt", g_capdir, idx, i, sname) >= 0) {
                    wr = dump_file(fbody, hb ? hb : "", hn);
                    if (!wr) slog("create idx=%04u hdr=%d WARN body write failed", idx, i);
                }
            }
            fclose(mf);
            slog("create idx=%04u headers=%d manifest+ %d bodies written", idx, numHeaders, ncap);
        }
    }
    LeaveCriticalSection(&g_cs);
}

/* -- after nvrtcCompileProgram -------------------------------------------- */
static void cap_compile(void* prog, int numOptions, const char* const* options, int rc) {
    int s, i;

    ghost_cap_once();
    if (g_cap_quiet || !g_cap_ready) return;
    EnterCriticalSection(&g_cs);
    s = map_find_(prog);
    if (s < 0) {
        slog("compile rc=%d prog=%p WARN not mapped", rc, prog);
        LeaveCriticalSection(&g_cs);
        return;
    }
    {
        unsigned idx = g_progs[s].idx;
        char path[PATHBUF];
        FILE* of = NULL;
        if (numOptions < 0) numOptions = 0;
        if (mkname(path, sizeof(path), idx, "_options.txt")) of = fopen(path, "ab");
        slog("compile idx=%04u rc=%d prog=%p numOptions=%d wr=%d", idx, rc, prog, numOptions, of ? 1 : 0);
        if (of) {
            for (i = 0; i < numOptions; i++) {
                size_t on = safe_strnlen_(options[i], OPT_CAP);
                if (options[i] && on) fwrite(options[i], 1, on, of);
                fputc('\n', of);
            }
            fclose(of);
        }
    }
    LeaveCriticalSection(&g_cs);
}

/* -- after nvrtcGetPTXSize ------------------------------------------------- */
static void cap_ptx_size(void* prog, const size_t* ptxSizeRet, int rc) {
    int s;
    ghost_cap_once();
    if (g_cap_quiet || !g_cap_ready) return;
    EnterCriticalSection(&g_cs);
    s = map_find_(prog);
    if (s >= 0 && rc == GHOST_NVRTC_OK && ptxSizeRet) {
        g_progs[s].ptx_size = *ptxSizeRet;
        slog("ptxsize idx=%04u rc=%d size=%llu", g_progs[s].idx, rc,
             (unsigned long long)*ptxSizeRet);
    }
    LeaveCriticalSection(&g_cs);
}

/* -- after nvrtcGetProgramLogSize ------------------------------------------ */
static void cap_log_size(void* prog, const size_t* logSizeRet, int rc) {
    int s;
    ghost_cap_once();
    if (g_cap_quiet || !g_cap_ready) return;
    EnterCriticalSection(&g_cs);
    s = map_find_(prog);
    if (s >= 0 && rc == GHOST_NVRTC_OK && logSizeRet) {
        g_progs[s].log_size = *logSizeRet;
        slog("logsize idx=%04u rc=%d size=%llu", g_progs[s].idx, rc,
             (unsigned long long)*logSizeRet);
    }
    LeaveCriticalSection(&g_cs);
}

/* -- after nvrtcGetPTX ----------------------------------------------------- */
static void cap_ptx(void* prog, const char* ptx, int rc) {
    int s;
    ghost_cap_once();
    if (g_cap_quiet || !g_cap_ready) return;
    EnterCriticalSection(&g_cs);
    s = map_find_(prog);
    if (s < 0) { LeaveCriticalSection(&g_cs); return; }
    {
        unsigned idx  = g_progs[s].idx;
        size_t   want = g_progs[s].ptx_size;
        if (rc == GHOST_NVRTC_OK && ptx && want > 0 && want <= PTX_CAP) {
            char path[PATHBUF];
            if (mkname(path, sizeof(path), idx, ".ptx")) {
                int wr = dump_file(path, ptx, want);
                slog("ptx idx=%04u rc=%d size=%llu fnv=%016llx wr=%d", idx, rc,
                     (unsigned long long)want,
                     (unsigned long long)fnv1a64_(ptx, want), wr);
            }
        } else {
            slog("ptx idx=%04u rc=%d skipped (size_known=%llu)", idx, rc,
                 (unsigned long long)want);
        }
    }
    LeaveCriticalSection(&g_cs);
}

/* -- after nvrtcGetProgramLog ---------------------------------------------- */
static void cap_prog_log(void* prog, const char* log, int rc) {
    int s;
    ghost_cap_once();
    if (g_cap_quiet || !g_cap_ready) return;
    EnterCriticalSection(&g_cs);
    s = map_find_(prog);
    if (s < 0) { LeaveCriticalSection(&g_cs); return; }
    {
        unsigned idx  = g_progs[s].idx;
        size_t   want = g_progs[s].log_size;
        if (rc == GHOST_NVRTC_OK && log && want > 1 && want <= LOG_CAP) {
            char path[PATHBUF];
            if (mkname(path, sizeof(path), idx, "_log.txt")) {
                int wr = dump_file(path, log, want);
                slog("proglog idx=%04u rc=%d size=%llu wr=%d", idx, rc,
                     (unsigned long long)want, wr);
            }
        } else {
            slog("proglog idx=%04u rc=%d skipped (size_known=%llu, need>1)", idx, rc,
                 (unsigned long long)want);
        }
    }
    LeaveCriticalSection(&g_cs);
}

/* -- after nvrtcGetLoweredName --------------------------------------------- */
static void cap_lowered(void* prog, const char* expr, const char* const* lowered, int rc) {
    int s;
    char lc[320], ex[320];
    ghost_cap_once();
    if (g_cap_quiet || !g_cap_ready) return;
    if (rc != GHOST_NVRTC_OK || !lowered || !*lowered) return;
    EnterCriticalSection(&g_cs);
    s = map_find_(prog);
    safe_copy_(lc, sizeof(lc), *lowered, sizeof(lc) - 1);
    safe_copy_(ex, sizeof(ex), expr ? expr : "(null)", sizeof(ex) - 1);
    slog("lowered idx=%04u rc=%d expr=%s lowered=%s",
         (s >= 0) ? g_progs[s].idx : 0u, rc, ex, lc);
    LeaveCriticalSection(&g_cs);
}

/* -- after nvrtcDestroyProgram --------------------------------------------- */
static void cap_destroy(void* prog, int rc) {
    int s;
    ghost_cap_once();
    if (g_cap_quiet || !g_cap_ready) { EnterCriticalSection(&g_cs); map_remove_(prog); LeaveCriticalSection(&g_cs); return; }
    EnterCriticalSection(&g_cs);
    s = map_find_(prog);
    if (s >= 0) slog("destroy idx=%04u rc=%d prog=%p", g_progs[s].idx, rc, prog);
    map_remove_(prog);
    LeaveCriticalSection(&g_cs);
}

/* ================================================================= exports */
extern "C" {

/* typedefs match the public nvrtc.h ABI (cdecl on x64 == the only conv) */
typedef int         (__cdecl* FN_Version)(int*, int*);
typedef const char* (__cdecl* FN_GetErrorString)(int);
typedef int         (__cdecl* FN_CreateProgram)(void**, const char*, const char*, int,
                                                const char* const*, const char* const*);
typedef int         (__cdecl* FN_DestroyProgram)(void**);
typedef int         (__cdecl* FN_CompileProgram)(void*, int, const char* const*);
typedef int         (__cdecl* FN_GetSize)(void*, size_t*);
typedef int         (__cdecl* FN_GetBytes)(void*, char*);
typedef int         (__cdecl* FN_AddNameExpression)(void*, const char*);
typedef int         (__cdecl* FN_GetLoweredName)(void*, const char*, const char**);
typedef int         (__cdecl* FN_GetNumSupportedArchs)(int*);
typedef int         (__cdecl* FN_GetSupportedArchs)(int*);

__declspec(dllexport) int nvrtcVersion(int* major, int* minor) {
    GHOST_RESOLVE(nvrtcVersion);
    return ((FN_Version)s_fp)(major, minor);
}

__declspec(dllexport) const char* nvrtcGetErrorString(int result) {
    static FARPROC s_fp = NULL;
    static int s_tried = 0;
    if (!s_tried) { s_tried = 1; s_fp = ghost_sym("nvrtcGetErrorString"); }
    if (!s_fp) {
        if (result == GHOST_NVRTC_OK)         return "NVRTC_SUCCESS";
        if (result == GHOST_NVRTC_ERR_NOEXPORT) return "GHOST_NVRTC_TEE: export missing in real nvrtc64_112_0.real.dll";
        return "GHOST_NVRTC_TEE: real NVRTC unavailable (set GHOST_NVRTC_REAL or place nvrtc64_112_0.real.dll next to shim)";
    }
    return ((FN_GetErrorString)s_fp)(result);
}

__declspec(dllexport) int nvrtcCreateProgram(void** prog, const char* src, const char* name,
                                             int numHeaders, const char* const* headers,
                                             const char* const* includeNames) {
    int rc;
    GHOST_RESOLVE(nvrtcCreateProgram);
    rc = ((FN_CreateProgram)s_fp)(prog, src, name, numHeaders, headers, includeNames);
    cap_create((rc == GHOST_NVRTC_OK && prog) ? *prog : NULL, src, name, numHeaders,
               headers, includeNames, rc);
    return rc;
}

__declspec(dllexport) int nvrtcDestroyProgram(void** prog) {
    int rc;
    void* key;
    GHOST_RESOLVE(nvrtcDestroyProgram);
    {
        /* capture key first: real call frees the handle */
        __try { key = prog ? *prog : NULL; }
        __except (EXCEPTION_EXECUTE_HANDLER) { key = NULL; }
    }
    rc = ((FN_DestroyProgram)s_fp)(prog);
    cap_destroy(key, rc);
    return rc;
}

__declspec(dllexport) int nvrtcCompileProgram(void* prog, int numOptions, const char* const* options) {
    int rc;
    GHOST_RESOLVE(nvrtcCompileProgram);
    rc = ((FN_CompileProgram)s_fp)(prog, numOptions, options);
    cap_compile(prog, numOptions, options, rc);
    return rc;
}

__declspec(dllexport) int nvrtcGetPTXSize(void* prog, size_t* ptxSizeRet) {
    int rc;
    GHOST_RESOLVE(nvrtcGetPTXSize);
    rc = ((FN_GetSize)s_fp)(prog, ptxSizeRet);
    cap_ptx_size(prog, ptxSizeRet, rc);
    return rc;
}

__declspec(dllexport) int nvrtcGetPTX(void* prog, char* ptx) {
    int rc;
    GHOST_RESOLVE(nvrtcGetPTX);
    rc = ((FN_GetBytes)s_fp)(prog, ptx);
    cap_ptx(prog, ptx, rc);
    return rc;
}

__declspec(dllexport) int nvrtcGetProgramLogSize(void* prog, size_t* logSizeRet) {
    int rc;
    GHOST_RESOLVE(nvrtcGetProgramLogSize);
    rc = ((FN_GetSize)s_fp)(prog, logSizeRet);
    cap_log_size(prog, logSizeRet, rc);
    return rc;
}

__declspec(dllexport) int nvrtcGetProgramLog(void* prog, char* log) {
    int rc;
    GHOST_RESOLVE(nvrtcGetProgramLog);
    rc = ((FN_GetBytes)s_fp)(prog, log);
    cap_prog_log(prog, log, rc);
    return rc;
}

__declspec(dllexport) int nvrtcAddNameExpression(void* prog, const char* name_expression) {
    GHOST_RESOLVE(nvrtcAddNameExpression);
    return ((FN_AddNameExpression)s_fp)(prog, name_expression);
}

__declspec(dllexport) int nvrtcGetLoweredName(void* prog, const char* name_expression,
                                              const char** lowered_name) {
    int rc;
    GHOST_RESOLVE(nvrtcGetLoweredName);
    rc = ((FN_GetLoweredName)s_fp)(prog, name_expression, lowered_name);
    cap_lowered(prog, name_expression, lowered_name, rc);
    return rc;
}

__declspec(dllexport) int nvrtcGetCUBINSize(void* prog, size_t* cubinSizeRet) {
    GHOST_RESOLVE(nvrtcGetCUBINSize);
    return ((FN_GetSize)s_fp)(prog, cubinSizeRet);
}

__declspec(dllexport) int nvrtcGetCUBIN(void* prog, char* cubin) {
    GHOST_RESOLVE(nvrtcGetCUBIN);
    return ((FN_GetBytes)s_fp)(prog, cubin);
}

__declspec(dllexport) int nvrtcGetNVVMSize(void* prog, size_t* nvvmSizeRet) {
    GHOST_RESOLVE(nvrtcGetNVVMSize);
    return ((FN_GetSize)s_fp)(prog, nvvmSizeRet);
}

__declspec(dllexport) int nvrtcGetNVVM(void* prog, char* nvvm) {
    GHOST_RESOLVE(nvrtcGetNVVM);
    return ((FN_GetBytes)s_fp)(prog, nvvm);
}

__declspec(dllexport) int nvrtcGetNumSupportedArchs(int* numArchs) {
    GHOST_RESOLVE(nvrtcGetNumSupportedArchs);
    return ((FN_GetNumSupportedArchs)s_fp)(numArchs);
}

__declspec(dllexport) int nvrtcGetSupportedArchs(int* supportedArchs) {
    GHOST_RESOLVE(nvrtcGetSupportedArchs);
    return ((FN_GetSupportedArchs)s_fp)(supportedArchs);
}

/* -- "if resolvable" family: present only in newer NVRTC builds. Missing
      exports surface as the distinctive GHOST_NVRTC_ERR_NOEXPORT (12). ------ */
__declspec(dllexport) int nvrtcGetOptiXIRSize(void* prog, size_t* optixirSizeRet) {
    GHOST_RESOLVE(nvrtcGetOptiXIRSize);
    return ((FN_GetSize)s_fp)(prog, optixirSizeRet);
}

__declspec(dllexport) int nvrtcGetOptiXIR(void* prog, char* optixir) {
    GHOST_RESOLVE(nvrtcGetOptiXIR);
    return ((FN_GetBytes)s_fp)(prog, optixir);
}

__declspec(dllexport) int nvrtcGetLTOIRSize(void* prog, size_t* ltoirSizeRet) {
    GHOST_RESOLVE(nvrtcGetLTOIRSize);
    return ((FN_GetSize)s_fp)(prog, ltoirSizeRet);
}

__declspec(dllexport) int nvrtcGetLTOIR(void* prog, char* ltoir) {
    GHOST_RESOLVE(nvrtcGetLTOIR);
    return ((FN_GetBytes)s_fp)(prog, ltoir);
}

} /* extern "C" */

/* ================================================================= DllMain */
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DWORD n;
        g_self_inst = hinst;
        n = GetModuleFileNameW(hinst, g_self_w, PATHBUF_W);
        if (!n || n >= PATHBUF_W) g_self_w[0] = 0;   /* defense: no self path */
        DisableThreadLibraryCalls(hinst);
        InitializeCriticalSection(&g_cs);
    } else if (reason == DLL_PROCESS_DETACH) {
        /* OS reclaims; deliberately no fclose/FreeLibrary under loader lock */
    }
    return TRUE;
}
