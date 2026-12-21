// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

/* ================================================================
   GHOST OPTIX — UNIFIED nvoptix.dll  (6 backends, one binary)
   Modes (env GHOST_OPTIX_MODE):
     stub     - full-decode tracing; inert-success shape shim
     capture  - stub + PTX/SBT/options dumping (corpus harvest)
     denoiser - stub + real denoiser bridge via Intel OIDN (Backend D)
     core-h   - real OptiX state bookkeeping + dryrun/opt-in launches (Backend H host)
     core-v   - core-h + Vulkan-RT availability probe  (Backend V host)
     soft     - CPU software ray tracer over the real BLAS (Backend S)
   ================================================================ */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>

#include "optix_abi.h"

/* ================= ENV / MODE ================= */

enum GhostOptixMode { M_STUB, M_CAPTURE, M_DENOISER, M_CORE_H, M_CORE_C, M_CORE_V, M_SOFTWARE };
static GhostOptixMode g_Mode = M_STUB;

static char g_LogPath[MAX_PATH]  = {0};
static char g_CapDir[MAX_PATH]   = {0};
static char g_OidnDir[MAX_PATH]  = {0};
static HMODULE g_Hip7 = NULL;    /* amdhip64_7.dll instance shared with ZLUDA */
static int  g_CoreHDryRun = 0;   /* 1 only when GHOST_CORE_H_DRYRUN=1 is set */
static int  g_CoreVDevice = 0;
static int  g_OidnQuality = 2;   /* 0=default 1=fast 2=balanced 3=high */
static int  g_OidnCleanAux = 1;  /* guides are G-buffer data, not noisy */
static float g_OidnInputScale = 1.0f; /* constant across tiles: no HDR seams */

static const char* MODE_NAMES[] = {"stub", "capture", "denoiser", "core-h", "core-c", "core-v", "soft"};

static int ghost_optix_log_on(void);

static void load_mode() {
    char buf[64] = {0};
    if (GetEnvironmentVariableA("GHOST_OPTIX_MODE", buf, sizeof(buf))) {
        for (char* p = buf; *p; ++p) if (*p >= 'A' && *p <= 'Z') *p += 32;
        if (!strcmp(buf, "capture"))  g_Mode = M_CAPTURE;
        else if (!strcmp(buf, "denoiser")) g_Mode = M_DENOISER;
        else if (!strcmp(buf, "core-h"))   g_Mode = M_CORE_H;
        else if (!strcmp(buf, "core-c") || !strcmp(buf, "c") || !strcmp(buf, "combined")) g_Mode = M_CORE_C;
        else if (!strcmp(buf, "core-v"))   g_Mode = M_CORE_V;
        else if (!strcmp(buf, "soft") || !strcmp(buf, "s") ||
                 !strcmp(buf, "software") || !strcmp(buf, "core-s")) g_Mode = M_SOFTWARE;
        else if (!strcmp(buf, "stub")) g_Mode = M_STUB;
    }
    else {
        /* Default: Backend C (Vulkan hardware traversal + any-hit).  A plain
           Blender launch (no Ghost environment) gets the fastest path; if
           Vulkan/interop or glslang is unavailable the C launch shim falls
           back to Backend H per launch. */
        g_Mode = M_CORE_C;
    }
    if (!GetEnvironmentVariableA("GHOST_OPTIX_CAPTURE_DIR", g_CapDir, MAX_PATH)) {
        char tmp[MAX_PATH] = {0};
        DWORD n = GetTempPathA(MAX_PATH, tmp);
        if (n > 0 && n < MAX_PATH)
            _snprintf_s(g_CapDir, sizeof(g_CapDir), _TRUNCATE, "%sghost_optix", tmp);
        else
            g_CapDir[0] = 0;
    }
    if (g_CapDir[0] && (g_Mode == M_CAPTURE || ghost_optix_log_on())) CreateDirectoryA(g_CapDir, NULL);
    if (!GetEnvironmentVariableA("GHOST_OPTIX_LOG", g_LogPath, MAX_PATH))
        _snprintf_s(g_LogPath, sizeof(g_LogPath), _TRUNCATE, "%s\\ghost_optix.log", g_CapDir);
    if (!GetEnvironmentVariableA("GHOST_OIDN_DIR", g_OidnDir, MAX_PATH)) {
        char tmp[MAX_PATH] = {0};
        DWORD n = GetTempPathA(MAX_PATH, tmp);
        if (n > 0 && n < MAX_PATH)
            _snprintf_s(g_OidnDir, sizeof(g_OidnDir), _TRUNCATE, "%sghost_oidn", tmp);
        else
            g_OidnDir[0] = 0;
    }
    char e[16] = {0};
    if (GetEnvironmentVariableA("GHOST_CORE_H_DRYRUN", e, sizeof(e))) g_CoreHDryRun = (e[0] != '0');
    /* GetEnvironmentVariableA leaves the buffer untouched when the variable
       is absent.  The launcher always sets GHOST_CORE_H_DRYRUN=0, so without
       clearing it the next read inherits "0" and silently disables cleanAux. */
    e[0] = 0;
    if (GetEnvironmentVariableA("GHOST_CORE_V_DEVICE", e, sizeof(e))) g_CoreVDevice = (e[0] == '1');
    e[0] = 0;
    char q[32] = {0};
    if (GetEnvironmentVariableA("GHOST_OIDN_QUALITY", q, sizeof(q))) {
        if (!_stricmp(q, "fast"))          g_OidnQuality = 1;
        else if (!_stricmp(q, "balanced")) g_OidnQuality = 2;
        else if (!_stricmp(q, "high"))     g_OidnQuality = 3;
        else if (!_stricmp(q, "default"))  g_OidnQuality = 0;
    }
    GetEnvironmentVariableA("GHOST_OIDN_CLEANAUX", e, sizeof(e));
    if (e[0] == '0') g_OidnCleanAux = 0;
    else if (e[0] == '1') g_OidnCleanAux = 1;
    char s[32] = {0};
    if (GetEnvironmentVariableA("GHOST_OIDN_INPUT_SCALE", s, sizeof(s))) {
        float v = (float)atof(s);
        if (v > 0.0f) g_OidnInputScale = v;
        else if (!_stricmp(s, "auto") || v == 0.0f) g_OidnInputScale = -1.0f; /* NaN -> OIDN auto */
    }
}

/* ================= LOGGING ================= */

static CRITICAL_SECTION g_LogLock;
static volatile LONG g_LockReady = 0; /* 0=uninit, 1=initializing, 2=ready */
static FILE* g_Log = NULL;

/* Routine OptiX logging is off by default: opt in with GHOST_TRACE=1 or
   GHOST_OPTIX_LOG_ON=1 (or use capture mode explicitly). */
static int ghost_optix_log_on(void) {
    char b[16] = {0};
    DWORD n = GetEnvironmentVariableA("GHOST_TRACE", b, sizeof(b));
    if (n > 0 && !(n == 1 && b[0] == '0')) return 1;
    b[0] = 0;
    n = GetEnvironmentVariableA("GHOST_OPTIX_LOG_ON", b, sizeof(b));
    return n > 0 && !(n == 1 && b[0] == '0');
}

/* g_LogLock also guards the handle registry, so it MUST be initialized even
   when routine OptiX logging is disabled (blog() returns before locking in
   that case). Uninitialized, EnterCriticalSection crashes in ntdll. */
static void log_init() {
    LONG s = InterlockedCompareExchange(&g_LockReady, 1, 0);
    if (s == 0) {
        InitializeCriticalSection(&g_LogLock);
        InterlockedExchange(&g_LockReady, 2);
    } else {
        while (InterlockedCompareExchange(&g_LockReady, 2, 2) != 2) Sleep(0);
    }
}
static void blog(const char* fmt, ...) {
    if (!ghost_optix_log_on()) return;
    log_init();
    EnterCriticalSection(&g_LogLock);
    if (!g_Log) g_Log = fopen(g_LogPath, "ab");
    if (g_Log) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(g_Log, "[%02u:%02u:%02u.%03u] [%llu] [T:%lu] [%s] ",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            (unsigned long long)GetTickCount64(),
            GetCurrentThreadId(), MODE_NAMES[g_Mode]);
        va_list ap; va_start(ap, fmt);
        vfprintf(g_Log, fmt, ap);
        va_end(ap);
        fputc('\n', g_Log); fflush(g_Log);
    }
    LeaveCriticalSection(&g_LogLock);
}
/* bridge used by backend headers */
void gh_blog(const char* fmt, ...) {
    if (!ghost_optix_log_on()) return;
    va_list ap; va_start(ap, fmt);
    log_init();
    EnterCriticalSection(&g_LogLock);
    if (!g_Log) g_Log = fopen(g_LogPath, "ab");
    if (g_Log) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(g_Log, "[%02u:%02u:%02u.%03u] [%llu] [T:%lu] [%s|bk] ",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            (unsigned long long)GetTickCount64(),
            GetCurrentThreadId(), MODE_NAMES[g_Mode]);
        vfprintf(g_Log, fmt, ap);
        fputc('\n', g_Log); fflush(g_Log);
    }
    LeaveCriticalSection(&g_LogLock);
    va_end(ap);
}
bool gh_mode_core_h() { return g_Mode == M_CORE_H || g_Mode == M_CORE_C; }
bool gh_core_h_dryrun() { return g_CoreHDryRun != 0; }
bool gh_core_v_mode() { return g_Mode == M_CORE_V; }

/* Backends */
#include "ghost_soft_launch.h"
#include "ghost_optix_backend_h.h"
#include "ghost_optix_backend_v.h"
#include "ghost_optix_backend_s.h"

/* ================= SAFE PEEK ================= */

static int peek(const void* p, void* dst, size_t n) {
    if (!p) return 0;
    __try { memcpy(dst, p, n); return 1; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}
static int peek_str(const void* p, char* dst, size_t max) {
    if (!p) return 0;
    __try {
        const char* s = (const char*)p;
        size_t i = 0;
        while (i < max - 1 && s[i]) { dst[i] = s[i]; i++; }
        dst[i] = 0;
        return 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) { dst[0] = 0; return 0; }
}
static void hexdump(char* out, size_t outN, const void* buf, size_t n) {
    const unsigned char* b = (const unsigned char*)buf;
    size_t o = 0;
    for (size_t i = 0; i < n && o + 4 < outN; i++)
        o += _snprintf_s(out + o, outN - o, _TRUNCATE, "%02x ", b[i]);
    if (o < outN) out[o] = 0;
}

/* ================= HANDLE REGISTRY ================= */

#define MAGIC_CTX  0x47585443u /* 'GXTC' */
#define MAGIC_MOD  0x47444F4Du /* 'GDOM' */
#define MAGIC_PG   0x47475052u /* 'GGPR' */
#define MAGIC_PIPE 0x47504950u /* 'GPIP' */
#define MAGIC_DEN  0x4744454Eu /* 'GDEN' */
#define MAGIC_TASK 0x4754534Bu /* 'GTSK' */
#define MAGIC_ACC  0x47414343u /* 'GACC' */

struct GHandle {
    uint32_t magic;
    uint32_t kind;
    void* self;
    /* generic payload */
    void*  p[8];
    int64_t i[8];
    double  f;
    char    txt[512];
};
static struct GHandle* g_Registry[4096];
static int g_RegCount = 0;

static void* g_new(uint32_t magic) {
    struct GHandle* h = (struct GHandle*)calloc(1, sizeof(struct GHandle));
    if (!h) return NULL;
    h->magic = magic;
    h->self = h;
    log_init();
    EnterCriticalSection(&g_LogLock);
    if (g_RegCount < (int)(sizeof(g_Registry)/sizeof(g_Registry[0])))
        g_Registry[g_RegCount++] = h;
    LeaveCriticalSection(&g_LogLock);
    blog("newhandle magic=%04x total=%d", magic, (int)g_RegCount);
    return h;
}
static int g_check(void* h, uint32_t want) {
    struct GHandle* g = (struct GHandle*)h;
    if (!g) return 0;
    __try { return g->magic == want && g->self == g; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}
static void g_free(void* h, uint32_t want) {
    struct GHandle* g = (struct GHandle*)h;
    if (!g_check(h, want)) return;
    log_init();
    EnterCriticalSection(&g_LogLock);
    for (int i = 0; i < g_RegCount; i++) if (g_Registry[i] == g) g_Registry[i] = NULL;
    LeaveCriticalSection(&g_LogLock);
    g->magic = 0xDEAD0000u;
    free(g);
}
static uint64_t g_handle_seq = 0x4754000000000001ULL;   /* 'GT' tagged */
static uint64_t mint_handle() { InterlockedIncrement64((volatile LONGLONG*)&g_handle_seq); return g_handle_seq; }

/* ================= ERROR STRINGS ================= */

typedef struct { int code; const char* name; const char* desc; } ErrRow;
static const ErrRow kErrs[] = {
  {0, "OPTIX_SUCCESS", "Success"},
  {7001,"OPTIX_ERROR_INVALID_VALUE","One or more input parameters were not valid"},
  {7002,"OPTIX_ERROR_HOST_OUT_OF_MEMORY","Host failed to allocate memory"},
  {7003,"OPTIX_ERROR_INVALID_OPERATION","The requested operation is not valid in the current state"},
  {7004,"OPTIX_ERROR_FILE_IO_ERROR","Error reading or writing a file"},
  {7005,"OPTIX_ERROR_INVALID_FILE_FORMAT","File has wrong format"},
  {7010,"OPTIX_ERROR_DISK_CACHE_INVALID_PATH","No write access to disk cache path"},
  {7011,"OPTIX_ERROR_DISK_CACHE_PERMISSION_ERROR","Disk cache permission error"},
  {7012,"OPTIX_ERROR_DISK_CACHE_DATABASE_ERROR","Disk cache database error"},
  {7013,"OPTIX_ERROR_DISK_CACHE_INVALID_DATA","Disk cache invalid data"},
  {7050,"OPTIX_ERROR_LAUNCH_FAILURE","Launch failed"},
  {7051,"OPTIX_ERROR_INVALID_DEVICE_CONTEXT","Invalid device context"},
  {7052,"OPTIX_ERROR_CUDA_NOT_INITIALIZED","CUDA not initialized"},
  {7053,"OPTIX_ERROR_VALIDATION_FAILURE","Validation failure"},
  {7200,"OPTIX_ERROR_INVALID_INPUT","Invalid input"},
  {7201,"OPTIX_ERROR_INVALID_LAUNCH_PARAMETER","Invalid launch parameter"},
  {7202,"OPTIX_ERROR_INVALID_PAYLOAD_ACCESS","Invalid payload access"},
  {7203,"OPTIX_ERROR_INVALID_ATTRIBUTE_ACCESS","Invalid attribute access"},
  {7204,"OPTIX_ERROR_INVALID_FUNCTION_USE","Invalid function use"},
  {7205,"OPTIX_ERROR_INVALID_FUNCTION_ARGUMENTS","Invalid function arguments"},
  {7250,"OPTIX_ERROR_PIPELINE_OUT_OF_CONSTANT_MEMORY","Pipeline out of constant memory"},
  {7251,"OPTIX_ERROR_PIPELINE_LINK_ERROR","Pipeline link error"},
  {7270,"OPTIX_ERROR_ILLEGAL_DURING_TASK_EXECUTE","Illegal during task execute"},
  {7299,"OPTIX_ERROR_INTERNAL_COMPILER_ERROR","Internal compiler error"},
  {7300,"OPTIX_ERROR_DENOISER_MODEL_NOT_SET","Denoiser model not set"},
  {7301,"OPTIX_ERROR_DENOISER_NOT_INITIALIZED","Denoiser not initialized"},
  {7400,"OPTIX_ERROR_NOT_COMPATIBLE","Not compatible"},
  {7500,"OPTIX_ERROR_PAYLOAD_TYPE_MISMATCH","Payload type mismatch"},
  {7501,"OPTIX_ERROR_PAYLOAD_TYPE_RESOLUTION_FAILED","Payload type resolution failed"},
  {7502,"OPTIX_ERROR_PAYLOAD_TYPE_ID_INVALID","Payload type id invalid"},
  {7800,"OPTIX_ERROR_NOT_SUPPORTED","Not supported"},
  {7801,"OPTIX_ERROR_UNSUPPORTED_ABI_VERSION","Unsupported ABI version"},
  {7802,"OPTIX_ERROR_FUNCTION_TABLE_SIZE_MISMATCH","Function table size mismatch"},
  {7803,"OPTIX_ERROR_INVALID_ENTRY_FUNCTION_OPTIONS","Invalid entry function options"},
  {7804,"OPTIX_ERROR_LIBRARY_NOT_FOUND","Library not found"},
  {7805,"OPTIX_ERROR_ENTRY_SYMBOL_NOT_FOUND","Entry symbol not found"},
  {7806,"OPTIX_ERROR_LIBRARY_UNLOAD_FAILURE","Library unload failure"},
  {7807,"OPTIX_ERROR_DEVICE_OUT_OF_MEMORY","Device out of memory"},
  {7900,"OPTIX_ERROR_CUDA_ERROR","CUDA error"},
  {7990,"OPTIX_ERROR_INTERNAL_ERROR","Internal error"},
  {7999,"OPTIX_ERROR_UNKNOWN","Unknown error"},
};
static const char* err_name(int r) {
    for (size_t i = 0; i < sizeof(kErrs)/sizeof(kErrs[0]); i++) if (kErrs[i].code == r) return kErrs[i].name;
    return "OPTIX_UNKNOWN_CODE";
}
static const char* err_desc(int r) {
    for (size_t i = 0; i < sizeof(kErrs)/sizeof(kErrs[0]); i++) if (kErrs[i].code == r) return kErrs[i].desc;
    return "Unknown OptiX error code";
}

/* ================= OIDN (Backend D) ================= */

typedef struct OIDNDeviceImpl* OIDNDevice; typedef struct OIDNFilterImpl* OIDNFilter; typedef int OIDNError;
typedef OIDNDevice (*PFN_oidnNewDevice)(int);
typedef OIDNDevice (*PFN_oidnNewHIPDevice)(const int*, const void**, int);
typedef void  (*PFN_oidnXDevice)(void*);
typedef void* (*PFN_oidnNewFilter)(void*, const char*);
typedef void* (*PFN_oidnNewBuffer)(void*, size_t);
typedef void* (*PFN_oidnNewBufferWithStorage)(void*, size_t, int);
typedef void  (*PFN_oidnXBuffer)(void*);
typedef void* (*PFN_oidnGetBufferData)(void*);
typedef void  (*PFN_oidnSetFilterImage)(void*, const char*, void*, int, size_t, size_t, size_t, size_t, size_t);
typedef void  (*PFN_oidnSetSharedFilterImage)(void*, const char*, void*, int, size_t, size_t, size_t, size_t, size_t);
typedef void  (*PFN_oidnSetFilterInt)(void*, const char*, int);
typedef void  (*PFN_oidnSetFilterBool)(void*, const char*, int);
typedef void  (*PFN_oidnSetFilterFloat)(void*, const char*, float);
typedef void  (*PFN_oidnUnsetFilterImage)(void*, const char*);
typedef int   (*PFN_oidnGetFilterInt)(void*, const char*);
typedef void  (*PFN_oidnCommitFilter)(void*);
typedef void  (*PFN_oidnExecuteFilter)(void*);
typedef void  (*PFN_oidnCommitDevice)(void*);
typedef void  (*PFN_oidnSyncDevice)(void*);
typedef OIDNError (*PFN_oidnGetError)(void*, const char**);

static HMODULE g_Oidn = NULL;
static int g_OidnTried = 0;
static PFN_oidnNewDevice pNewDevice;
static PFN_oidnNewHIPDevice pNewHIPDevice;
static PFN_oidnXDevice  pRelDevice;
static PFN_oidnNewFilter pNewFilter;
static PFN_oidnNewBuffer pNewBuffer;
static PFN_oidnNewBufferWithStorage pNewBufferStorage;
static PFN_oidnGetBufferData pGetBufData;
static PFN_oidnXBuffer  pRelBuffer;
static PFN_oidnSetFilterImage pSetBufImg;
static PFN_oidnSetSharedFilterImage pSetImg;
static PFN_oidnSetFilterInt  pSetInt;
static PFN_oidnSetFilterBool pSetBool;
static PFN_oidnSetFilterFloat pSetFloat;
static PFN_oidnUnsetFilterImage pUnsetImg;
static PFN_oidnGetFilterInt pGetInt;
static PFN_oidnCommitFilter  pCommit;
static PFN_oidnExecuteFilter pExec;
static PFN_oidnCommitDevice pCommitDevice;
static PFN_oidnSyncDevice pSyncDevice;
static PFN_oidnXDevice   pRelFilter;
static PFN_oidnGetError  pGetErr;

/* OIDN 2.x formats (HALF3/HALF4 used to be mis-mapped to 6/7). */
#define G_OIDN_FMT_FLOAT1 1
#define G_OIDN_FMT_FLOAT2 2
#define G_OIDN_FMT_FLOAT3 3
#define G_OIDN_FMT_FLOAT4 4
#define G_OIDN_FMT_HALF1 257
#define G_OIDN_FMT_HALF2 258
#define G_OIDN_FMT_HALF3 259
#define G_OIDN_FMT_HALF4 260
#define G_OIDN_STORAGE_DEVICE 2

/* Directory of this DLL (nv_spoof): ZLUDA's amdhip64.dll and nvcuda.dll live
   next to it, so OIDN and the copy helpers can bind the right runtime. */
static void ghost_self_dir(char* out, size_t n) {
    out[0] = 0;
    HMODULE self = NULL;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)&ghost_self_dir, &self) && self) {
        char path[MAX_PATH] = {0};
        if (GetModuleFileNameA(self, path, MAX_PATH)) {
            strcpy_s(out, n, path);
            char* slash = strrchr(out, '\\');
            if (slash) slash[1] = 0;
        }
    }
}

static int oidn_ensure() {
    if (g_Oidn) return 1;
    if (g_OidnTried) return 0;
    g_OidnTried = 1;

    /* The stock OIDN HIP plugin imports amdhip64_7.dll.  ZLUDA's nvcuda
       imports the exact same module, and OIDN only accepts shared images
       allocated by that runtime instance.  Never preload nv_spoof\amdhip64.dll:
       that is a separate copy of the HIP runtime with its own allocation map,
       and every shared image then fails with "image data not accessible". */
    g_Hip7 = GetModuleHandleA("amdhip64_7.dll");
    if (!g_Hip7) {
        g_Hip7 = LoadLibraryA("amdhip64_7.dll");
        if (g_Hip7) blog("OIDN: preloaded HIP runtime amdhip64_7.dll");
    }
    if (g_Hip7) {
        char hp[MAX_PATH] = {0};
        GetModuleFileNameA(g_Hip7, hp, MAX_PATH);
        blog("OIDN: HIP runtime module %s", hp);
    } else {
        blog("OIDN: WARNING amdhip64_7.dll not loaded; shared images may fail");
    }

    char p[MAX_PATH];
    _snprintf_s(p, sizeof p, _TRUNCATE, "%s\\LibOpenImageDenoise.dll", g_OidnDir);
    char prevDir[MAX_PATH] = {0};
    DWORD prevN = GetDllDirectoryA(MAX_PATH, prevDir);
    SetDllDirectoryA(g_OidnDir);
    g_Oidn = LoadLibraryExA(p, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    SetDllDirectoryA(prevN ? prevDir : NULL);
    if (!g_Oidn) { blog("OIDN: load failed %s gle=%lu", p, GetLastError()); return 0; }
    pNewDevice = (PFN_oidnNewDevice)GetProcAddress(g_Oidn, "oidnNewDevice");
    pNewHIPDevice = (PFN_oidnNewHIPDevice)GetProcAddress(g_Oidn, "oidnNewHIPDevice");
    pRelDevice = (PFN_oidnXDevice)GetProcAddress(g_Oidn, "oidnReleaseDevice");
    pNewFilter = (PFN_oidnNewFilter)GetProcAddress(g_Oidn, "oidnNewFilter");
    pNewBuffer = (PFN_oidnNewBuffer)GetProcAddress(g_Oidn, "oidnNewBuffer");
    pNewBufferStorage = (PFN_oidnNewBufferWithStorage)GetProcAddress(g_Oidn, "oidnNewBufferWithStorage");
    pGetBufData = (PFN_oidnGetBufferData)GetProcAddress(g_Oidn, "oidnGetBufferData");
    pRelBuffer = (PFN_oidnXBuffer)GetProcAddress(g_Oidn, "oidnReleaseBuffer");
    pSetBufImg = (PFN_oidnSetFilterImage)GetProcAddress(g_Oidn, "oidnSetFilterImage");
    pSetImg = (PFN_oidnSetSharedFilterImage)GetProcAddress(g_Oidn, "oidnSetSharedFilterImage");
    pSetInt = (PFN_oidnSetFilterInt)GetProcAddress(g_Oidn, "oidnSetFilterInt");
    pSetBool = (PFN_oidnSetFilterBool)GetProcAddress(g_Oidn, "oidnSetFilterBool");
    pSetFloat = (PFN_oidnSetFilterFloat)GetProcAddress(g_Oidn, "oidnSetFilterFloat");
    pUnsetImg = (PFN_oidnUnsetFilterImage)GetProcAddress(g_Oidn, "oidnUnsetFilterImage");
    pGetInt = (PFN_oidnGetFilterInt)GetProcAddress(g_Oidn, "oidnGetFilterInt");
    pCommit = (PFN_oidnCommitFilter)GetProcAddress(g_Oidn, "oidnCommitFilter");
    pExec = (PFN_oidnExecuteFilter)GetProcAddress(g_Oidn, "oidnExecuteFilter");
    pCommitDevice = (PFN_oidnCommitDevice)GetProcAddress(g_Oidn, "oidnCommitDevice");
    pSyncDevice = (PFN_oidnSyncDevice)GetProcAddress(g_Oidn, "oidnSyncDevice");
    pRelFilter = (PFN_oidnXDevice)GetProcAddress(g_Oidn, "oidnReleaseFilter");
    pGetErr = (PFN_oidnGetError)GetProcAddress(g_Oidn, "oidnGetDeviceError");
    int ok = pNewDevice && pNewFilter && pSetImg && pCommit && pExec;
    blog("OIDN: loaded ok=%d hipdev=%d buf=%d bufimg=%d sync=%d setf=%d quality=%d cleanAux=%d scale=%.3f",
         ok, !!pNewHIPDevice, !!pNewBuffer, !!pSetBufImg, !!pSyncDevice, !!pSetFloat,
         g_OidnQuality, g_OidnCleanAux, g_OidnInputScale);
    return ok;
}
struct OidnInst {
    OIDNDevice dev;
    OIDNFilter filt;
    unsigned w, h;
    CUstream stream;
};

/* ================= SLOT IMPLEMENTATIONS ================= */

static const char* FXN_getErrorName(OptixResult r) { return err_name((int)r); }
static const char* FXN_getErrorString(OptixResult r) { return err_desc((int)r); }

static void args_context_create(const OptixDeviceContextOptions* o) {
    if (!o) { blog("  options=(null)"); return; }
    __try {
        blog("  options: logLevel=%d validation=%d cb=%p cbdata=%p",
            o->logCallbackLevel, (int)o->validationMode, (void*)o->logCallbackFunction, o->logCallbackData);
    } __except (EXCEPTION_EXECUTE_HANDLER) { blog("  options: <unreadable>"); }
}

static OptixResult FXN_ctxCreate(CUcontext from, const OptixDeviceContextOptions* o, OptixDeviceContext* out) {
    load_mode();
    blog("optixDeviceContextCreate fromCU=%p caller=%p", (void*)from, _ReturnAddress());
    args_context_create(o);
    if (o) {
        unsigned char raw[32] = {0};
        __try { memcpy(raw, o, sizeof(raw)); } __except (EXCEPTION_EXECUTE_HANDLER) {}
        char hex[80] = {0};
        for (int i = 0; i < 32; i++) sprintf_s(hex + i * 2, sizeof(hex) - i * 2, "%02x", raw[i]);
        blog("  raw options: %s", hex);
    }
    if (!out) return OPTIX_ERROR_INVALID_VALUE;
    void* h = g_new(MAGIC_CTX);
    *out = (OptixDeviceContext)h;
    if (g_Mode == M_CORE_V) {
        int ok = ghost_backend_v_init_probe();
        blog("  backendV: context device probe -> %d", ok);
    }
    return OPTIX_SUCCESS;
}
static OptixResult FXN_ctxDestroy(OptixDeviceContext c) {
    blog("optixDeviceContextDestroy ctx=%p caller=%p", (void*)c, _ReturnAddress());
    if (!g_check(c, MAGIC_CTX)) { blog("  BADHANDLE"); return OPTIX_ERROR_INVALID_VALUE; }
    /* Ownership audit at the OptiX context boundary.  Logging only. */
    ghost_backend_v_dump_exports("optixDeviceContextDestroy");
    gh_h_dump_imports("optixDeviceContextDestroy");
    gh_blog("BH-INTP: boundary seq=%u (VkDevice %p)", (unsigned)gIntpSeq, (void*)0);
    {
        char tb[8] = {0};
        if (GetEnvironmentVariableA("GHOST_CORE_C_TEARDOWN_IDLE", tb, sizeof(tb)) && tb[0] == '1')
            ghost_backend_v_teardown_idle();
    }
    /* NOTE: the CUDA-context generation reset is currently disabled; it did
       not fix the shell-path device loss and changed direct-render behaviour.
       Re-enable only with a clean GPU baseline. */
    g_free(c, MAGIC_CTX);
    return OPTIX_SUCCESS;
}
static OptixResult FXN_ctxGetProperty(OptixDeviceContext c, OptixDeviceProperty p, void* v, size_t sz) {
    blog("optixDeviceContextGetProperty ctx=%p prop=0x%x size=%zu", (void*)c, (unsigned)p, sz);
    if (!v) return OPTIX_ERROR_INVALID_VALUE;
    __try { memset(v, 0, sz); } __except (EXCEPTION_EXECUTE_HANDLER) { return OPTIX_ERROR_INVALID_VALUE; }
    /* report sane values for queried limits */
    if (sz == 4 && v) {
        unsigned val = 0;
        switch ((unsigned)p) {
            case 0x2001: val = 32; break;            /* max trace depth */
            case 0x2002: val = 2; break;             /* max traversable depth */
            case 0x2003: val = 0x7fffffffu; break;   /* max prims per GAS */
            case 0x2004: val = 0x7fffffffu; break;
            case 0x2005: val = 0; break;             /* rtcore version: none */
            case 0x2006: val = 0x7fffffffu; break;
            case 0x2007: val = 8; break;             /* instance vis mask bits */
            case 0x2008: val = 4096; break;
            case 0x2009: val = 0x7fffffffu; break;
            case 0x200A: val = 0; break;             /* SER unsupported */
            default: break;
        }
        __try { *(unsigned*)v = val; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    return OPTIX_SUCCESS;
}
static OptixResult FXN_setLogCb(OptixDeviceContext c, OptixLogCallback cb, void* d, unsigned lvl) {
    blog("optixDeviceContextSetLogCallback ctx=%p cb=%p lvl=%u", (void*)c, (void*)cb, lvl);
    return OPTIX_SUCCESS;
}
static OptixResult FXN_setCacheEn(OptixDeviceContext, int e) { blog("ctxSetCacheEnabled %d", e); return OPTIX_SUCCESS; }
static OptixResult FXN_setCacheLoc(OptixDeviceContext, const char* l) {
    char s[260] = {0}; peek_str(l, s, sizeof s);
    blog("ctxSetCacheLocation \"%s\"", s); return OPTIX_SUCCESS;
}
static OptixResult FXN_setCacheSz(OptixDeviceContext, size_t lo, size_t hi) { blog("ctxSetCacheDatabaseSizes %zu/%zu", lo, hi); return OPTIX_SUCCESS; }
static OptixResult FXN_getCacheEn(OptixDeviceContext, int* e) { if (e) __try { *e = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {} return OPTIX_SUCCESS; }
static OptixResult FXN_getCacheLoc(OptixDeviceContext, char* l, size_t sz) { if (l && sz) __try { l[0] = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {} return OPTIX_SUCCESS; }
static OptixResult FXN_getCacheSz(OptixDeviceContext, size_t* lo, size_t* hi) {
    if (lo) __try { *lo = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    if (hi) __try { *hi = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_SUCCESS;
}

/* ---- modules ---- */

static void log_module_opts(const OptixModuleCompileOptions* m, const OptixPipelineCompileOptions* p) {
    if (m) __try {
        blog("  moduleOpts: maxReg=%d opt=%d dbg=%d boundN=%u payloadTypes=%u",
            m->maxRegisterCount, (int)m->optLevel, (int)m->debugLevel, m->numBoundValues, m->numPayloadTypes);
        for (unsigned i = 0; i < m->numBoundValues && i < 16; i++) {
            const OptixModuleCompileBoundValueEntry* e = &m->boundValues[i];
            if (!e) break;
            char ann[96] = {0}; peek_str(e->annotation, ann, sizeof ann);
            blog("    bound[%u]: off=%zu size=%zu ann=\"%s\"", i, e->pipelineParamOffsetInBytes, e->sizeInBytes, ann);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { blog("  moduleOpts: <unreadable>"); }
    if (p) __try {
        char pname[128] = {0}; peek_str(p->pipelineLaunchParamsVariableName, pname, sizeof pname);
        blog("  pipeOpts: motion=%d travFlags=0x%x numPayload=%d numAttr=%d excFlags=0x%x paramsName=\"%s\" primTypes=0x%x opMicromaps=%d",
            p->usesMotionBlur, p->traversableGraphFlags, p->numPayloadValues, p->numAttributeValues,
            p->exceptionFlags, pname, p->usesPrimitiveTypeFlags, p->allowOpacityMicromaps);
    } __except (EXCEPTION_EXECUTE_HANDLER) { blog("  pipeOpts: <unreadable>"); }
}

static int looks_like_ptx_buf(const char* input, size_t sz) {
    char head[4096];
    size_t n = sz < sizeof(head) ? sz : sizeof(head);
    if (!peek(input, head, n)) return 0;
    return strstr(head, ".version") || strstr(head, ".target") || strstr(head, "// Generated");
}
static void dump_module_ptx(const char* input, size_t sz) {
    if (!input || !sz) return;
    static unsigned long long s_modseq = 0;
    InterlockedIncrement64((volatile LONGLONG*)&s_modseq);
    char fn[MAX_PATH];
    _snprintf_s(fn, sizeof fn, _TRUNCATE, "%s\\mod_%03llu.ptx", g_CapDir, s_modseq);
    FILE* f = fopen(fn, "wb");
    if (!f) return;
    __try { fwrite(input, 1, sz, f); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    fclose(f);
    blog("  PTX_DUMP %s (%zu bytes)", fn, sz);
}

static OptixResult module_create_common(OptixDeviceContext c, const OptixModuleCompileOptions* mo,
    const OptixPipelineCompileOptions* po, const char* input, size_t inputSize,
    char* logString, size_t* logStringSize, OptixModule* outMod, bool withTasks)
{
    load_mode();
    blog("optixModuleCreate%s ctx=%p input=%p size=%zu", withTasks ? "WithTasks" : "", (void*)c, (const void*)input, inputSize);
    if (!outMod) return OPTIX_ERROR_INVALID_VALUE;
    if (!input || !inputSize) { blog("  empty input"); *outMod = NULL; return OPTIX_ERROR_INVALID_VALUE; }
    log_module_opts(mo, po);
    int ptx = looks_like_ptx_buf(input, inputSize);
    blog("  content: %s", ptx ? "PTX" : "nvvm/other");
    if (g_Mode >= M_CAPTURE) dump_module_ptx(input, inputSize);
    /* intrinsic census in capture/core modes */
    if (g_Mode >= M_CAPTURE) {
        static const char* intr[] = {"_optix_trace", "_optix_get_payload", "_optix_set_payload",
            "_optix_traverse", "_optix_make_hitobj", "_optix_hitobj", "_optix_invoke", "_optix_reorder",
            "_optix_get_world_ray_origin", "_optix_get_primitive_index", "_optix_get_sbt", "_optix_report_intersection"};
        for (size_t k = 0; k < sizeof(intr)/sizeof(intr[0]); k++) {
            const char* at = input; unsigned cnt = 0;
            while (at && (at = strstr(at, intr[k]))) { cnt++; at += strlen(intr[k]); }
            if (cnt) blog("  intrinsic %s x%u", intr[k], cnt);
        }
    }
    struct GHandle* h = (struct GHandle*)g_new(MAGIC_MOD);
    h->p[0] = (void*)input; h->i[0] = (int64_t)inputSize;
    if ((g_Mode == M_CORE_H || g_Mode == M_CORE_C) && g_CoreHDryRun == 0) {
        void* rec = NULL;
        if (ghost_backend_h_module_create(input, inputSize, &rec)) {
            h->p[1] = rec;
            blog("  backendH: module recorded rec=%p", rec);
        } else blog("  backendH: rewrite failed");
    }
    if (g_Mode == M_CORE_V) {
        void* rec = NULL;
        if (ghost_backend_v_module_create(input, inputSize, &rec)) {
            h->p[2] = rec;
            blog("  backendV: module recorded rec=%p", rec);
        } else blog("  backendV: module record failed");
    }
    if (logString && logStringSize) __try { *logStringSize = 1; logString[0] = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    *outMod = (OptixModule)h;
    return OPTIX_SUCCESS;
}
static OptixResult FXN_modCreate(OptixDeviceContext c, const OptixModuleCompileOptions* mo,
    const OptixPipelineCompileOptions* po, const char* input, size_t sz, char* ls, size_t* lss, OptixModule* out)
{ return module_create_common(c, mo, po, input, sz, ls, lss, out, false); }
static OptixResult FXN_modCreateT(OptixDeviceContext c, const OptixModuleCompileOptions* mo,
    const OptixPipelineCompileOptions* po, const char* input, size_t sz, char* ls, size_t* lss, OptixModule* out, OptixTask* firstTask)
{
    OptixResult r = module_create_common(c, mo, po, input, sz, ls, lss, out, true);
    if (firstTask) {
        void* t = g_new(MAGIC_TASK);
        *firstTask = (OptixTask)t;
    }
    return r;
}
static OptixResult FXN_modState(OptixModule m, OptixModuleCompileState* s) {
    blog("optixModuleGetCompilationState m=%p", (void*)m);
    if (s) __try { *s = OPTIX_MODULE_COMPILE_STATE_COMPLETED; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_SUCCESS;
}
static OptixResult FXN_modDestroy(OptixModule m) { blog("optixModuleDestroy m=%p", (void*)m); g_free(m, MAGIC_MOD); return OPTIX_SUCCESS; }
static OptixResult FXN_builtinIS(OptixDeviceContext c, const OptixModuleCompileOptions* mo,
    const OptixPipelineCompileOptions* po, const OptixBuiltinISOptions* biso, OptixModule* out)
{
    blog("optixBuiltinISModuleGet ctx=%p", (void*)c);
    if (biso) __try {
        blog("  type=0x%x motion=%d flags=0x%x endcap=0x%x",
            (unsigned)biso->builtinISModuleType, biso->usesMotionBlur, biso->buildFlags, biso->curveEndcapFlags);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    if (!out) return OPTIX_ERROR_INVALID_VALUE;
    *out = (OptixModule)g_new(MAGIC_MOD);
    return OPTIX_SUCCESS;
}
static OptixResult FXN_taskExec(OptixTask t, OptixTask* add, unsigned maxAdd, unsigned* numAdd) {
    blog("optixTaskExecute t=%p maxAdd=%u", (void*)t, maxAdd);
    if (numAdd) __try { *numAdd = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_SUCCESS;
}

/* ---- program groups / pipelines ---- */

static const char* pgkind_name(unsigned k) {
    switch (k) {
        case 0x2421: return "RAYGEN"; case 0x2422: return "MISS"; case 0x2423: return "EXCEPTION";
        case 0x2424: return "HITGROUP"; case 0x2425: return "CALLABLES";
        default: return "?";
    }
}
static void safe_name(const char* s, char* dst, size_t n) { peek_str(s, dst, n); }

/* Recover Backend H's module record from a public OptixModule handle. */
static void* h_module_rec(void* mod) {
    struct GHandle* h = (struct GHandle*)mod;
    if (h && g_check(h, MAGIC_MOD)) return h->p[1];
    return NULL;
}

static OptixResult FXN_pgCreate(OptixDeviceContext c, const OptixProgramGroupDesc* d, unsigned num,
    const OptixProgramGroupOptions* o, char* ls, size_t* lss, OptixProgramGroup* out)
{
    blog("optixProgramGroupCreate ctx=%p count=%u", (void*)c, num);
    if (!out || !num || !d) return OPTIX_ERROR_INVALID_VALUE;
    bool coreh = (g_Mode == M_CORE_H || g_Mode == M_CORE_C);
    for (unsigned i = 0; i < num; i++) {
        char e1[96] = {0}, e2[96] = {0}, e3[96] = {0}, e4[96] = {0}, e5[96] = {0};
        __try {
            const OptixProgramGroupDesc* g = &d[i];
            unsigned k = (unsigned)g->kind;
            if (k == 0x2424u) {
                safe_name(g->hitgroup.entryFunctionNameCH, e1, sizeof e1);
                safe_name(g->hitgroup.entryFunctionNameAH, e2, sizeof e2);
                safe_name(g->hitgroup.entryFunctionNameIS, e3, sizeof e3);
                blog("  pg[%u] HITGROUP ch=\"%s\" ah=\"%s\" is=\"%s\"", i, e1, e2, e3);
            } else if (k == 0x2425u) {
                safe_name(g->callables.entryFunctionNameDC, e1, sizeof e1);
                safe_name(g->callables.entryFunctionNameCC, e2, sizeof e2);
                blog("  pg[%u] CALLABLES dc=\"%s\" cc=\"%s\"", i, e1, e2);
            } else {
                const OptixProgramGroupSingleModule* sm = &g->raygen;
                safe_name(sm->entryFunctionName, e1, sizeof e1);
                blog("  pg[%u] %s entry=\"%s\"", i, pgkind_name(k), e1);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { blog("  pg[%u]: <unreadable>", i); }
    }
    for (unsigned i = 0; i < num; i++) {
        struct GHandle* ph = (struct GHandle*)g_new(MAGIC_PG);
        if (coreh && d) {
            __try {
                const OptixProgramGroupDesc* gD = &d[i];
                unsigned kind = (unsigned)gD->kind;
                const char* en = nullptr;
                void* modRec = nullptr;
                if (kind == 0x2424) {
                    en = gD->hitgroup.entryFunctionNameCH;     /* CH is the default hit entry */
                    modRec = h_module_rec(gD->hitgroup.moduleCH);
                    if (!modRec) modRec = h_module_rec(gD->hitgroup.moduleAH);
                    if (!modRec) modRec = h_module_rec(gD->hitgroup.moduleIS);
                } else if (kind == 0x2425) {
                    en = gD->callables.entryFunctionNameDC;
                    modRec = h_module_rec(gD->callables.moduleDC);
                    if (!modRec) modRec = h_module_rec(gD->callables.moduleCC);
                } else if (kind == 0x2421 || kind == 0x2422 || kind == 0x2423) {
                    en = gD->raygen.entryFunctionName;
                    modRec = h_module_rec(gD->raygen.module);
                }
                void* pgh = NULL;
                ghost_backend_h_pg_create(kind, en, modRec, &pgh);
                if (pgh && kind == 0x2424u)
                    ghost_backend_h_pg_set_ah(pgh, gD->hitgroup.entryFunctionNameAH);
                if (pgh) ghost_backend_h_pg_link(ph, pgh);
                ph->p[1] = pgh;
            } __except (EXCEPTION_EXECUTE_HANDLER) {}
        }
        if (g_Mode == M_CORE_V && d) {
            const char* names[6] = { NULL, NULL, NULL, NULL, NULL, NULL };
            __try {
                const OptixProgramGroupDesc* gD = &d[i];
                unsigned kind = (unsigned)gD->kind;
                if (kind == 0x2424u) {                    /* HITGROUP */
                    names[1] = gD->hitgroup.entryFunctionNameCH;
                    names[2] = gD->hitgroup.entryFunctionNameAH;
                    names[3] = gD->hitgroup.entryFunctionNameIS;
                } else if (kind == 0x2425u) {             /* CALLABLES */
                    names[4] = gD->callables.entryFunctionNameDC;
                    names[5] = gD->callables.entryFunctionNameCC;
                } else {
                    names[0] = gD->raygen.entryFunctionName;
                }
                void* pgv = NULL;
                ghost_backend_v_pg_create(kind, names, NULL, &pgv);
                ph->p[2] = pgv;
            } __except (EXCEPTION_EXECUTE_HANDLER) {}
        }
        out[i] = (OptixProgramGroup)ph;
    }
    if (ls && lss) __try { *lss = 1; ls[0] = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_SUCCESS;
}
static OptixResult FXN_pgDestroy(OptixProgramGroup p) { blog("optixProgramGroupDestroy pg=%p", (void*)p); g_free(p, MAGIC_PG); return OPTIX_SUCCESS; }
static OptixResult FXN_pgStackSize(OptixProgramGroup p, OptixStackSizes* s, OptixPipeline pl) {
    blog("optixProgramGroupGetStackSize pg=%p", (void*)p);
    if (s) __try { s->cssRG = s->cssMS = s->cssCH = s->cssAH = s->cssIS = s->cssCC = s->dssDC = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_SUCCESS;
}
/* ABI 60 (OptiX 7.5) slot 20 takes only (programGroup, stackSizes). */
static OptixResult FXN_pgStackSize60(OptixProgramGroup p, OptixStackSizes* s) {
    return FXN_pgStackSize(p, s, NULL);
}
static OptixResult FXN_pipeCreate(OptixDeviceContext c, const OptixPipelineCompileOptions* po,
    const OptixPipelineLinkOptions* lo, const OptixProgramGroup* groups, unsigned nGroups,
    char* ls, size_t* lss, OptixPipeline* out)
{
    blog("optixPipelineCreate ctx=%p groups=%u", (void*)c, nGroups);
    if (po) __try {
        char nm[128] = {0}; peek_str(po->pipelineLaunchParamsVariableName, nm, sizeof nm);
        blog("  pipeOpts: trace payloadVals=%d attrVals=%d exc=0x%x trav=0x%x paramsName=\"%s\" primFlags=0x%x",
            po->numPayloadValues, po->numAttributeValues, po->exceptionFlags, po->traversableGraphFlags,
            nm, po->usesPrimitiveTypeFlags);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    if (lo) __try { blog("  linkOpts: maxTraceDepth=%u", lo->maxTraceDepth); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    if (!out) return OPTIX_ERROR_INVALID_VALUE;
    struct GHandle* h = (struct GHandle*)g_new(MAGIC_PIPE);
    h->i[0] = (int64_t)nGroups;
    if ((g_Mode == M_CORE_H || g_Mode == M_CORE_C) && groups && nGroups) {
        /* map our GHandle program-group records -> backend-h pg ordinals (plain C array
           so SEH unwinding rules stay simple; cap 1024 groups per pipeline) */
        unsigned ords[1024];
        unsigned cnt = 0;
        for (unsigned gi = 0; gi < nGroups && cnt < 1024; gi++) {
            unsigned v = ~0u;
            __try {
                struct GHandle* ph = (struct GHandle*)groups[gi];
                if (ph && ph->magic == MAGIC_PG && ph->p[1])
                    v = ghost_backend_h_pg_ordinal(ph->p[1]);
            } __except (EXCEPTION_EXECUTE_HANDLER) { v = ~0u; }
            ords[cnt++] = v;
        }
        void* pipe = NULL;
        ghost_backend_h_pipeline_create(ords, cnt, &pipe);
        h->p[1] = pipe;
        blog("  backendH: pipeline registered -> %p (groups=%u)", pipe, nGroups);
    }
    if (g_Mode == M_CORE_V && groups && nGroups) {
        unsigned ords[1024];
        unsigned cnt = 0;
        for (unsigned gi = 0; gi < nGroups && cnt < 1024; gi++) {
            unsigned v = ~0u;
            __try {
                struct GHandle* ph = (struct GHandle*)groups[gi];
                if (ph && ph->magic == MAGIC_PG && ph->p[2])
                    v = ghost_backend_v_pg_ordinal(ph->p[2]);
            } __except (EXCEPTION_EXECUTE_HANDLER) { v = ~0u; }
            ords[cnt++] = v;
        }
        void* vpipe = NULL;
        ghost_backend_v_pipeline_create(ords, cnt, &vpipe);
        h->p[2] = vpipe;
        blog("  backendV: pipeline registered -> %p (groups=%u)", vpipe, nGroups);
    }
    *out = (OptixPipeline)h;
    if (ls && lss) __try { *lss = 1; ls[0] = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_SUCCESS;
}
static OptixResult FXN_pipeDestroy(OptixPipeline p) { blog("optixPipelineDestroy p=%p", (void*)p); g_free(p, MAGIC_PIPE); return OPTIX_SUCCESS; }
static OptixResult FXN_pipeStack(OptixPipeline p, unsigned a, unsigned b, unsigned c2, unsigned d) {
    blog("optixPipelineSetStackSize p=%p trav=%u state=%u cont=%u maxDepth=%u", (void*)p, a, b, c2, d);
    return OPTIX_SUCCESS;
}

/* ---- accel ---- */

static void log_build_inputs(const OptixBuildInput* bi, unsigned n) {
    for (unsigned i = 0; i < n; i++) {
        __try {
            const OptixBuildInput* b = &bi[i];
            unsigned t = (unsigned)b->type;
            switch (t) {
                case 0x2141: { /* TRIANGLES */
                    const OptixBuildInputTriangleArray* ta = &b->triangleArray;
                    blog("  bi[%u] TRIANGLES verts=%u tris=%u vbufN vfmt=0x%x idxfmt=0x%x sbtRec=%u",
                        i, ta->numVertices, ta->numIndexTriplets, (unsigned)ta->vertexFormat,
                        (unsigned)ta->indexFormat, ta->numSbtRecords);
                    break; }
                case 0x2143: { /* INSTANCES */
                    const OptixBuildInputInstanceArray* ia = &b->instanceArray;
                    blog("  bi[%u] INSTANCES n=%u stride=%u ptr=%llu", i, ia->numInstances, ia->instanceStride, (unsigned long long)ia->instances);
                    break; }
                case 0x2142: {
                    const OptixBuildInputCustomPrimitiveArray* ca = &b->customPrimitiveArray;
                    blog("  bi[%u] CUSTOM_PRIMS n=%u stride=%u", i, ca->numPrimitives, ca->strideInBytes);
                    break; }
                case 0x2145: blog("  bi[%u] CURVES", i); break;
                case 0x2146: blog("  bi[%u] SPHERES", i); break;
                case 0x2144: blog("  bi[%u] INSTANCE_POINTERS n=%u", i, b->instanceArray.numInstances); break;
                default: blog("  bi[%u] type=0x%x", i, t); break;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { blog("  bi[%u]: <unreadable>", i); }
    }
}
static void our_bvh_sizes(const OptixBuildInput* bi, unsigned n, OptixAccelBufferSizes* out) {
    size_t prims = 0;
    for (unsigned i = 0; i < n; i++) {
        __try {
            const OptixBuildInput* b = &bi[i];
            if (b->type == 0x2141) prims += b->triangleArray.numIndexTriplets;
            else if (b->type == 0x2142) prims += b->customPrimitiveArray.numPrimitives;
            else if (b->type == 0x2143 || b->type == 0x2144) prims += b->instanceArray.numInstances;
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    /* deliberate ghost-side sizing, aligned 128 */
    uint64_t outSz = (prims * 24 + 4096 + 127) & ~127ULL;
    uint64_t tmpSz = (prims * 32 + 4096 + 127) & ~127ULL;
    out->outputSizeInBytes = (size_t)outSz;
    out->tempSizeInBytes = (size_t)tmpSz;
    out->tempUpdateSizeInBytes = (size_t)(tmpSz / 2);
}
static OptixResult FXN_accelUsage(OptixDeviceContext c, const OptixAccelBuildOptions* o,
    const OptixBuildInput* bi, unsigned n, OptixAccelBufferSizes* sizes)
{
    blog("optixAccelComputeMemoryUsage ctx=%p inputs=%u", (void*)c, n);
    if (!sizes) return OPTIX_ERROR_INVALID_VALUE;
    if (o) __try { blog("  accelOpts: flags=0x%x op=%u motionKeys=%u", o->buildFlags, (unsigned)o->operation, o->motionOptions.numKeys); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    log_build_inputs(bi, n);
    our_bvh_sizes(bi, n, sizes);
    blog("  -> out=%zu temp=%zu tempUpd=%zu", sizes->outputSizeInBytes, sizes->tempSizeInBytes, sizes->tempUpdateSizeInBytes);
    return OPTIX_SUCCESS;
}
static OptixResult FXN_accelBuild(OptixDeviceContext c, CUstream stm, const OptixAccelBuildOptions* o,
    const OptixBuildInput* bi, unsigned n, CUdeviceptr tmp, size_t tmpSz, CUdeviceptr out, size_t outSz,
    OptixTraversableHandle* outHandle, const OptixAccelEmitDesc* emit, unsigned emitN)
{
    blog("optixAccelBuild ctx=%p stream=%p inputs=%u tmp=%llu/%zu out=%llu/%zu",
        (void*)c, (void*)stm, n, (unsigned long long)tmp, tmpSz, (unsigned long long)out, outSz);
    if (o) __try { blog("  accelOpts: flags=0x%x op=%u motionKeys=%u", o->buildFlags, (unsigned)o->operation, o->motionOptions.numKeys); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    log_build_inputs(bi, n);
    if (!outHandle) return OPTIX_ERROR_INVALID_VALUE;
    struct GHandle* acc = (struct GHandle*)g_new(MAGIC_ACC);
    acc->p[0] = (void*)(uintptr_t)out; acc->i[0] = (int64_t)outSz; acc->i[1] = (int64_t)n;
    /* Backend H: register this accel source with the device-side builder */
    if ((g_Mode == M_CORE_H || g_Mode == M_CORE_C) && bi && n) {
        __try {
            const OptixBuildInput* b = &bi[0];
            int isIAS = (b->type == 0x2143 || b->type == 0x2144);
            unsigned long long vPtr = 0, auxPtr = 0; unsigned nA = 0, nB = 0;
            unsigned vs = 0, is_ = 0;
            if (b->type == 0x2141) {  /* TRIANGLES */
                const OptixBuildInputTriangleArray* ta = &b->triangleArray;
                vPtr = (unsigned long long)ta->vertexBuffers ? (unsigned long long)ta->vertexBuffers[0] : 0;
                auxPtr = (unsigned long long)ta->indexBuffer;
                nA = ta->numVertices; nB = ta->numIndexTriplets;
                vs = ta->vertexStrideInBytes; is_ = ta->indexStrideInBytes;
            } else if (isIAS) {
                vPtr = (unsigned long long)b->instanceArray.instances;
                nA = b->instanceArray.numInstances;
                is_ = b->instanceArray.instanceStride;
                if (!is_) is_ = 80;  /* OptiX default: sizeof(OptixInstance) */
            } else if (b->type == 0x2142) {
                vPtr = (unsigned long long)b->customPrimitiveArray.aabbBuffers ? (unsigned long long)b->customPrimitiveArray.aabbBuffers[0] : 0;
                nA = b->customPrimitiveArray.numPrimitives;
            }
            void* rec = NULL;
            ghost_backend_h_accel_register(isIAS, vPtr, auxPtr, nA, nB, vs, is_,
                                           (unsigned long long)(uintptr_t)acc, &rec);
            acc->p[1] = rec;
        } __except (EXCEPTION_EXECUTE_HANDLER) { blog("  backendH: accel register fault"); }
    }
    if (g_Mode == M_CORE_C) {
        /* Backend C builds the Vulkan mirror lazily on the launch thread from
           H's device copies (gh_c_ensure_v_accels).  Building here would run
           on Cycles' many BLAS threads, concurrently with ZLUDA/HIP work, and
           has been observed to lose the device. */
    }
    if (g_Mode == M_CORE_V && bi && n) {
        unsigned bf = 0;
        if (o) __try { bf = o->buildFlags; } __except (EXCEPTION_EXECUTE_HANDLER) {}
        void* vrec = NULL;
        int bv_ok = 0;
        __try { bv_ok = ghost_backend_v_accel_build(bi, n, bf, &vrec); } __except (EXCEPTION_EXECUTE_HANDLER) { blog("  backendV: accel build fault"); }
        if (bv_ok) {
            acc->p[2] = vrec;
            *outHandle = (OptixTraversableHandle)(uintptr_t)vrec;   /* V-owned public handle */
            blog("  backendV: accel built rec=%p (prims unknown-at-host)", vrec);
        } else {
            blog("  backendV: accel build failed");
            *outHandle = (OptixTraversableHandle)(uintptr_t)acc;   /* fall back to registry handle */
        }
        return OPTIX_SUCCESS;
    }
    if (g_Mode == M_SOFTWARE && bi && n) {
        /* Backend S: snapshot triangle geometry for the CPU tracer. The public
           handle stays the registry GHandle so optixTrace-style handles and
           compact/relocate round-trips keep working. */
        void* srec = NULL;
        int ok = 0;
        __try { ok = ghost_backend_s_accel_build(bi, n, (unsigned long long)(uintptr_t)acc, &srec); }
        __except (EXCEPTION_EXECUTE_HANDLER) { blog("  backendS: accel build fault"); }
        if (!ok) {
            blog("  backendS: accel build failed -> NOT_SUPPORTED");
            *outHandle = (OptixTraversableHandle)(uintptr_t)acc;
            return OPTIX_ERROR_NOT_SUPPORTED;
        }
        acc->p[3] = srec;
        *outHandle = (OptixTraversableHandle)(uintptr_t)acc;
        return OPTIX_SUCCESS;
    }
    *outHandle = (OptixTraversableHandle)(uintptr_t)acc;
    if (emit) {
        for (unsigned i = 0; i < emitN; i++) {
            __try {
                unsigned t = (unsigned)emit[i].type;
                unsigned long long dst = (unsigned long long)emit[i].result;
                blog("  emit[%u] type=%u result=%llu", i, t, dst);
                if (dst && t == 0x2182) { /* OPTIX_PROPERTY_TYPE_AABBS: float[6] */
                    float box[6] = { -1.0e6f, -1.0e6f, -1.0e6f, 1.0e6f, 1.0e6f, 1.0e6f };
                    int rc = -1;
                    if (gcu_init() && gcu.cuMemcpyHtoD_v2)
                        rc = gcu.cuMemcpyHtoD_v2((GcuDevPtr)dst, box, sizeof(box));
                    gh_blog("BH: AABB write dst=%llu rc=%d", dst, rc);
                } else if (dst && t == 0x2181) { /* OPTIX_PROPERTY_TYPE_COMPACTED_SIZE */
                    size_t sz = outSz;
                    int rc = -1;
                    if (gcu_init() && gcu.cuMemcpyHtoD_v2)
                        rc = gcu.cuMemcpyHtoD_v2((GcuDevPtr)dst, &sz, sizeof(sz));
                    gh_blog("BH: compacted-size write dst=%llu rc=%d", dst, rc);
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {}
        }
    }
    return OPTIX_SUCCESS;
}
static OptixResult FXN_relocInfo(OptixDeviceContext c, OptixTraversableHandle h, OptixRelocationInfo* info) {
    blog("optixAccelGetRelocationInfo ctx=%p handle=%llu", (void*)c, (unsigned long long)h);
    if (!info) return OPTIX_ERROR_INVALID_VALUE;
    __try { for (int i = 0; i < 4; i++) info->info[i] = 0x47484F5354u + i; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_SUCCESS;
}
static OptixResult FXN_relocCompat(OptixDeviceContext c, const OptixRelocationInfo* info, int* compat) {
    blog("optixCheckRelocationCompatibility");
    if (compat) __try { *compat = 1; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_SUCCESS;
}
static OptixResult FXN_relocate(OptixDeviceContext c, CUstream s, const OptixRelocationInfo* info,
    const OptixRelocateInput* inputs, size_t nInputs, CUdeviceptr tgt, size_t tgtSz, OptixTraversableHandle* outHandle)
{
    blog("optixAccelRelocate inputs=%zu target=%llu/%zu", nInputs, (unsigned long long)tgt, tgtSz);
    if (!outHandle) return OPTIX_ERROR_INVALID_VALUE;
    struct GHandle* acc = (struct GHandle*)g_new(MAGIC_ACC);
    *outHandle = (OptixTraversableHandle)(uintptr_t)acc;
    return OPTIX_SUCCESS;
}
static OptixResult FXN_compact(OptixDeviceContext c, CUstream s, OptixTraversableHandle in,
    CUdeviceptr out, size_t outSz, OptixTraversableHandle* outHandle)
{
    blog("optixAccelCompact in=%llu out=%llu/%zu", (unsigned long long)in, (unsigned long long)out, outSz);
    if (!outHandle) return OPTIX_ERROR_INVALID_VALUE;
    if (g_Mode == M_CORE_V) {
        void* vout = NULL;
        if (ghost_backend_v_accel_compact((void*)(uintptr_t)in, &vout)) {
            *outHandle = (OptixTraversableHandle)(uintptr_t)vout;
            return OPTIX_SUCCESS;
        }
        blog("  backendV: compact failed -> NOT_SUPPORTED");
        return OPTIX_ERROR_NOT_SUPPORTED;
    }
    /* Keep the original registry handle: backend H resolves GAS records by
       matching this handle against its accel table.  Creating a new handle
       here would break instance-child and device_bvh lookups. */
    *outHandle = in;
    return OPTIX_SUCCESS;
}
static OptixResult FXN_emitProp(OptixDeviceContext c, CUstream s, OptixTraversableHandle h, const OptixAccelEmitDesc* prop) {
    blog("optixAccelEmitProperty handle=%llu", (unsigned long long)h);
    if (prop) __try { blog("  emit type=%u result=%llu", (unsigned)prop->type, (unsigned long long)prop->result); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_SUCCESS;
}
static OptixResult FXN_ptrToTrav(OptixDeviceContext onDev, CUdeviceptr p, OptixTraversableType t, OptixTraversableHandle* out) {
    blog("optixConvertPointerToTraversableHandle dev=%p ptr=%llu type=%u", (void*)onDev, (unsigned long long)p, (unsigned)t);
    if (!out) return OPTIX_ERROR_INVALID_VALUE;
    __try { *out = (OptixTraversableHandle)p; } __except (EXCEPTION_EXECUTE_HANDLER) { return OPTIX_ERROR_INVALID_VALUE; }
    return OPTIX_SUCCESS;
}

/* ---- micromaps (unsupported but loud) ---- */

static OptixResult FXN_ommUsage(OptixDeviceContext c, const void* bi, void* sizes) {
    blog("optixOpacityMicromapArrayComputeMemoryUsage ctx=%p -> NOT_SUPPORTED", (void*)c);
    if (sizes) __try { memset(sizes, 0, sizeof(OptixMicromapBufferSizes)); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_ERROR_NOT_SUPPORTED;
}
static OptixResult FXN_ommBuild(OptixDeviceContext c, CUstream s, const void* bi, const void* bufs) {
    blog("optixOpacityMicromapArrayBuild ctx=%p -> NOT_SUPPORTED", (void*)c);
    return OPTIX_ERROR_NOT_SUPPORTED;
}
static OptixResult FXN_ommRelocInfo(OptixDeviceContext c, CUdeviceptr arr, void* info) { blog("optixOpacityMicromapArrayGetRelocInfo -> NOT_SUPPORTED"); return OPTIX_ERROR_NOT_SUPPORTED; }
static OptixResult FXN_ommReloc(OptixDeviceContext c, CUstream s, const void* info, CUdeviceptr t, size_t n) { blog("optixOpacityMicromapArrayRelocate -> NOT_SUPPORTED"); return OPTIX_ERROR_NOT_SUPPORTED; }
static OptixResult FXN_dmmUsage(OptixDeviceContext c, const void* bi, void* sizes) { blog("optixDisplacementMicromapArrayComputeMemoryUsage -> NOT_SUPPORTED"); 
    if (sizes) __try { memset(sizes, 0, sizeof(OptixMicromapBufferSizes)); } __except (EXCEPTION_EXECUTE_HANDLER) {} return OPTIX_ERROR_NOT_SUPPORTED; }
static OptixResult FXN_dmmBuild(OptixDeviceContext c, CUstream s, const void* bi, const void* bufs) { blog("optixDisplacementMicromapArrayBuild -> NOT_SUPPORTED"); return OPTIX_ERROR_NOT_SUPPORTED; }

/* ---- SBT ---- */

static OptixResult FXN_sbtPack(OptixProgramGroup pg, void* out) {
    blog("optixSbtRecordPackHeader pg=%p", (void*)pg);
    if (!out) return OPTIX_ERROR_INVALID_VALUE;
    __try {
        unsigned char* w = (unsigned char*)out;
        const char magic[8] = {'G','H','O','S','T','S','B','T'};
        memcpy(w, magic, 8);
        memset(w + 8, 0, 24);
        /* full 64-bit pg handle at bytes [8..16) — backends resolve the program
           group unambiguously at launch; bytes [16..32) are reserved/zero. */
        uint64_t pgPtr = (uint64_t)(uintptr_t)pg;
        memcpy(w + 8, &pgPtr, 8);
    } __except (EXCEPTION_EXECUTE_HANDLER) { return OPTIX_ERROR_INVALID_VALUE; }
    return OPTIX_SUCCESS;
}

/* ---- launch ---- */

static void log_sbt(const OptixShaderBindingTable* s) {
    if (!s) { blog("  sbt=(null)"); return; }
    __try {
        blog("  sbt: raygen=%llu exc=%llu miss=%llu(stride=%u,n=%u) hit=%llu(stride=%u,n=%u) call=%llu(stride=%u,n=%u)",
            (unsigned long long)s->raygenRecord, (unsigned long long)s->exceptionRecord,
            (unsigned long long)s->missRecordBase, s->missRecordStrideInBytes, s->missRecordCount,
            (unsigned long long)s->hitgroupRecordBase, s->hitgroupRecordStrideInBytes, s->hitgroupRecordCount,
            (unsigned long long)s->callablesRecordBase, s->callablesRecordStrideInBytes, s->callablesRecordCount);
    } __except (EXCEPTION_EXECUTE_HANDLER) { blog("  sbt: <unreadable>"); }
}

static OptixResult FXN_launch(OptixPipeline pipe, CUstream stm, CUdeviceptr params, size_t paramsSz,
    const OptixShaderBindingTable* sbt, unsigned w, unsigned h, unsigned depth)
{
    load_mode(); /* lazy mode refresh for phased/multi-context processes */
    blog("optixLaunch pipe=%p stream=%p params=%llu/%zu grid=%ux%ux%u",
        (void*)pipe, (void*)stm, (unsigned long long)params, paramsSz, w, h, depth);
    log_sbt(sbt);
    if (params && g_Mode >= M_CAPTURE) {
        unsigned char head[64] = {0};
        if (peek((const void*)(uintptr_t)params, head, paramsSz < 64 ? paramsSz : 64)) {
            char hx[256]; hexdump(hx, sizeof hx, head, paramsSz < 64 ? paramsSz : 64);
            blog("  params[0..%zu]: %s", paramsSz < 64 ? paramsSz : 64, hx);
        }
    }
    if (g_Mode == M_CORE_H || g_Mode == M_CORE_C) {
        if (g_Mode == M_CORE_C) {
            static int coreCLogged = 0;
            if (!coreCLogged) {
                coreCLogged = 1;
                blog("  core-c: gather (H) -> Vulkan ray query (V) -> commit (H) enabled");
            }
            ghost_backend_h_enable_c(1);
        }
        if (g_CoreHDryRun) { blog("  core-h DRYRUN -> SUCCESS (no GPU)"); return OPTIX_SUCCESS; }
        struct GHandle* ph = (struct GHandle*)pipe;
        if (!g_check(ph, MAGIC_PIPE) || !ph->p[1]) { blog("  core-h: bad pipeline handle"); return OPTIX_ERROR_INVALID_VALUE; }
        unsigned long long rgB=0, missB=0, hitB=0; unsigned mStr=0,mCnt=0,hStr=0,hCnt=0;
        if (sbt) __try {
            rgB   = (unsigned long long)sbt->raygenRecord;
            missB = (unsigned long long)sbt->missRecordBase; mStr = sbt->missRecordStrideInBytes; mCnt = sbt->missRecordCount;
            hitB  = (unsigned long long)sbt->hitgroupRecordBase; hStr = sbt->hitgroupRecordStrideInBytes; hCnt = sbt->hitgroupRecordCount;
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
        return ghost_backend_h_launch(ph->p[1], (unsigned long long)params, paramsSz, w, h, depth,
                                      rgB, missB, mStr, mCnt, hitB, hStr, hCnt)
               ? OPTIX_SUCCESS : OPTIX_ERROR_LAUNCH_FAILURE;
    }
    if (g_Mode == M_CORE_V) {
        /* decode SBT + route through Backend V (Vulkan RT). */
        struct GHandle* ph = (struct GHandle*)pipe;
        if (!g_check(ph, MAGIC_PIPE)) { blog("  core-v: bad pipeline"); return OPTIX_ERROR_INVALID_VALUE; }
        char se[8] = {0};
        static int selftestDone = 0;
        if (!selftestDone && GetEnvironmentVariableA("GHOST_CORE_V_SELFTEST", se, sizeof se) && se[0] == '1') {
            selftestDone = 1;
            blog("  core-v: running selftest (GHOST_CORE_V_SELFTEST=1)");
            int r = ghost_backend_v_selftest();
            blog("  core-v: selftest -> %d", r);
        }
        unsigned long long missB = 0, hitB = 0, callB = 0, rgB = 0, excB = 0;
        unsigned mStr = 0, mCnt = 0, hStr = 0, hCnt = 0, cStr = 0, cCnt = 0;
        if (sbt) __try {
            rgB = (unsigned long long)sbt->raygenRecord; excB = (unsigned long long)sbt->exceptionRecord;
            missB = (unsigned long long)sbt->missRecordBase; mStr = sbt->missRecordStrideInBytes; mCnt = sbt->missRecordCount;
            hitB  = (unsigned long long)sbt->hitgroupRecordBase; hStr = sbt->hitgroupRecordStrideInBytes; hCnt = sbt->hitgroupRecordCount;
            callB = (unsigned long long)sbt->callablesRecordBase; cStr = sbt->callablesRecordStrideInBytes; cCnt = sbt->callablesRecordCount;
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
        void* vpipe = NULL;
        __try { vpipe = ph->p[2]; } __except (EXCEPTION_EXECUTE_HANDLER) {}
        int ok = ghost_backend_v_launch(vpipe, (unsigned long long)params, paramsSz, w, h, depth,
                rgB, excB, missB, mStr, mCnt, hitB, hStr, hCnt, callB, cStr, cCnt);
        return ok ? OPTIX_SUCCESS : OPTIX_ERROR_NOT_SUPPORTED;
    }
    if (g_Mode == M_SOFTWARE) {
        /* Backend S: real CPU ray tracing. The launch-params block starts with a
           GhostSoftLaunchParams (see ghost_soft_launch.h); geometry was captured
           by optixAccelBuild above. */
        int ok = ghost_backend_s_launch((unsigned long long)params, paramsSz, w, h, depth);
        return ok ? OPTIX_SUCCESS : OPTIX_ERROR_LAUNCH_FAILURE;
    }
    blog("  -> NOT_SUPPORTED (no device backend active)");
    return OPTIX_ERROR_NOT_SUPPORTED;
}

/* ---- denoiser (Backend D, real path through OIDN) ---- */

/* --- CUDA driver helpers: only 2D copies + stream sync + tiny memsets.
       No allocations and no host staging: OIDN buffers are device-resident.
       Only the synchronous copy is used: Ghost's nvcuda shim exports
       cuMemcpy2DAsync_v2 with a single argument (the real API takes the
       stream too), so calling it would hand ZLUDA a garbage stream.  The
       copy is one tile per invoke and OIDN execute is blocking anyway. --- */
typedef int (WINAPI *PFN_cuMemcpy2D_v2)(const void*);
typedef int (WINAPI *PFN_cuStreamSynchronize)(void*);
typedef int (WINAPI *PFN_cuMemsetD32_v2)(CUdeviceptr, unsigned int, size_t);

typedef struct GhostMemcpy2D {
    size_t srcXInBytes;
    size_t srcY;
    int    srcMemoryType;   /* CU_MEMORYTYPE_DEVICE = 2 */
    const void* srcHost;
    CUdeviceptr srcDevice;
    void*  srcArray;
    size_t srcPitch;

    size_t dstXInBytes;
    size_t dstY;
    int    dstMemoryType;
    void*  dstHost;
    CUdeviceptr dstDevice;
    void*  dstArray;
    size_t dstPitch;

    size_t WidthInBytes;
    size_t Height;
} GhostMemcpy2D;

static HMODULE g_Cu = NULL;
static int g_CuTried = 0;
static PFN_cuMemcpy2D_v2 pMemcpy2D;
static PFN_cuStreamSynchronize pStreamSync;
static PFN_cuMemsetD32_v2 pMemsetD32;

static int cu_ensure() {
    if (g_Cu) return 1;
    if (g_CuTried) return 0;
    g_CuTried = 1;
    HMODULE h = GetModuleHandleA("nvcuda.dll");
    if (!h) {
        char dir[MAX_PATH] = {0};
        ghost_self_dir(dir, sizeof dir);
        if (dir[0]) {
            char p[MAX_PATH];
            _snprintf_s(p, sizeof p, _TRUNCATE, "%snvcuda.dll", dir);
            h = LoadLibraryExA(p, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
        }
    }
    if (!h) h = LoadLibraryA("nvcuda.dll");
    g_Cu = h;
    if (!g_Cu) { blog("DEN: nvcuda load failed gle=%lu", GetLastError()); return 0; }
    pMemcpy2D = (PFN_cuMemcpy2D_v2)GetProcAddress(g_Cu, "cuMemcpy2D_v2");
    if (!pMemcpy2D) pMemcpy2D = (PFN_cuMemcpy2D_v2)GetProcAddress(g_Cu, "cuMemcpy2D");
    pStreamSync = (PFN_cuStreamSynchronize)GetProcAddress(g_Cu, "cuStreamSynchronize");
    pMemsetD32 = (PFN_cuMemsetD32_v2)GetProcAddress(g_Cu, "cuMemsetD32_v2");
    if (!pMemsetD32) pMemsetD32 = (PFN_cuMemsetD32_v2)GetProcAddress(g_Cu, "cuMemsetD32");
    blog("DEN: cuda helper copy=%d sync=%d memset=%d", !!pMemcpy2D, !!pStreamSync, !!pMemsetD32);
    return pMemcpy2D != NULL;
}

static int gpu_copy2d(CUstream stream, CUdeviceptr dst, size_t dstPitch,
                      CUdeviceptr src, size_t srcPitch,
                      size_t srcX, size_t srcY, size_t dstX, size_t dstY,
                      size_t widthBytes, size_t height)
{
    if (!widthBytes || !height || !cu_ensure()) return 0;
    GhostMemcpy2D m;
    memset(&m, 0, sizeof m);
    m.srcMemoryType = 2; m.srcDevice = src; m.srcPitch = srcPitch;
    m.srcXInBytes = srcX; m.srcY = srcY;
    m.dstMemoryType = 2; m.dstDevice = dst; m.dstPitch = dstPitch;
    m.dstXInBytes = dstX; m.dstY = dstY;
    m.WidthInBytes = widthBytes; m.Height = height;
    if (!pMemcpy2D) return 0;
    return pMemcpy2D(&m) == 0;
}

static int cu_stream_sync(CUstream s) {
    if (!cu_ensure() || !pStreamSync) return 0;
    return pStreamSync(s) == 0;
}

struct GDen {
    uint32_t magic; uint32_t kind; void* self; void* p[8]; int64_t i[8]; double f; char txt[512];
    OIDNDevice dev;
    OIDNFilter filt;
    int modelKind;
    int guideAlbedo, guideNormal, denoiseAlpha;
    unsigned maxW, maxH;
    CUstream stream;
    int devUsesStream;
    CUdeviceptr state; size_t stateBytes;
    CUdeviceptr scratch; size_t scratchBytes;
    unsigned w, h;
    void* tmpBuf;             /* OIDNBuffer with device storage */
    size_t tmpBytes;
    size_t tmpPixStride;
    unsigned tileOverlap, tileAlign;
    int64_t invokes;
    int loggedTemporal, loggedUpscale, loggedAov, loggedBlend, loggedFmt, loggedCopy, loggedGuide;
};

/* OIDN execute is host-blocking and the device/filter/temp are shared, so
   serialise invokes when Kit denoises tiles from several worker threads. */
static CRITICAL_SECTION g_DenLock;
static volatile LONG g_DenLockInit = 0;
static void den_lock_ensure() {
    if (InterlockedCompareExchange(&g_DenLockInit, 1, 0) == 0) {
        InitializeCriticalSection(&g_DenLock);
        InterlockedExchange(&g_DenLockInit, 2);
    } else {
        while (InterlockedCompareExchange(&g_DenLockInit, 2, 2) != 2) Sleep(0);
    }
}

static LONG g_DenInvokeLog = 0;
static int den_log_now() {
    LONG n = InterlockedIncrement(&g_DenInvokeLog);
    return n <= 8 || (n % 600) == 0;
}

static const char* den_model_name(int k) {
    switch (k) {
        case OPTIX_DENOISER_MODEL_KIND_LDR:             return "LDR";
        case OPTIX_DENOISER_MODEL_KIND_HDR:             return "HDR";
        case OPTIX_DENOISER_MODEL_KIND_AOV:             return "AOV";
        case OPTIX_DENOISER_MODEL_KIND_TEMPORAL:        return "TEMPORAL";
        case OPTIX_DENOISER_MODEL_KIND_TEMPORAL_AOV:    return "TEMPORAL_AOV";
        case OPTIX_DENOISER_MODEL_KIND_UPSCALE2X:       return "UPSCALE2X";
        case OPTIX_DENOISER_MODEL_KIND_TEMPORAL_UPSCALE2X: return "TEMPORAL_UPSCALE2X";
        default: return "?";
    }
}

static size_t optix_pixel_bytes(unsigned f) {
    switch (f) {
        case 0x220a: return 2;   /* HALF1 */
        case 0x2207: return 4;   /* HALF2 */
        case 0x2201: return 6;   /* HALF3 */
        case 0x2202: return 8;   /* HALF4 */
        case 0x220b: return 4;   /* FLOAT1 */
        case 0x2208: return 8;   /* FLOAT2 */
        case 0x2203: return 12;  /* FLOAT3 */
        case 0x2204: return 16;  /* FLOAT4 */
        case 0x2205: return 3;   /* UCHAR3 */
        case 0x2206: return 4;   /* UCHAR4 */
        default: return 0;
    }
}

static int den_img(const OptixImage2D* src, OptixImage2D* dst) {
    if (!src) return 0;
    memset(dst, 0, sizeof(*dst));
    if (!peek(src, dst, sizeof(*dst))) return 0;
    return dst->data && dst->width && dst->height;
}

static OptixResult den_copy_region(CUstream stream, const OptixImage2D* in,
                                   const OptixImage2D* out, unsigned offX, unsigned offY)
{
    size_t ipb = optix_pixel_bytes(in->format);
    size_t opb = optix_pixel_bytes(out->format);
    if (!ipb || !opb || ipb != opb) {
        static int once = 0;
        if (!once) { once = 1; blog("  passthrough: unsupported fmt in=0x%x out=0x%x", in->format, out->format); }
        return OPTIX_SUCCESS;
    }
    size_t inPitch = in->rowStrideInBytes ? in->rowStrideInBytes : (size_t)in->width * ipb;
    size_t outPitch = out->rowStrideInBytes ? out->rowStrideInBytes : (size_t)out->width * opb;
    if (offX >= in->width || offY >= in->height) return OPTIX_SUCCESS;
    unsigned w = out->width, h = out->height;
    if (w > in->width - offX) w = in->width - offX;
    if (h > in->height - offY) h = in->height - offY;
    if (!w || !h) return OPTIX_SUCCESS;
    if (out->pixelStrideInBytes && out->pixelStrideInBytes != opb) {
        static int once = 0;
        if (!once) { once = 1; blog("  passthrough: padded output pixels unsupported"); }
        return OPTIX_SUCCESS;
    }
    if (!gpu_copy2d(stream, out->data, outPitch, in->data, inPitch,
                    (size_t)offX * ipb, offY, 0, 0, (size_t)w * ipb, h)) {
        static int once = 0;
        if (!once) { once = 1; blog("  passthrough: cuMemcpy2D failed"); }
    }
    return OPTIX_SUCCESS;
}

/* A 1-3 channel OIDN view of an OptiX image.  OptiX FLOAT4/HALF4 is bound as
   3-channel with the original 4-channel pixel stride, so OIDN reads only RGB
   and never touches the alpha bytes. */
struct DenView {
    int oidnf;
    size_t pixBytes;     /* native OptiX pixel size */
    size_t pixStride;    /* bytes between pixels in memory */
    size_t rowStride;    /* bytes between rows in memory */
};

static int den_view(const OptixImage2D* im, struct DenView* v) {
    size_t pb = optix_pixel_bytes((unsigned)im->format);
    if (!pb) return 0;
    size_t ps = im->pixelStrideInBytes ? im->pixelStrideInBytes : pb;
    size_t rs = im->rowStrideInBytes ? im->rowStrideInBytes : (size_t)im->width * ps;
    if (ps < pb || rs < ps) return 0;
    switch (im->format) {
        case 0x2203: v->oidnf = G_OIDN_FMT_FLOAT3; break; /* FLOAT3 */
        case 0x2204: v->oidnf = G_OIDN_FMT_FLOAT3; break; /* FLOAT4 -> RGB */
        case 0x2201: v->oidnf = G_OIDN_FMT_HALF3;  break; /* HALF3 */
        case 0x2202: v->oidnf = G_OIDN_FMT_HALF3;  break; /* HALF4 -> RGB */
        case 0x2208: v->oidnf = G_OIDN_FMT_FLOAT2; break; /* FLOAT2 */
        case 0x2207: v->oidnf = G_OIDN_FMT_HALF2;  break; /* HALF2 */
        case 0x220b: v->oidnf = G_OIDN_FMT_FLOAT1; break; /* FLOAT1 */
        case 0x220a: v->oidnf = G_OIDN_FMT_HALF1;  break; /* HALF1 */
        default: return 0;
    }
    v->pixBytes = pb;
    v->pixStride = ps;
    v->rowStride = rs;
    return 1;
}

static void den_bind(struct GDen* g, const char* name, const OptixImage2D* im, const struct DenView* v) {
    if (!pSetImg) return;
    pSetImg(g->filt, name, (void*)(uintptr_t)im->data, v->oidnf,
            im->width, im->height, 0, v->pixStride, v->rowStride);
}

static int den_bind_guide(struct GDen* g, const char* name, const OptixImage2D* im,
                          unsigned w, unsigned h)
{
    struct DenView v;
    if (!im || !im->data || im->width != w || im->height != h || !den_view(im, &v)) {
        if (im && im->data && !g->loggedGuide) {
            g->loggedGuide = 1;
            blog("  guide %s skipped: %ux%u fmt=0x%x (tile %ux%u)",
                 name, im->width, im->height, (unsigned)im->format, w, h);
        }
        if (pUnsetImg) pUnsetImg(g->filt, name);
        return 0;
    }
    den_bind(g, name, im, &v);
    return 1;
}

static int den_ensure_tmp(struct GDen* g, size_t bytes) {
    if (g->tmpBuf && g->tmpBytes >= bytes) return 1;
    if (g->tmpBuf && pRelBuffer) {
        if (pSyncDevice) pSyncDevice(g->dev);
        pRelBuffer(g->tmpBuf);
        g->tmpBuf = NULL;
        g->tmpBytes = 0;
    }
    void* buf = NULL;
    if (pNewBufferStorage) buf = pNewBufferStorage(g->dev, bytes, G_OIDN_STORAGE_DEVICE);
    if (!buf && pNewBuffer) buf = pNewBuffer(g->dev, bytes);
    if (!buf) { blog("  OIDN output temp alloc failed (%zu bytes)", bytes); return 0; }
    g->tmpBuf = buf;
    g->tmpBytes = bytes;
    blog("  OIDN output temp %zu bytes buf=%p", bytes, buf);
    return 1;
}

static int den_lazy_init(struct GDen* g, CUstream stream) {
    if (g->filt) return 1;
    if (!oidn_ensure()) return 0;
    /* Use the default HIP stream: Kit may issue tiles from several CUDA
       streams, and the shim explicitly synchronises the caller stream before
       every execute and after every core copy.  A fixed stream keeps the
       OIDN graph independent of which worker thread submitted the tile. */
    OIDNDevice dev = (OIDNDevice)pNewDevice(4);
    if (!dev) {
        const char* m = NULL;
        if (pGetErr) pGetErr(NULL, &m);
        blog("OIDN: HIP device create failed (%s)", m ? m : "?");
        return 0;
    }
    /* oidnNewDevice loads the HIP device plugin.  It must bind the exact
       amdhip64_7.dll instance that ZLUDA uses; a second copy has a different
       allocation map and rejects every shared image. */
    {
        HMODULE h7 = GetModuleHandleA("amdhip64_7.dll");
        if (h7 && g_Hip7 && h7 != g_Hip7) {
            char pa[MAX_PATH] = {0}, pb[MAX_PATH] = {0};
            GetModuleFileNameA(g_Hip7, pa, MAX_PATH);
            GetModuleFileNameA(h7, pb, MAX_PATH);
            blog("OIDN: WARNING HIP runtime instance changed (%s -> %s); shared images will fail", pa, pb);
        } else if (h7 && !g_Hip7) {
            g_Hip7 = h7;
        }
    }
    if (pCommitDevice) pCommitDevice(dev);
    const char* emsg = NULL;
    if (pGetErr) {
        OIDNError e = pGetErr(dev, &emsg);
        if (e != 0) {
            blog("OIDN: device commit error=%d msg=%s", (int)e, emsg ? emsg : "?");
            if (pRelDevice) pRelDevice(dev);
            return 0;
        }
    }
    OIDNFilter filt = (OIDNFilter)pNewFilter(dev, "RT");
    if (!filt) {
        if (pGetErr) pGetErr(dev, &emsg);
        blog("OIDN: oidnNewFilter(RT) failed (%s)", emsg ? emsg : "?");
        if (pRelDevice) pRelDevice(dev);
        return 0;
    }
    g->dev = dev;
    g->filt = filt;
    g->stream = stream;
    g->tileOverlap = 64;
    g->tileAlign = 1;
    if (pGetInt) {
        int ov = pGetInt(filt, "tileOverlap");
        int al = pGetInt(filt, "tileAlignment");
        if (ov > 0 && ov <= 256) g->tileOverlap = (unsigned)ov;
        if (al > 0 && al <= 256) g->tileAlign = (unsigned)al;
    }
    blog("OIDN: ready dev=%p filter=%p stream=%p sharedStream=0 quality=%d overlap=%u align=%u",
         (void*)dev, (void*)filt, (void*)stream, g_OidnQuality, g->tileOverlap, g->tileAlign);
    return 1;
}

static void den_release(struct GDen* g) {
    if (g->dev && pSyncDevice) pSyncDevice(g->dev);
    if (g->tmpBuf && pRelBuffer) { pRelBuffer(g->tmpBuf); g->tmpBuf = NULL; }
    if (g->filt && pRelFilter) { pRelFilter(g->filt); g->filt = NULL; }
    if (g->dev && pRelDevice) { pRelDevice(g->dev); g->dev = NULL; }
}

static OptixResult FXN_denCreate(OptixDeviceContext ctx, OptixDenoiserModelKind kind, const OptixDenoiserOptions* opts, OptixDenoiser* out) {
    load_mode(); /* honor env switches between calls (tests change mode mid-process) */
    blog("optixDenoiserCreate ctx=%p kind=0x%x (%s)", (void*)ctx, (unsigned)kind, den_model_name((int)kind));
    if (!out) return OPTIX_ERROR_INVALID_VALUE;
    struct GDen* g = (struct GDen*)calloc(1, sizeof(struct GDen));
    if (!g) return OPTIX_ERROR_HOST_OUT_OF_MEMORY;
    g->magic = MAGIC_DEN; g->self = g; g->modelKind = (int)kind;
    __try {
        if (opts) {
            g->guideAlbedo = (int)opts->guideAlbedo;
            g->guideNormal = (int)opts->guideNormal;
            g->denoiseAlpha = (int)opts->denoiseAlpha;
        }
        blog("  opts: guideAlbedo=%d guideNormal=%d alpha=%d",
             g->guideAlbedo, g->guideNormal, g->denoiseAlpha);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    log_init();
    EnterCriticalSection(&g_LogLock);
    if (g_RegCount < 4096) g_Registry[g_RegCount++] = (struct GHandle*)g;
    LeaveCriticalSection(&g_LogLock);
    *out = (OptixDenoiser)g;
    /* OIDN is created lazily on the first invoke; a missing OIDN runtime
       degrades to a GPU copy-through instead of breaking the renderer. */
    return OPTIX_SUCCESS;
}
static void den_unregister(struct GDen* g) {
    log_init();
    EnterCriticalSection(&g_LogLock);
    for (int i = 0; i < g_RegCount; i++) if (g_Registry[i] == (struct GHandle*)g) g_Registry[i] = NULL;
    LeaveCriticalSection(&g_LogLock);
}
static OptixResult FXN_denDestroy(OptixDenoiser d) {
    blog("optixDenoiserDestroy d=%p", (void*)d);
    if (!d) return OPTIX_SUCCESS;
    struct GDen* g = (struct GDen*)d;
    __try {
        if (g->magic == MAGIC_DEN && g->self == g) {
            den_lock_ensure();
            EnterCriticalSection(&g_DenLock);
            den_release(g);
            LeaveCriticalSection(&g_DenLock);
            den_unregister(g);
            g->magic = 0xDEAD0000u;
            free(g);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_SUCCESS;
}
static OptixResult FXN_denMem(const OptixDenoiser d, unsigned w, unsigned h, OptixDenoiserSizes* sizes) {
    blog("optixDenoiserComputeMemoryResources d=%p maxWH=%ux%u", (void*)d, w, h);
    if (!sizes) return OPTIX_ERROR_INVALID_VALUE;
    struct GDen* g = (struct GDen*)d;
    unsigned overlap = 64;
    int valid = 0;
    __try { valid = (g && g->magic == MAGIC_DEN); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    if (valid) {
        den_lock_ensure();
        EnterCriticalSection(&g_DenLock);
        if (!g->filt) den_lazy_init(g, NULL);
        if (g->tileOverlap) overlap = g->tileOverlap;
        __try { g->maxW = w; g->maxH = h; } __except (EXCEPTION_EXECUTE_HANDLER) {}
        LeaveCriticalSection(&g_DenLock);
    }
    unsigned long long pix = (unsigned long long)w * h;
    __try {
        /* The app allocates these but the OIDN path ignores them; the real
           denoiser state lives in the OIDN device and its cached temp. */
        sizes->stateSizeInBytes = (size_t)(pix * 4 + 4096);
        sizes->withOverlapScratchSizeInBytes = (size_t)(pix * 8 + 65536);
        sizes->withoutOverlapScratchSizeInBytes = (size_t)(pix * 4 + 65536);
        sizes->overlapWindowSizeInPixels = overlap;
        sizes->computeAverageColorSizeInBytes = 256;
        sizes->computeIntensitySizeInBytes = 256;
        sizes->internalGuideLayerPixelSizeInBytes = 16;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return OPTIX_ERROR_INVALID_VALUE; }
    blog("  -> overlap=%u state=%zu scratch+%zu", overlap, sizes->stateSizeInBytes,
         sizes->withOverlapScratchSizeInBytes);
    return OPTIX_SUCCESS;
}
static OptixResult FXN_denSetup(OptixDenoiser d, CUstream stream, unsigned w, unsigned h,
    CUdeviceptr state, size_t stateBytes, CUdeviceptr scratch, size_t scratchBytes)
{
    blog("optixDenoiserSetup d=%p stream=%p %ux%u state=%llu/%zu scratch=%llu/%zu",
        (void*)d, (void*)stream, w, h, (unsigned long long)state, stateBytes,
        (unsigned long long)scratch, scratchBytes);
    struct GDen* g = (struct GDen*)d;
    __try {
        if (g->magic == MAGIC_DEN) {
            g->stream = stream; g->w = w; g->h = h;
            g->state = state; g->stateBytes = stateBytes;
            g->scratch = scratch; g->scratchBytes = scratchBytes;
            den_lock_ensure();
            EnterCriticalSection(&g_DenLock);
            den_lazy_init(g, stream);
            LeaveCriticalSection(&g_DenLock);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_SUCCESS;
}
static int gpu_copy2d_sync(CUstream stream, CUdeviceptr dst, size_t dstPitch,
                           CUdeviceptr src, size_t srcPitch,
                           size_t srcX, size_t srcY, size_t dstX, size_t dstY,
                           size_t widthBytes, size_t height)
{
    if (!widthBytes || !height || !cu_ensure()) return 0;
    GhostMemcpy2D m;
    memset(&m, 0, sizeof m);
    m.srcMemoryType = 2; m.srcDevice = src; m.srcPitch = srcPitch;
    m.srcXInBytes = srcX; m.srcY = srcY;
    m.dstMemoryType = 2; m.dstDevice = dst; m.dstPitch = dstPitch;
    m.dstXInBytes = dstX; m.dstY = dstY;
    m.WidthInBytes = widthBytes; m.Height = height;
    /* cuMemcpy2D_v2 is host-blocking, so the tile is complete on return. */
    if (!pMemcpy2D) return 0;
    return pMemcpy2D(&m) == 0;
}

static OptixResult den_invoke_common(struct GDen* g, CUstream stream,
    const OptixDenoiserParams* params, const OptixDenoiserGuideLayer* guide,
    const OptixDenoiserLayer* layers, unsigned nLayers, unsigned offX, unsigned offY)
{
    if (!g || !layers || nLayers == 0) return OPTIX_SUCCESS;

    /* Temporal/AOV/upscale models: OIDN's RT filter is spatial RGB only.
       Non-beauty layers are copied on the GPU so every output stays valid. */
    for (unsigned i = 1; i < nLayers; i++) {
        __try { den_copy_region(stream, &layers[i].input, &layers[i].output, offX, offY); }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }

    OptixImage2D in, out;
    struct DenView vin, vout;
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    memset(&vin, 0, sizeof vin);
    memset(&vout, 0, sizeof vout);
    int usable = 0;
    __try {
        usable = den_img(&layers[0].input, &in) && den_img(&layers[0].output, &out) &&
                 den_view(&in, &vin) && den_view(&out, &vout) &&
                 (vin.oidnf == G_OIDN_FMT_FLOAT3 || vin.oidnf == G_OIDN_FMT_HALF3) &&
                 in.format == out.format && vin.pixStride == vout.pixStride;
    } __except (EXCEPTION_EXECUTE_HANDLER) { usable = 0; }

    if (!usable) {
        if (!g->loggedFmt) {
            g->loggedFmt = 1;
            blog("  layer0 passthrough: in fmt=0x%x out fmt=0x%x (OIDN needs matching 1-3ch views)",
                 (unsigned)in.format, (unsigned)out.format);
        }
        __try { den_copy_region(stream, &layers[0].input, &layers[0].output, offX, offY); }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
        return OPTIX_SUCCESS;
    }

    unsigned inW = in.width, inH = in.height;
    unsigned outW = out.width, outH = out.height;
    if (offX >= inW || offY >= inH) return OPTIX_SUCCESS;
    if (outW > inW - offX) outW = inW - offX;
    if (outH > inH - offY) outH = inH - offY;
    if (!outW || !outH) return OPTIX_SUCCESS;

    float blend = 0.0f;
    if (params) __try { blend = params->blendFactor; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    if (blend != 0.0f && !g->loggedBlend) {
        g->loggedBlend = 1;
        blog("  blendFactor=%.3f (OIDN has no blend; output is fully denoised)", blend);
    }

    den_lock_ensure();
    EnterCriticalSection(&g_DenLock);
    if (!den_lazy_init(g, stream)) {
        LeaveCriticalSection(&g_DenLock);
        __try { den_copy_region(stream, &layers[0].input, &layers[0].output, offX, offY); }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
        return OPTIX_SUCCESS;
    }

    int hdr = (g->modelKind == OPTIX_DENOISER_MODEL_KIND_HDR ||
               g->modelKind == OPTIX_DENOISER_MODEL_KIND_AOV ||
               g->modelKind == OPTIX_DENOISER_MODEL_KIND_TEMPORAL ||
               g->modelKind == OPTIX_DENOISER_MODEL_KIND_TEMPORAL_AOV ||
               g->modelKind == OPTIX_DENOISER_MODEL_KIND_UPSCALE2X ||
               g->modelKind == OPTIX_DENOISER_MODEL_KIND_TEMPORAL_UPSCALE2X);
    int srgb = (g->modelKind == OPTIX_DENOISER_MODEL_KIND_LDR);

    /* Guides: match the input tile dimensions exactly. */
    if (guide) {
        __try {
            den_bind_guide(g, "albedo", &guide->albedo, inW, inH);
            den_bind_guide(g, "normal", &guide->normal, inW, inH);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            if (pUnsetImg) { pUnsetImg(g->filt, "albedo"); pUnsetImg(g->filt, "normal"); }
        }
    } else {
        if (pUnsetImg) { pUnsetImg(g->filt, "albedo"); pUnsetImg(g->filt, "normal"); }
    }

    if (pSetBool) {
        pSetBool(g->filt, "hdr", hdr);
        pSetBool(g->filt, "srgb", srgb);
        pSetBool(g->filt, "cleanAux", g_OidnCleanAux);
    }
    if (pSetInt) {
        int q = (g_OidnQuality == 1) ? 4 : (g_OidnQuality == 2) ? 5 : (g_OidnQuality == 3) ? 6 : 0;
        pSetInt(g->filt, "quality", q);
    }
    if (pSetFloat) pSetFloat(g->filt, "inputScale", g_OidnInputScale);

    int isFloat = (vin.oidnf >= G_OIDN_FMT_FLOAT1 && vin.oidnf <= G_OIDN_FMT_FLOAT4);
    size_t elem = isFloat ? 4 : 2;
    int direct = (inW == outW && inH == outH && offX == 0 && offY == 0);
    unsigned char* tmp = NULL;
    size_t tmpRow = 0, tpx = vout.pixStride;
    int wantSeed = (vout.pixBytes > 3 * elem);  /* RGBA: preserve alpha/padding */

    if (!direct) {
        tmpRow = (size_t)inW * tpx;
        size_t tmpBytes = tmpRow * inH;
        if (!pSetBufImg || !pGetBufData || !den_ensure_tmp(g, tmpBytes)) {
            LeaveCriticalSection(&g_DenLock);
            __try { den_copy_region(stream, &layers[0].input, &layers[0].output, offX, offY); }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
            return OPTIX_SUCCESS;
        }
        tmp = (unsigned char*)pGetBufData(g->tmpBuf);
        if (!tmp) {
            if (!g->loggedCopy) { g->loggedCopy = 1; blog("  OIDN temp has no device pointer; passthrough"); }
            LeaveCriticalSection(&g_DenLock);
            __try { den_copy_region(stream, &layers[0].input, &layers[0].output, offX, offY); }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
            return OPTIX_SUCCESS;
        }
        g->tmpPixStride = tpx;
        if (wantSeed && cu_stream_sync(stream)) {
            gpu_copy2d_sync(stream, (CUdeviceptr)tmp, tmpRow, in.data, vin.rowStride,
                            0, 0, 0, 0, (size_t)inW * tpx, inH);
        }
        pSetBufImg(g->filt, "output", g->tmpBuf, vin.oidnf, inW, inH, 0, tpx, tmpRow);
    } else {
        g->tmpPixStride = 0;
        den_bind(g, "output", &out, &vout);
    }
    den_bind(g, "color", &in, &vin);

    pCommit(g->filt);
    cu_stream_sync(stream);          /* input/guide writes must be complete */
    pExec(g->filt);

    const char* emsg = NULL;
    int err = 0;
    if (pGetErr) err = (int)pGetErr(g->dev, &emsg);
    if (err != 0) {
        blog("  OIDN error=%d msg=%s (in=%ux%u out=%ux%u off=%u,%u)",
             err, emsg ? emsg : "?", inW, inH, outW, outH, offX, offY);
        LeaveCriticalSection(&g_DenLock);
        __try { den_copy_region(stream, &layers[0].input, &layers[0].output, offX, offY); }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
        return OPTIX_SUCCESS;
    }

    if (!direct && tmp) {
        int ok = gpu_copy2d_sync(stream, out.data, vout.rowStride, (CUdeviceptr)tmp, tmpRow,
                                 (size_t)offX * tpx, offY, 0, 0,
                                 (size_t)outW * tpx, outH);
        if (!ok && !g->loggedCopy) {
            g->loggedCopy = 1;
            blog("  core copy failed (out=%llu pitch=%zu tmp=%p) off=%u,%u %ux%u",
                 (unsigned long long)out.data, vout.rowStride, tmp, offX, offY, outW, outH);
        }
    }
    g->invokes++;
    LeaveCriticalSection(&g_DenLock);

    if (den_log_now()) {
        blog("  OIDN exec OK #%lld %s %ux%u->%ux%u off=%u,%u hdr=%d scale=%.3f",
             (long long)g->invokes, den_model_name(g->modelKind), inW, inH, outW, outH,
             offX, offY, hdr, g_OidnInputScale);
    }
    return OPTIX_SUCCESS;
}

/* One-shot layout dump for temporal models.  OIDN has no temporal filter, so
   for now TEMPORAL/TEMPORAL_AOV are served by the spatial RT filter.  Whether
   that is safe depends on how the app uses previousOutput: if input and
   previousOutput alias, the app is feeding denoised pixels back as input and a
   stateless filter can accumulate bias (the "slowly turns blue" symptom).
   Log the pointer relationships once so the next run answers that question
   without copying any pixels off the GPU. */
static void den_log_temporal(struct GDen* g, const OptixDenoiserParams* params,
    const OptixDenoiserGuideLayer* guide, const OptixDenoiserLayer* layers, unsigned nLayers)
{
    if (!g || g->loggedTemporal || !layers || nLayers == 0) return;
    if (g->modelKind != OPTIX_DENOISER_MODEL_KIND_TEMPORAL &&
        g->modelKind != OPTIX_DENOISER_MODEL_KIND_TEMPORAL_AOV &&
        g->modelKind != OPTIX_DENOISER_MODEL_KIND_TEMPORAL_UPSCALE2X) return;
    g->loggedTemporal = 1;
    __try {
        const OptixDenoiserLayer* L = &layers[0];
        unsigned long long in = (unsigned long long)L->input.data;
        unsigned long long out = (unsigned long long)L->output.data;
        unsigned long long prev = (unsigned long long)L->previousOutput.data;
        blog("  temporal layout: in=%llu out=%llu prevOut=%llu (in==out=%d in==prev=%d out==prev=%d)",
             in, out, prev, in == out, in == prev, out == prev);
        blog("  temporal layer0: in fmt=0x%x %ux%u pitch=%zu | prevOut fmt=0x%x %ux%u pitch=%zu | out fmt=0x%x %ux%u pitch=%zu",
             (unsigned)L->input.format, L->input.width, L->input.height, (size_t)L->input.rowStrideInBytes,
             (unsigned)L->previousOutput.format, L->previousOutput.width, L->previousOutput.height,
             (size_t)L->previousOutput.rowStrideInBytes,
             (unsigned)L->output.format, L->output.width, L->output.height, (size_t)L->output.rowStrideInBytes);
        if (guide) {
            blog("  temporal guides: albedo=%llu/0x%x normal=%llu/0x%x flow=%llu/0x%x prevInt=%llu/0x%x outInt=%llu/0x%x trust=%llu",
                 (unsigned long long)guide->albedo.data, (unsigned)guide->albedo.format,
                 (unsigned long long)guide->normal.data, (unsigned)guide->normal.format,
                 (unsigned long long)guide->flow.data, (unsigned)guide->flow.format,
                 (unsigned long long)guide->previousOutputInternalGuideLayer.data,
                 (unsigned)guide->previousOutputInternalGuideLayer.format,
                 (unsigned long long)guide->outputInternalGuideLayer.data,
                 (unsigned)guide->outputInternalGuideLayer.format,
                 (unsigned long long)guide->flowTrustworthiness.data);
        }
        if (params) {
            blog("  temporal params: hdrIntensity=%llu blend=%.3f",
                 (unsigned long long)(params->hdrIntensity), params->blendFactor);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

static OptixResult FXN_denInvoke(OptixDenoiser d, CUstream stream, const OptixDenoiserParams* params,
    CUdeviceptr state, size_t stateBytes, const OptixDenoiserGuideLayer* guide,
    const OptixDenoiserLayer* layers, unsigned nLayers, unsigned offX, unsigned offY,
    CUdeviceptr scratch, size_t scratchBytes)
{
    struct GDen* g = (struct GDen*)d;
    __try { if (!g || g->magic != MAGIC_DEN || g->self != g) { blog("  BADHANDLE"); return OPTIX_ERROR_INVALID_VALUE; } }
    __except (EXCEPTION_EXECUTE_HANDLER) { return OPTIX_ERROR_INVALID_VALUE; }
    if (den_log_now()) {
        blog("optixDenoiserInvoke d=%p stream=%p layers=%u off=%u,%u state=%llu/%zu scratch=%llu/%zu",
             (void*)d, (void*)stream, nLayers, offX, offY,
             (unsigned long long)state, stateBytes, (unsigned long long)scratch, scratchBytes);
    }
    den_log_temporal(g, params, guide, layers, nLayers);
    return den_invoke_common(g, stream, params, guide, layers, nLayers, offX, offY);
}

static OptixResult FXN_denZero(CUstream s, CUdeviceptr out, size_t dwords, const char* what) {
    if (!out || !dwords) return OPTIX_SUCCESS;
    int rc = -1;
    if (cu_ensure() && pMemsetD32) rc = pMemsetD32(out, 0, dwords);
    if (rc != 0) {
        static int once = 0;
        if (!once) { once = 1; blog("  %s: GPU zero failed rc=%d", what, rc); }
    }
    return OPTIX_SUCCESS;
}
static OptixResult FXN_denIntensity(OptixDenoiser d, CUstream s, const OptixImage2D* img, CUdeviceptr out, CUdeviceptr scr, size_t scrn) {
    /* OIDN auto-exposes internally with a per-frame constant inputScale, so a
       zero intensity is the correct neutral value for the tiled path. */
    return FXN_denZero(s, out, 1, "ComputeIntensity");
}
static OptixResult FXN_denAvgColor(OptixDenoiser d, CUstream s, const OptixImage2D* img, CUdeviceptr out, CUdeviceptr scr, size_t scrn) {
    return FXN_denZero(s, out, 3, "ComputeAverageColor");
}
static OptixResult FXN_denUserModel(OptixDeviceContext c, const void* data, size_t sz, OptixDenoiser* out) {
    blog("optixDenoiserCreateWithUserModel ctx=%p data=%p size=%zu -> NOT_SUPPORTED", (void*)c, data, sz);
    if (out) *out = NULL;
    return OPTIX_ERROR_NOT_SUPPORTED;
}

/* ---- ABI 41 (OptiX 7.2) denoiser thunks ---------------------------------
   The ABI 41 table has 38 slots and its denoiser entry points have different
   signatures from the ABI 87 table:
     optixDenoiserCreate(context, options, out)          (no model kind)
     optixDenoiserSetModel(handle, kind, data, size)
     optixDenoiserInvoke(handle, stream, params, state, stateSize,
                         inputLayers, numInputLayers, offX, offY,
                         outputLayer, scratch, scratchSize)
   Passing the ABI 87 functions here would make Octane write through the
   wrong argument as an out-pointer and crash during scene preparation. */
static OptixResult FXN_denCreate41(OptixDeviceContext ctx, const OptixDenoiserOptions* opts, OptixDenoiser* out) {
    blog("optixDenoiserCreate(ABI41) ctx=%p opts=%p", (void*)ctx, (void*)opts);
    /* Model kind is selected later through optixDenoiserSetModel; start with HDR. */
    return FXN_denCreate(ctx, OPTIX_DENOISER_MODEL_KIND_HDR, opts, out);
}
static OptixResult FXN_denSetModel41(OptixDenoiser d, OptixDenoiserModelKind kind, void* data, size_t sz) {
    blog("optixDenoiserSetModel(ABI41) d=%p kind=0x%x data=%p size=%zu", (void*)d, (unsigned)kind, data, sz);
    struct GDen* g = (struct GDen*)d;
    __try { if (g && g->magic == MAGIC_DEN) g->modelKind = (int)kind; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return OPTIX_SUCCESS;
}
static OptixResult FXN_denInvoke41(OptixDenoiser d, CUstream stream, const OptixDenoiserParams* params,
    CUdeviceptr state, size_t stateBytes, const OptixImage2D* inputLayers, unsigned numInputLayers,
    unsigned offX, unsigned offY, const OptixImage2D* outputLayer,
    CUdeviceptr scratch, size_t scratchBytes)
{
    struct GDen* g = (struct GDen*)d;
    __try { if (!g || g->magic != MAGIC_DEN || g->self != g) { blog("  BADHANDLE"); return OPTIX_ERROR_INVALID_VALUE; } }
    __except (EXCEPTION_EXECUTE_HANDLER) { return OPTIX_ERROR_INVALID_VALUE; }
    if (den_log_now()) {
        blog("optixDenoiserInvoke(ABI41) d=%p stream=%p layers=%u out=%p off=%u,%u state=%llu/%zu scratch=%llu/%zu",
             (void*)d, (void*)stream, numInputLayers, (void*)outputLayer, offX, offY,
             (unsigned long long)state, stateBytes, (unsigned long long)scratch, scratchBytes);
    }
    if (numInputLayers == 0 || !inputLayers || !outputLayer) return OPTIX_SUCCESS;
    OptixDenoiserLayer L;
    memset(&L, 0, sizeof L);
    __try {
        L.input = inputLayers[0];
        L.output = *outputLayer;
        L.type = OPTIX_DENOISER_AOV_TYPE_BEAUTY;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return OPTIX_ERROR_INVALID_VALUE; }
    return den_invoke_common(g, stream, params, NULL, &L, 1, offX, offY);
}

/* ================= TABLE ASSEMBLY ================= */

static void fill_table(OptixFunctionTable* t) {
    memset(t, 0, sizeof(*t));
    t->optixGetErrorName = &FXN_getErrorName;
    t->optixGetErrorString = &FXN_getErrorString;
    t->optixDeviceContextCreate = &FXN_ctxCreate;
    t->optixDeviceContextDestroy = &FXN_ctxDestroy;
    t->optixDeviceContextGetProperty = &FXN_ctxGetProperty;
    t->optixDeviceContextSetLogCallback = &FXN_setLogCb;
    t->optixDeviceContextSetCacheEnabled = &FXN_setCacheEn;
    t->optixDeviceContextSetCacheLocation = &FXN_setCacheLoc;
    t->optixDeviceContextSetCacheDatabaseSizes = &FXN_setCacheSz;
    t->optixDeviceContextGetCacheEnabled = &FXN_getCacheEn;
    t->optixDeviceContextGetCacheLocation = &FXN_getCacheLoc;
    t->optixDeviceContextGetCacheDatabaseSizes = &FXN_getCacheSz;
    t->optixModuleCreate = &FXN_modCreate;
    t->optixModuleCreateWithTasks = &FXN_modCreateT;
    t->optixModuleGetCompilationState = &FXN_modState;
    t->optixModuleDestroy = &FXN_modDestroy;
    t->optixBuiltinISModuleGet = &FXN_builtinIS;
    t->optixTaskExecute = &FXN_taskExec;
    t->optixProgramGroupCreate = &FXN_pgCreate;
    t->optixProgramGroupDestroy = &FXN_pgDestroy;
    t->optixProgramGroupGetStackSize = &FXN_pgStackSize;
    t->optixPipelineCreate = &FXN_pipeCreate;
    t->optixPipelineDestroy = &FXN_pipeDestroy;
    t->optixPipelineSetStackSize = &FXN_pipeStack;
    t->optixAccelComputeMemoryUsage = &FXN_accelUsage;
    t->optixAccelBuild = &FXN_accelBuild;
    t->optixAccelGetRelocationInfo = &FXN_relocInfo;
    t->optixCheckRelocationCompatibility = &FXN_relocCompat;
    t->optixAccelRelocate = &FXN_relocate;
    t->optixAccelCompact = &FXN_compact;
    t->optixAccelEmitProperty = &FXN_emitProp;
    t->optixConvertPointerToTraversableHandle = &FXN_ptrToTrav;
    t->optixOpacityMicromapArrayComputeMemoryUsage = (PFN_optixOpacityMicromapArrayComputeMemoryUsage)&FXN_ommUsage;
    t->optixOpacityMicromapArrayBuild = (PFN_optixOpacityMicromapArrayBuild)&FXN_ommBuild;
    t->optixOpacityMicromapArrayGetRelocationInfo = (PFN_optixOpacityMicromapArrayGetRelocationInfo)&FXN_ommRelocInfo;
    t->optixOpacityMicromapArrayRelocate = (PFN_optixOpacityMicromapArrayRelocate)&FXN_ommReloc;
    t->optixDisplacementMicromapArrayComputeMemoryUsage = (PFN_optixDisplacementMicromapArrayComputeMemoryUsage)&FXN_dmmUsage;
    t->optixDisplacementMicromapArrayBuild = (PFN_optixDisplacementMicromapArrayBuild)&FXN_dmmBuild;
    t->optixSbtRecordPackHeader = &FXN_sbtPack;
    t->optixLaunch = &FXN_launch;
    t->optixDenoiserCreate = &FXN_denCreate;
    t->optixDenoiserDestroy = &FXN_denDestroy;
    t->optixDenoiserComputeMemoryResources = &FXN_denMem;
    t->optixDenoiserSetup = &FXN_denSetup;
    t->optixDenoiserInvoke = &FXN_denInvoke;
    t->optixDenoiserComputeIntensity = &FXN_denIntensity;
    t->optixDenoiserComputeAverageColor = &FXN_denAvgColor;
    t->optixDenoiserCreateWithUserModel = &FXN_denUserModel;
}

/* ABI 2002 is OTOY's 4-slot extension probe.  We don't know its signatures;
   return harmless success and log the caller if it is ever invoked. */
static const char* mod_name_for(void* addr, char* buf, size_t n) {
    HMODULE m = NULL;
    buf[0] = 0;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)addr, &m) && m)
        GetModuleFileNameA(m, buf, (DWORD)n);
    return buf;
}
static int abi2002_stub(int slot, void* ret, void* a, void* b, void* c, void* d) {
    char mn[MAX_PATH] = {0};
    mod_name_for(ret, mn, sizeof(mn));
    blog("ABI-2002 slot=%d caller=%p (%s) a=%p b=%p c=%p d=%p",
         slot, ret, mn, a, b, c, d);
    return 0;
}
#define DEF2002(N) static int FXN_abi2002_##N(void* a, void* b, void* c, void* d) { \
    return abi2002_stub(N, _ReturnAddress(), a, b, c, d); }
DEF2002(0) DEF2002(1) DEF2002(2) DEF2002(3)

/* ABI 41 / OptiX 7.2: 38 slots.  Order differs from ABI 87 from slot 12
   onward (module API was reworked in 7.4), and the denoiser signatures are
   different, so this table cannot reuse the ABI 87 struct. */
static void fill_table_abi41(void** t) {
    memset(t, 0, 38 * sizeof(void*));
    t[0]  = (void*)&FXN_getErrorName;
    t[1]  = (void*)&FXN_getErrorString;
    t[2]  = (void*)&FXN_ctxCreate;
    t[3]  = (void*)&FXN_ctxDestroy;
    t[4]  = (void*)&FXN_ctxGetProperty;
    t[5]  = (void*)&FXN_setLogCb;
    t[6]  = (void*)&FXN_setCacheEn;
    t[7]  = (void*)&FXN_setCacheLoc;
    t[8]  = (void*)&FXN_setCacheSz;
    t[9]  = (void*)&FXN_getCacheEn;
    t[10] = (void*)&FXN_getCacheLoc;
    t[11] = (void*)&FXN_getCacheSz;
    t[12] = (void*)&FXN_modCreate;      /* optixModuleCreateFromPTX */
    t[13] = (void*)&FXN_modDestroy;
    t[14] = (void*)&FXN_builtinIS;
    t[15] = (void*)&FXN_pgCreate;
    t[16] = (void*)&FXN_pgDestroy;
    t[17] = (void*)&FXN_pgStackSize;
    t[18] = (void*)&FXN_pipeCreate;
    t[19] = (void*)&FXN_pipeDestroy;
    t[20] = (void*)&FXN_pipeStack;
    t[21] = (void*)&FXN_accelUsage;
    t[22] = (void*)&FXN_accelBuild;
    t[23] = (void*)&FXN_relocInfo;
    t[24] = (void*)&FXN_relocCompat;
    t[25] = (void*)&FXN_relocate;
    t[26] = (void*)&FXN_compact;
    t[27] = (void*)&FXN_ptrToTrav;
    t[28] = (void*)&FXN_sbtPack;
    t[29] = (void*)&FXN_launch;
    t[30] = (void*)&FXN_denCreate41;
    t[31] = (void*)&FXN_denDestroy;
    t[32] = (void*)&FXN_denMem;
    t[33] = (void*)&FXN_denSetup;
    t[34] = (void*)&FXN_denInvoke41;
    t[35] = (void*)&FXN_denSetModel41;
    t[36] = (void*)&FXN_denIntensity;
    t[37] = (void*)&FXN_denAvgColor;
}

/* ABI 60 / OptiX 7.5: 43 slots.  This is the layout Isaac's
   rtx.optixdenoising.plugin.dll asks for (abiId=60, tableSize=344).
   Slots 0..30 match ABI 41/87, then two reserved slots replace ABI 87's
   micromap group, shifting SBT/launch/denoiser to 33..42.  Module creation
   in 7.5 is still the 8-arg optixModuleCreateFromPTX + WithTasks variant;
   slot 20 has the 2-arg program-group stack-size signature. */
static void fill_table_abi60(void** t) {
    memset(t, 0, 43 * sizeof(void*));
    t[0]  = (void*)&FXN_getErrorName;
    t[1]  = (void*)&FXN_getErrorString;
    t[2]  = (void*)&FXN_ctxCreate;
    t[3]  = (void*)&FXN_ctxDestroy;
    t[4]  = (void*)&FXN_ctxGetProperty;
    t[5]  = (void*)&FXN_setLogCb;
    t[6]  = (void*)&FXN_setCacheEn;
    t[7]  = (void*)&FXN_setCacheLoc;
    t[8]  = (void*)&FXN_setCacheSz;
    t[9]  = (void*)&FXN_getCacheEn;
    t[10] = (void*)&FXN_getCacheLoc;
    t[11] = (void*)&FXN_getCacheSz;
    t[12] = (void*)&FXN_modCreate;      /* optixModuleCreateFromPTX */
    t[13] = (void*)&FXN_modCreateT;     /* optixModuleCreateFromPTXWithTasks */
    t[14] = (void*)&FXN_modState;
    t[15] = (void*)&FXN_modDestroy;
    t[16] = (void*)&FXN_builtinIS;
    t[17] = (void*)&FXN_taskExec;
    t[18] = (void*)&FXN_pgCreate;
    t[19] = (void*)&FXN_pgDestroy;
    t[20] = (void*)&FXN_pgStackSize60;
    t[21] = (void*)&FXN_pipeCreate;
    t[22] = (void*)&FXN_pipeDestroy;
    t[23] = (void*)&FXN_pipeStack;
    t[24] = (void*)&FXN_accelUsage;
    t[25] = (void*)&FXN_accelBuild;
    t[26] = (void*)&FXN_relocInfo;
    t[27] = (void*)&FXN_relocCompat;
    t[28] = (void*)&FXN_relocate;       /* instance-handle form, same 8 args */
    t[29] = (void*)&FXN_compact;
    t[30] = (void*)&FXN_ptrToTrav;
    t[31] = NULL;                        /* reserved1 */
    t[32] = NULL;                        /* reserved2 */
    t[33] = (void*)&FXN_sbtPack;
    t[34] = (void*)&FXN_launch;
    t[35] = (void*)&FXN_denCreate;
    t[36] = (void*)&FXN_denDestroy;
    t[37] = (void*)&FXN_denMem;
    t[38] = (void*)&FXN_denSetup;
    t[39] = (void*)&FXN_denInvoke;
    t[40] = (void*)&FXN_denIntensity;
    t[41] = (void*)&FXN_denAvgColor;
    t[42] = (void*)&FXN_denUserModel;
}

/* ================= EXPORTS ================= */

extern "C" {

__declspec(dllexport)
OptixResult optixQueryFunctionTable(int abiId, unsigned int a2, unsigned int a3, unsigned int a4,
                                  void* functionTable, size_t tableSize)
{
    load_mode();
    /* Octane (and probably other OTOY code) additionally probes a 4-slot
       "ABI 2002" table.  A real nvoptix.dll accepts it; if we reject it with
       7801 Octane disables OptiX entirely and then fails device creation with
       "device %u: failed to create OptiX context".  Log the caller so a
       mismatch is visible, and serve the first four standard slots. */
    void* caller = _ReturnAddress();
    char caller_name[MAX_PATH] = {0};
    HMODULE caller_mod = NULL;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)caller, &caller_mod) && caller_mod) {
        GetModuleFileNameA(caller_mod, caller_name, sizeof(caller_name));
    }
    blog("optixQueryFunctionTable abiId=%d a2=%u a3=%u a4=%u table=%p size=%zu caller=%p (%s) -> mode=%s",
         abiId, a2, a3, a4, functionTable, tableSize, caller,
         caller_name[0] ? caller_name : "?", MODE_NAMES[g_Mode]);
    if (!functionTable || tableSize < 8) return OPTIX_ERROR_INVALID_VALUE;
    if (!((abiId >= 1 && abiId <= 200) || abiId == 2002))
        return OPTIX_ERROR_UNSUPPORTED_ABI_VERSION;
    size_t maxSlots = tableSize / 8;
    memset(functionTable, 0, tableSize);
    if (abiId == 2002) {
        /* OTOY extension probe: unknown 4-slot API. Use logging stubs instead
           of pretending these are the first four standard OptiX entries. */
        void* t4[4] = { (void*)&FXN_abi2002_0, (void*)&FXN_abi2002_1,
                        (void*)&FXN_abi2002_2, (void*)&FXN_abi2002_3 };
        size_t n = maxSlots < 4 ? maxSlots : 4;
        memcpy(functionTable, t4, n * sizeof(void*));
        return OPTIX_SUCCESS;
    }
    if (abiId == 60) {
        /* OptiX 7.5 (Isaac's rtx.optixdenoising plugin): 43 slots, denoiser
           API at 35..42.  Serving this from the 38-slot table put
           optixDenoiserCreate on the wrong slot and broke setup. */
        void* t60[43];
        fill_table_abi60(t60);
        size_t n = maxSlots < 43 ? maxSlots : 43;
        memcpy(functionTable, t60, n * sizeof(void*));
        blog("  -> served ABI 60 table (%zu of 43 slots)", n);
    } else if (abiId < 87) {
        /* ABI 1..41 (and 42..59/61..86, closest match): 38-slot OptiX 7.x
           layout.  This is what Octane asks for (abiId=41, tableSize=304). */
        void* t41[38];
        fill_table_abi41(t41);
        size_t n = maxSlots < 38 ? maxSlots : 38;
        memcpy(functionTable, t41, n * sizeof(void*));
    } else {
        static OptixFunctionTable filled;
        fill_table(&filled);
        size_t n = maxSlots < (sizeof(filled)/8) ? maxSlots : (sizeof(filled)/8);
        memcpy(functionTable, &filled, n * 8);
    }
    return OPTIX_SUCCESS;
}

__declspec(dllexport) OptixResult optixInit(void) { load_mode(); blog("optixInit -> 0 mode=%s", MODE_NAMES[g_Mode]); return OPTIX_SUCCESS; }
__declspec(dllexport) OptixResult optixInitWithHandle(void* h) { load_mode(); blog("optixInitWithHandle -> 0 mode=%s", MODE_NAMES[g_Mode]); return OPTIX_SUCCESS; }

} /* extern C */

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        log_init();
        load_mode();
        char self[MAX_PATH] = {0};
        GetModuleFileNameA((HMODULE)h, self, MAX_PATH);
        blog("=== ghost_optix_all.dll attached mode=%s pid=%lu path=%s ===",
             MODE_NAMES[g_Mode], GetCurrentProcessId(), self);
    }
    return TRUE;
}




