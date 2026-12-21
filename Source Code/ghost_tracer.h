// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <share.h>
#include <stdlib.h>
#include <direct.h>
#include <dbghelp.h>

/* ================================================================ */
/* GHOST FORENSIC TRACER v5.0 — MAXIMUM DETAIL                      */
/*   - Real-time console + file logging for EVERY event             */
/*   - GUID hex dump for cuGetExportTable calls                     */
/*   - Per-call return address + caller module                      */
/*   - DLL load tracking                                             */
/*   - Timing histograms in run report                               */
/*   - Call frequency heatmap                                        */
/*   - Stack-aware nesting visualization                             */
/* ================================================================ */

#define TRACE_BUFFER_SIZE 131072

// Trace Event Types
#define TRACE_TYPE_SPOOF     0
#define TRACE_TYPE_FORWARD   1
#define TRACE_TYPE_NOP       2
#define TRACE_TYPE_ERROR     3
#define TRACE_TYPE_LOAD      4
#define TRACE_TYPE_VK        5
#define TRACE_TYPE_ATTR      6
#define TRACE_TYPE_NOP_EXEC  7
#define TRACE_TYPE_FWD_RAW   8
#define TRACE_TYPE_EXPORT_TBL 9
#define TRACE_TYPE_DLL_LOAD  10
#define TRACE_TYPE_HOOK      11
#define TRACE_TYPE_RUNTIME   12
#define TRACE_TYPE_MAX       13

struct TraceEntry {
    uint64_t timestamp_us;
    uint64_t duration_us;
    uint32_t thread_id;
    int type;
    int status;
    int nesting_depth;
    char symbol[128];
    char caller[80];
    void* return_address;
    int attr_id;
    int attr_orig;
    int attr_spoofed;
    char extra[128];     /* GUID hex, DLL path, extra context */
};

static TraceEntry g_TraceBuffer[TRACE_BUFFER_SIZE];
static volatile LONG g_TraceHead = 0;
static volatile LONG g_TraceCount = 0;

static LARGE_INTEGER g_PerfFreq = {0};
static LARGE_INTEGER g_StartTime = {0};
static SYSTEMTIME    g_StartWall = {0};
static int g_TraceEnabled = 0;
static FILE* g_TraceFile = NULL;  /* persistent file handle for perf */
static CRITICAL_SECTION g_TraceLock;
static int g_TraceLockInit = 0;

static volatile LONG g_StatSpoof = 0;
static volatile LONG g_StatForward = 0;
static volatile LONG g_StatForwardRaw = 0;
static volatile LONG g_StatNop = 0;
static volatile LONG g_StatNopExec = 0;
static volatile LONG g_StatError = 0;
static volatile LONG g_StatTotal = 0;
static volatile LONG g_StatExportTable = 0;
static volatile LONG g_StatExportTableFail = 0;
static volatile LONG g_IntegrityCheckServed = 0;
static void NoteIntegrityCheckServed(void) { InterlockedIncrement(&g_IntegrityCheckServed); }
static volatile LONG g_StatDllLoad = 0;
static volatile LONG g_StatHook = 0;
static volatile LONG g_FirstFailureIdx = -1;

/* DLL path for .ghost/runs/ folder */
static char g_DllDir[MAX_PATH] = {0};

/* ================================================================ */
/* TIMING HISTOGRAM                                                  */
/* ================================================================ */
#define HIST_BUCKETS 8
static const char* g_HistLabels[HIST_BUCKETS] = {
    "<1us", "1-10us", "10-100us", "100us-1ms", "1-10ms", "10-100ms", "100ms-1s", ">1s"
};
static volatile LONG g_Histogram[HIST_BUCKETS] = {0};

static void RecordTiming(uint64_t duration_us) {
    int bucket;
    if      (duration_us < 1)       bucket = 0;
    else if (duration_us < 10)      bucket = 1;
    else if (duration_us < 100)     bucket = 2;
    else if (duration_us < 1000)    bucket = 3;
    else if (duration_us < 10000)   bucket = 4;
    else if (duration_us < 100000)  bucket = 5;
    else if (duration_us < 1000000) bucket = 6;
    else                            bucket = 7;
    InterlockedIncrement(&g_Histogram[bucket]);
}

/* ================================================================ */
/* ROUTING TABLE                                                    */
/* ================================================================ */
#define MAX_ROUTE_ENTRIES 512

struct RouteEntry {
    char symbol[80];
    int  route_type;
    int  zluda_available;
    int  call_count;
};

static RouteEntry g_RouteTable[MAX_ROUTE_ENTRIES];
static volatile LONG g_RouteCount = 0;

static void RegisterRoute(const char* symbol, int route_type, int zluda_available) {
    LONG count = g_RouteCount;
    for (LONG i = 0; i < count; i++) {
        if (strcmp(g_RouteTable[i].symbol, symbol) == 0) {
            InterlockedIncrement((volatile LONG*)&g_RouteTable[i].call_count);
            return;
        }
    }
    LONG idx = InterlockedIncrement(&g_RouteCount) - 1;
    if (idx < MAX_ROUTE_ENTRIES) {
        strncpy_s(g_RouteTable[idx].symbol, sizeof(g_RouteTable[idx].symbol), symbol, _TRUNCATE);
        g_RouteTable[idx].route_type = route_type;
        g_RouteTable[idx].zluda_available = zluda_available;
        g_RouteTable[idx].call_count = 1;
    }
}

/* ================================================================ */
/* ZLUDA EXECUTION RESULTS                                          */
/* ================================================================ */
#define MAX_ZLUDA_RESULTS 256

struct ZludaResult {
    char symbol[80];
    int  result_code;
    int  call_count;
    uint64_t first_timestamp;
    uint64_t last_timestamp;
    uint64_t total_duration_us;
    uint64_t max_duration_us;
};

static ZludaResult g_ZludaResults[MAX_ZLUDA_RESULTS];
static volatile LONG g_ZludaResultCount = 0;

static void RecordZludaResult(const char* symbol, int result, uint64_t ts, uint64_t dur) {
    LONG count = g_ZludaResultCount;
    for (LONG i = 0; i < count; i++) {
        if (strcmp(g_ZludaResults[i].symbol, symbol) == 0 && g_ZludaResults[i].result_code == result) {
            InterlockedIncrement((volatile LONG*)&g_ZludaResults[i].call_count);
            g_ZludaResults[i].last_timestamp = ts;
            g_ZludaResults[i].total_duration_us += dur;
            if (dur > g_ZludaResults[i].max_duration_us) g_ZludaResults[i].max_duration_us = dur;
            return;
        }
    }
    LONG idx = InterlockedIncrement(&g_ZludaResultCount) - 1;
    if (idx < MAX_ZLUDA_RESULTS) {
        strncpy_s(g_ZludaResults[idx].symbol, sizeof(g_ZludaResults[idx].symbol), symbol, _TRUNCATE);
        g_ZludaResults[idx].result_code = result;
        g_ZludaResults[idx].call_count = 1;
        g_ZludaResults[idx].first_timestamp = ts;
        g_ZludaResults[idx].last_timestamp = ts;
        g_ZludaResults[idx].total_duration_us = dur;
        g_ZludaResults[idx].max_duration_us = dur;
    }
}

/* ================================================================ */
/* EXPORT TABLE GUID TRACKING                                        */
/* ================================================================ */
#define MAX_GUID_ENTRIES 64

struct GuidEntry {
    uint8_t guid[16];
    int     result_code;
    int     call_count;
    char    label[32];  /* "known", "unknown", "dummy" */
    const char* api_name; /* dark_api table name, NULL if unknown */
    int     api_slots;    /* dark_api table slot count */
};

/* GUIDs from ZLUDA dark_api (raw bytes = the order FormatGuid prints). */
struct DarkApiGuidMap {
    uint8_t guid[16];
    const char* name;
    int slots;
};

static const DarkApiGuidMap g_DarkApiGuidMap[] = {
    { {0x6B,0xD5,0xFB,0x6C,0x5B,0xF4,0xE7,0x4A,0x89,0x87,0xD9,0x39,0x12,0xFD,0x9D,0xF9},
      "CUDART_INTERFACE", 13 },
    { {0xA0,0x94,0x79,0x8C,0x2E,0x74,0x2E,0x74,0x93,0xF2,0x08,0x00,0x20,0x0C,0x0A,0x66},
      "TOOLS_RUNTIME_CALLBACK_HOOKS", 7 },
    { {0x42,0xD8,0x5A,0x81,0x23,0xF6,0xCB,0x47,0x82,0x98,0xF6,0xE7,0x8A,0x3A,0xEC,0xDC},
      "TOOLS_TLS", 4 },
    { {0xC6,0x93,0x33,0x6E,0x11,0x21,0xDF,0x11,0xA8,0xC3,0x68,0xF3,0x55,0xD8,0x95,0x93},
      "CONTEXT_LOCAL_STORAGE_INTERFACE_V0301", 4 },
    { {0x26,0x3E,0x88,0x60,0x7C,0xD2,0x61,0x43,0x92,0xF6,0xBB,0xD5,0x00,0x6D,0xFA,0x7E},
      "CONTEXT_CHECKS", 4 },
    { {0xD4,0x08,0x20,0x55,0xBD,0xE6,0x70,0x4B,0x8D,0x34,0xBA,0x12,0x3C,0x66,0xE1,0xF2},
      "INTEGRITY_CHECK", 3 },
    { {0xDD,0x9E,0x98,0xA4,0xF4,0x10,0x48,0x44,0x99,0xB0,0xE2,0xAE,0xB7,0xB4,0x32,0xB5},
      "HYBRID_CUDART", 3 },
    { {0xB1,0x05,0x41,0xE1,0xF7,0xC7,0xC7,0x4A,0x9F,0x64,0xF2,0x23,0xBE,0x99,0xF1,0xE2},
      "DEVICE_EXTENDED_RT", 26 },
    { {0x0B,0x7A,0x58,0x27,0xAF,0x98,0x46,0xAB,0xA9,0x51,0x22,0xD1,0x9B,0xDF,0x5C,0x08},
      "ZLUDA_TRACE_INTERNAL", 1 },
};
static const int g_DarkApiGuidMapCount =
    (int)(sizeof(g_DarkApiGuidMap) / sizeof(g_DarkApiGuidMap[0]));

static const DarkApiGuidMap* FindDarkApiGuid(const uint8_t* guid) {
    for (int i = 0; i < g_DarkApiGuidMapCount; i++) {
        if (memcmp(g_DarkApiGuidMap[i].guid, guid, 16) == 0) return &g_DarkApiGuidMap[i];
    }
    return NULL;
}

static GuidEntry g_GuidTable[MAX_GUID_ENTRIES];
static volatile LONG g_GuidCount = 0;

static void RecordGuid(const void* guid_ptr, int result, const char* label) {
    if (!guid_ptr) return;
    const uint8_t* guid = (const uint8_t*)guid_ptr;
    LONG count = g_GuidCount;
    for (LONG i = 0; i < count; i++) {
        if (memcmp(g_GuidTable[i].guid, guid, 16) == 0) {
            InterlockedIncrement((volatile LONG*)&g_GuidTable[i].call_count);
            g_GuidTable[i].result_code = result;
            return;
        }
    }
    LONG idx = InterlockedIncrement(&g_GuidCount) - 1;
    if (idx < MAX_GUID_ENTRIES) {
        const DarkApiGuidMap* api = FindDarkApiGuid(guid);
        memcpy(g_GuidTable[idx].guid, guid, 16);
        g_GuidTable[idx].result_code = result;
        g_GuidTable[idx].call_count = 1;
        g_GuidTable[idx].api_name = api ? api->name : NULL;
        g_GuidTable[idx].api_slots = api ? api->slots : 0;
        strncpy_s(g_GuidTable[idx].label, sizeof(g_GuidTable[idx].label), label, _TRUNCATE);
    }
}

static void FormatGuid(const void* guid_ptr, char* out, size_t max_len) {
    if (!guid_ptr) { strncpy_s(out, max_len, "(null)", _TRUNCATE); return; }
    const uint8_t* g = (const uint8_t*)guid_ptr;
    _snprintf_s(out, max_len, _TRUNCATE,
        "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        g[0],g[1],g[2],g[3], g[4],g[5], g[6],g[7],
        g[8],g[9], g[10],g[11],g[12],g[13],g[14],g[15]);
}

/* ================================================================ */
/* DLL LOAD TRACKING                                                 */
/* ================================================================ */
#define MAX_DLL_LOADS 256

struct DllLoadEntry {
    char name[80];
    uint64_t timestamp_us;
    void* base_addr;
    int   load_count;
};

static DllLoadEntry g_DllLoads[MAX_DLL_LOADS];
static volatile LONG g_DllLoadCount = 0;

static void RecordDllLoad(const char* name, void* base, uint64_t ts) {
    LONG count = g_DllLoadCount;
    for (LONG i = 0; i < count; i++) {
        if (_stricmp(g_DllLoads[i].name, name) == 0) {
            InterlockedIncrement((volatile LONG*)&g_DllLoads[i].load_count);
            return;
        }
    }
    LONG idx = InterlockedIncrement(&g_DllLoadCount) - 1;
    if (idx < MAX_DLL_LOADS) {
        strncpy_s(g_DllLoads[idx].name, sizeof(g_DllLoads[idx].name), name, _TRUNCATE);
        g_DllLoads[idx].timestamp_us = ts;
        g_DllLoads[idx].base_addr = base;
        g_DllLoads[idx].load_count = 1;
    }
}

/* ================================================================ */
/* PER-DLL CALL TREE TRACKING                                        */
/* ================================================================ */
#define MAX_CALLER_DLLS 64
#define MAX_FUNCS_PER_DLL 128

struct CallerFuncEntry {
    char func_name[80];
    int  last_result;
    int  call_count;
    int  success_count;
    int  fail_count;
    int  trace_type;      /* SPOOF, FORWARD, RUNTIME, etc. */
    uint64_t total_dur_us;
};

struct CallerDllEntry {
    char dll_name[80];
    CallerFuncEntry funcs[MAX_FUNCS_PER_DLL];
    volatile LONG func_count;
    volatile LONG total_calls;
};

static CallerDllEntry g_CallerDlls[MAX_CALLER_DLLS];
static volatile LONG g_CallerDllCount = 0;
static CRITICAL_SECTION g_CallerLock;
static int g_CallerLockInit = 0;

static void RecordCallerDllCall(const char* dll_name, const char* func_name, int result, int type, uint64_t dur) {
    if (!dll_name || !func_name || dll_name[0] == '\0') return;
    if (!g_CallerLockInit) { InitializeCriticalSection(&g_CallerLock); g_CallerLockInit = 1; }
    
    EnterCriticalSection(&g_CallerLock);
    
    /* Find or create DLL entry */
    LONG dll_idx = -1;
    LONG dcount = g_CallerDllCount;
    for (LONG i = 0; i < dcount; i++) {
        if (_stricmp(g_CallerDlls[i].dll_name, dll_name) == 0) { dll_idx = i; break; }
    }
    if (dll_idx < 0 && dcount < MAX_CALLER_DLLS) {
        dll_idx = g_CallerDllCount++;
        strncpy_s(g_CallerDlls[dll_idx].dll_name, sizeof(g_CallerDlls[dll_idx].dll_name), dll_name, _TRUNCATE);
        g_CallerDlls[dll_idx].func_count = 0;
        g_CallerDlls[dll_idx].total_calls = 0;
    }
    if (dll_idx < 0) { LeaveCriticalSection(&g_CallerLock); return; }
    
    InterlockedIncrement(&g_CallerDlls[dll_idx].total_calls);
    
    /* Find or create function entry */
    CallerDllEntry* dll = &g_CallerDlls[dll_idx];
    LONG func_idx = -1;
    LONG fcount = dll->func_count;
    for (LONG i = 0; i < fcount; i++) {
        if (strcmp(dll->funcs[i].func_name, func_name) == 0) { func_idx = i; break; }
    }
    if (func_idx < 0 && fcount < MAX_FUNCS_PER_DLL) {
        func_idx = dll->func_count++;
        strncpy_s(dll->funcs[func_idx].func_name, sizeof(dll->funcs[func_idx].func_name), func_name, _TRUNCATE);
        dll->funcs[func_idx].last_result = result;
        dll->funcs[func_idx].call_count = 0;
        dll->funcs[func_idx].success_count = 0;
        dll->funcs[func_idx].fail_count = 0;
        dll->funcs[func_idx].trace_type = type;
        dll->funcs[func_idx].total_dur_us = 0;
    }
    if (func_idx >= 0) {
        dll->funcs[func_idx].call_count++;
        dll->funcs[func_idx].last_result = result;
        dll->funcs[func_idx].total_dur_us += dur;
        if (result == 0) dll->funcs[func_idx].success_count++;
        else dll->funcs[func_idx].fail_count++;
    }
    
    LeaveCriticalSection(&g_CallerLock);
}

__declspec(thread) int t_NestingDepth = 0;

/* ================================================================ */
/* INIT                                                              */
/* ================================================================ */
static void InitTracer() {
    if (g_PerfFreq.QuadPart != 0) return;
    QueryPerformanceFrequency(&g_PerfFreq);
    QueryPerformanceCounter(&g_StartTime);
    GetLocalTime(&g_StartWall);
    
    if (!g_TraceLockInit) {
        InitializeCriticalSection(&g_TraceLock);
        g_TraceLockInit = 1;
    }
    
    /* Get DLL directory for .ghost/runs/ */
    HMODULE hSelf = NULL;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)InitTracer, &hSelf)) {
        GetModuleFileNameA(hSelf, g_DllDir, MAX_PATH);
        char* slash = strrchr(g_DllDir, '\\');
        if (slash) *slash = '\0';
    }
    
    char buf[16] = {0};
    if (GetEnvironmentVariableA("GHOST_TRACE", buf, sizeof(buf)) && buf[0] >= '1') {
        g_TraceEnabled = 1;
    }
    
    /* Open persistent trace file */
    if (g_TraceEnabled && !g_TraceFile) {
        char logPath[MAX_PATH];
        GetTempPathA(MAX_PATH, logPath);
        strcat_s(logPath, "ghost_trace.log");
        g_TraceFile = _fsopen(logPath, "a", _SH_DENYNO);
        if (g_TraceFile) {
            setvbuf(g_TraceFile, NULL, _IONBF, 0); /* unbuffered for crash safety */
            fprintf(g_TraceFile, "\n\n========== GHOST TRACE SESSION START ==========\n");
            fprintf(g_TraceFile, "GHOST_TRACE=%s  PID=%lu\n\n", buf, GetCurrentProcessId());
        }
    }
}

static void FormatTimestamp(uint64_t ts_us, char* out_buf, size_t max_len) {
    uint64_t start_us = (g_StartTime.QuadPart * 1000000ULL) / g_PerfFreq.QuadPart;
    int64_t delta_us = (int64_t)ts_us - (int64_t)start_us;
    uint64_t wall_ms = g_StartWall.wHour * 3600000ULL +
                       g_StartWall.wMinute * 60000ULL +
                       g_StartWall.wSecond * 1000ULL +
                       g_StartWall.wMilliseconds;
    int64_t now_ms = (int64_t)wall_ms + (delta_us / 1000);
    if (now_ms < 0) now_ms = 0;
    uint64_t h = (now_ms / 3600000) % 24;
    uint64_t m = (now_ms / 60000) % 60;
    uint64_t s = (now_ms / 1000) % 60;
    uint64_t ms = now_ms % 1000;
    _snprintf_s(out_buf, max_len, _TRUNCATE, "%02llu:%02llu:%02llu.%03llu", h, m, s, ms);
}

static uint64_t GetTimeMicroseconds() {
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    if (g_PerfFreq.QuadPart == 0) return 0;
    return (counter.QuadPart * 1000000) / g_PerfFreq.QuadPart;
}

static void GetCallerModule(void* ret_addr, char* out_caller, size_t max_len) {
    HMODULE hCaller = NULL;
    strcpy_s(out_caller, max_len, "unknown");
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)ret_addr, &hCaller)) {
        char full_path[MAX_PATH];
        if (GetModuleFileNameA(hCaller, full_path, MAX_PATH)) {
            char* slash = strrchr(full_path, '\\');
            if (slash) strncpy_s(out_caller, max_len, slash + 1, _TRUNCATE);
            else strncpy_s(out_caller, max_len, full_path, _TRUNCATE);
        }
    }
}

static const char* g_TypeTags[] = {
    "SPOOF", "FORWARD", "NOP", "ERROR", "LOAD", "VK", "ATTR", "NOP_EXEC",
    "FWD_RAW", "EXPORT_TBL", "DLL_LOAD", "HOOK", "RUNTIME"
};

static const char* TypeToColor(int type) {
    switch (type) {
        case TRACE_TYPE_ERROR:      return "\033[91m"; /* bright red */
        case TRACE_TYPE_NOP_EXEC:   return "\033[95m"; /* bright magenta */
        case TRACE_TYPE_FORWARD:    return "\033[92m"; /* bright green */
        case TRACE_TYPE_SPOOF:      return "\033[93m"; /* bright yellow */
        case TRACE_TYPE_FWD_RAW:    return "\033[96m"; /* bright cyan */
        case TRACE_TYPE_EXPORT_TBL: return "\033[94m"; /* bright blue */
        case TRACE_TYPE_DLL_LOAD:   return "\033[90m"; /* gray */
        case TRACE_TYPE_HOOK:       return "\033[35m"; /* magenta */
        case TRACE_TYPE_RUNTIME:    return "\033[36m"; /* cyan */
        case TRACE_TYPE_NOP:        return "\033[33m"; /* yellow */
        case TRACE_TYPE_ATTR:       return "\033[37m"; /* white */
        default:                    return "\033[0m";
    }
}

/* ================================================================ */
/* CORE TRACE FUNCTION                                               */
/* ================================================================ */
static void _ghost_trace_fast_internal(const char* symbol, int status, int type,
    uint64_t duration_us, void* ret_addr, int attr_id, int attr_orig,
    int attr_spoofed, const char* extra)
{
    if (symbol && strstr(symbol, "COHERENCE_WARNING") != NULL) return;
    
    /* ALWAYS record stats, even when tracing is off */
    InterlockedIncrement(&g_StatTotal);
    switch (type) {
        case TRACE_TYPE_SPOOF:      InterlockedIncrement(&g_StatSpoof); break;
        case TRACE_TYPE_FORWARD:    InterlockedIncrement(&g_StatForward); break;
        case TRACE_TYPE_FWD_RAW:    InterlockedIncrement(&g_StatForwardRaw); break;
        case TRACE_TYPE_NOP:        InterlockedIncrement(&g_StatNop); break;
        case TRACE_TYPE_NOP_EXEC:   InterlockedIncrement(&g_StatNopExec); break;
        case TRACE_TYPE_ERROR:      InterlockedIncrement(&g_StatError); break;
        case TRACE_TYPE_EXPORT_TBL: InterlockedIncrement(&g_StatExportTable); break;
        case TRACE_TYPE_DLL_LOAD:   InterlockedIncrement(&g_StatDllLoad); break;
        case TRACE_TYPE_HOOK:       InterlockedIncrement(&g_StatHook); break;
    }
    if (duration_us > 0) RecordTiming(duration_us);
    
    /* Record in ring buffer */
    LONG index = InterlockedIncrement(&g_TraceHead) - 1;
    LONG buf_idx = index % TRACE_BUFFER_SIZE;
    TraceEntry* entry = &g_TraceBuffer[buf_idx];
    entry->timestamp_us = GetTimeMicroseconds();
    entry->duration_us = duration_us;
    entry->thread_id = GetCurrentThreadId();
    entry->type = type;
    entry->status = status;
    entry->nesting_depth = t_NestingDepth;
    entry->return_address = ret_addr;
    strncpy_s(entry->symbol, sizeof(entry->symbol), symbol ? symbol : "(null)", _TRUNCATE);
    GetCallerModule(ret_addr, entry->caller, sizeof(entry->caller));
    entry->attr_id = attr_id;
    entry->attr_orig = attr_orig;
    entry->attr_spoofed = attr_spoofed;
    if (extra) strncpy_s(entry->extra, sizeof(entry->extra), extra, _TRUNCATE);
    else entry->extra[0] = '\0';
    
    if (index < TRACE_BUFFER_SIZE) InterlockedIncrement(&g_TraceCount);
    if (type == TRACE_TYPE_FORWARD) RecordZludaResult(symbol, status, entry->timestamp_us, duration_us);
    RecordCallerDllCall(entry->caller, symbol, status, type, duration_us);
    /* cuStreamQuery -> 600 (CUDA_ERROR_NOT_READY) is the normal "stream has
       no completed work yet" answer PhysX polls every frame.  It is not a
       failure: keep it in the ring buffer/diagnostics but never print it as
       [ZLUDA_FAIL] to the console or run logs. */
    int benign_poll = (type == TRACE_TYPE_FORWARD && status == 600 &&
                       symbol && strcmp(symbol, "cuStreamQuery") == 0);
    if (!benign_poll && (type == TRACE_TYPE_NOP_EXEC || (status != 0 && type != TRACE_TYPE_ATTR && type != TRACE_TYPE_FWD_RAW && type != TRACE_TYPE_SPOOF))) {
        InterlockedCompareExchange(&g_FirstFailureIdx, index, -1);
    }
    if (benign_poll) return;
    
    /* === REAL-TIME OUTPUT === */
    /* Always log errors+failures to stderr, and everything to file if tracing is on */
    int is_failure = (type == TRACE_TYPE_ERROR || type == TRACE_TYPE_NOP_EXEC ||
                     (type == TRACE_TYPE_FORWARD && status != 0) ||
                     (type == TRACE_TYPE_EXPORT_TBL && status != 0));
    
    char ts_str[64];
    FormatTimestamp(entry->timestamp_us, ts_str, sizeof(ts_str));
    
    /* Build nesting indent */
    char indent[32] = {0};
    int depth = entry->nesting_depth;
    if (depth > 10) depth = 10;
    for (int i = 0; i < depth; i++) indent[i] = ' ';
    indent[depth] = '\0';
    
    /* Build the log line */
    char line[512];
    const char* tag = (type >= 0 && type < TRACE_TYPE_MAX) ? g_TypeTags[type] : "???";
    
    if (type == TRACE_TYPE_ATTR) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[ATTR] %s (ID:%d Real:%d->Spoofed:%d) (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol,
            attr_id, attr_orig, attr_spoofed, entry->caller, ret_addr);
    } else if (type == TRACE_TYPE_NOP_EXEC) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[!!!NOP_EXEC!!!] %s -> %d <<< MISSING FUNCTION CALLED >>> (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol, status, entry->caller, ret_addr);
    } else if (type == TRACE_TYPE_FORWARD && status != 0) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[ZLUDA_FAIL] %s -> ZLUDA returned %d (FAILED!) [%llu us] (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol, status, duration_us, entry->caller, ret_addr);
    } else if (type == TRACE_TYPE_FORWARD) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[ZLUDA_OK] %s -> 0 [%llu us] (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol, duration_us, entry->caller, ret_addr);
    } else if (type == TRACE_TYPE_EXPORT_TBL) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[EXPORT_TBL] %s -> %d %s (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol, status,
            extra ? extra : "", entry->caller, ret_addr);
    } else if (type == TRACE_TYPE_DLL_LOAD) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[DLL_LOAD] %s (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol, entry->caller, ret_addr);
    } else if (type == TRACE_TYPE_HOOK) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[HOOK] %s -> %d %s (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol, status,
            extra ? extra : "", entry->caller, ret_addr);
    } else if (type == TRACE_TYPE_RUNTIME && status != 0) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[RUNTIME_FAIL] %s -> %d (FAILED!) [%llu us] (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol, status, duration_us, entry->caller, ret_addr);
    } else if (type == TRACE_TYPE_RUNTIME) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[RUNTIME] %s -> 0 [%llu us] (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol, duration_us, entry->caller, ret_addr);
    } else if (type == TRACE_TYPE_FWD_RAW) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[FWD_RAW] %s -> raw ZLUDA ptr (untraced) (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol, entry->caller, ret_addr);
    } else if (type == TRACE_TYPE_NOP) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[NOP] %s -> stub assigned (returns 801 if called) (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol, entry->caller, ret_addr);
    } else if (type == TRACE_TYPE_SPOOF) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[GHOST] %s -> %d (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol, status, entry->caller, ret_addr);
    } else if (type == TRACE_TYPE_ERROR) {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[ERROR] %s -> %d (from: %s @%p)",
            ts_str, entry->thread_id, indent, entry->symbol, status, entry->caller, ret_addr);
    } else {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%s] [T:%lu] %s[%s] %s -> %d (from: %s @%p)",
            ts_str, entry->thread_id, indent, tag, entry->symbol, status, entry->caller, ret_addr);
    }
    
    /* Write to file + stderr when tracing is on (full detail, always) */
    if (g_TraceEnabled) {
        /* Print ALL events to stderr with color */
        fprintf(stderr, "%s%s\033[0m\n", TypeToColor(type), line);
        
        if (g_TraceFile) {
            EnterCriticalSection(&g_TraceLock);
            fprintf(g_TraceFile, "%s\n", line);
            LeaveCriticalSection(&g_TraceLock);
        }
    } else if (is_failure) {
        /* Even with tracing off, always print failures to stderr */
        fprintf(stderr, "%s%s\033[0m\n", TypeToColor(type), line);
    }
}

#include <intrin.h>
#pragma intrinsic(_ReturnAddress)

#define _ghost_trace_fast(symbol, status, type, duration_us) \
    _ghost_trace_fast_internal(symbol, status, type, duration_us, _ReturnAddress(), 0, 0, 0, NULL)

#define _ghost_trace_extra(symbol, status, type, duration_us, extra_str) \
    _ghost_trace_fast_internal(symbol, status, type, duration_us, _ReturnAddress(), 0, 0, 0, extra_str)

#define _ghost_trace_attr(symbol, attr_id, attr_orig, attr_spoofed) \
    _ghost_trace_fast_internal(symbol, 0, TRACE_TYPE_ATTR, 0, _ReturnAddress(), attr_id, attr_orig, attr_spoofed, NULL)

/* Convenience for cuGetExportTable GUID tracing */
#define _ghost_trace_export_table(guid_str, status) \
    _ghost_trace_fast_internal("cuGetExportTable", status, TRACE_TYPE_EXPORT_TBL, 0, _ReturnAddress(), 0, 0, 0, guid_str)


static void PrintTraceEntry(FILE* f, TraceEntry* e) {
    /* Same expected-poll rule as _ghost_trace_fast_internal. */
    if (e->type == TRACE_TYPE_FORWARD && e->status == 600 &&
        strcmp(e->symbol, "cuStreamQuery") == 0) {
        return;
    }
    char ts_str[64];
    FormatTimestamp(e->timestamp_us, ts_str, sizeof(ts_str));
    const char* tag = (e->type >= 0 && e->type < TRACE_TYPE_MAX) ? g_TypeTags[e->type] : "???";

    if (e->type == TRACE_TYPE_NOP_EXEC) {
        fprintf(f, "[%s] [T:%lu] [!!!NOP_EXEC!!!] %s -> %d (from: %s @%p)\n",
            ts_str, e->thread_id, e->symbol, e->status, e->caller, e->return_address);
    } else if (e->type == TRACE_TYPE_FORWARD && e->status != 0) {
        fprintf(f, "[%s] [T:%lu] [ZLUDA_FAIL] %s -> %d [%llu us] (from: %s @%p)\n",
            ts_str, e->thread_id, e->symbol, e->status, e->duration_us, e->caller, e->return_address);
    } else if (e->type == TRACE_TYPE_FORWARD) {
        fprintf(f, "[%s] [T:%lu] [ZLUDA_OK] %s -> 0 [%llu us] (from: %s @%p)\n",
            ts_str, e->thread_id, e->symbol, e->duration_us, e->caller, e->return_address);
    } else if (e->type == TRACE_TYPE_EXPORT_TBL) {
        fprintf(f, "[%s] [T:%lu] [EXPORT_TBL] %s -> %d %s (from: %s @%p)\n",
            ts_str, e->thread_id, e->symbol, e->status, e->extra, e->caller, e->return_address);
    } else if (e->type == TRACE_TYPE_ATTR) {
        fprintf(f, "[%s] [T:%lu] [ATTR] %s (ID:%d Real:%d->Spoof:%d) (from: %s @%p)\n",
            ts_str, e->thread_id, e->symbol, e->attr_id, e->attr_orig, e->attr_spoofed, e->caller, e->return_address);
    } else if (e->type == TRACE_TYPE_DLL_LOAD) {
        fprintf(f, "[%s] [T:%lu] [DLL_LOAD] %s (from: %s @%p)\n",
            ts_str, e->thread_id, e->symbol, e->caller, e->return_address);
    } else if (e->type == TRACE_TYPE_HOOK) {
        fprintf(f, "[%s] [T:%lu] [HOOK] %s -> %d %s (from: %s @%p)\n",
            ts_str, e->thread_id, e->symbol, e->status, e->extra, e->caller, e->return_address);
    } else if (e->type == TRACE_TYPE_FWD_RAW) {
        fprintf(f, "[%s] [T:%lu] [FWD_RAW] %s -> raw ptr (from: %s @%p)\n",
            ts_str, e->thread_id, e->symbol, e->caller, e->return_address);
    } else if (e->type == TRACE_TYPE_NOP) {
        fprintf(f, "[%s] [T:%lu] [NOP] %s -> stub (from: %s @%p)\n",
            ts_str, e->thread_id, e->symbol, e->caller, e->return_address);
    } else if (e->type == TRACE_TYPE_RUNTIME && e->status != 0) {
        fprintf(f, "[%s] [T:%lu] [RUNTIME_FAIL] %s -> %d [%llu us] (from: %s @%p)\n",
            ts_str, e->thread_id, e->symbol, e->status, e->duration_us, e->caller, e->return_address);
    } else if (e->type == TRACE_TYPE_RUNTIME) {
        fprintf(f, "[%s] [T:%lu] [RUNTIME] %s -> 0 [%llu us] (from: %s @%p)\n",
            ts_str, e->thread_id, e->symbol, e->duration_us, e->caller, e->return_address);
    } else {
        fprintf(f, "[%s] [T:%lu] [%s] %s -> %d (from: %s @%p) %s\n",
            ts_str, e->thread_id, tag, e->symbol, e->status, e->caller, e->return_address,
            e->extra[0] ? e->extra : "");
    }
}

static const char* GetExceptionName(DWORD code) {
    switch (code) {
        case 0xC0000005: return "ACCESS_VIOLATION";
        case 0xC0000008: return "INVALID_HANDLE";
        case 0xC000001D: return "ILLEGAL_INSTRUCTION";
        case 0xC0000094: return "INTEGER_DIVIDE_BY_ZERO";
        case 0xC00000FD: return "STACK_OVERFLOW";
        case 0xC0000135: return "DLL_NOT_FOUND";
        case 0xC0000139: return "ENTRYPOINT_NOT_FOUND";
        case 0xC0000142: return "DLL_INIT_FAILED";
        default:         return "UNKNOWN";
    }
}

/* ================================================================ */
/* WRITE RUN REPORT TO .ghost/runs/                                 */
/* ================================================================ */
static int GhostRunReportOn(void) {
    char tb[16] = {0};
    DWORD tn = GetEnvironmentVariableA("GHOST_TRACE", tb, (DWORD)sizeof(tb));
    if (tn > 0 && !(tn == 1 && tb[0] == '0')) return 1;
    DWORD rn = GetEnvironmentVariableA("GHOST_RUN_REPORTS", tb, (DWORD)sizeof(tb));
    return rn > 0 && !(rn == 1 && tb[0] == '0');
}

static int GhostRunsDir(char* out, size_t cap) {
    if (!out || cap == 0) return 0;
    DWORD n = GetEnvironmentVariableA("GHOST_RUNS_DIR", out, (DWORD)cap);
    if (n > 0 && n < (DWORD)cap) { _mkdir(out); return 1; }
    char tmp[MAX_PATH] = {0};
    DWORD tn = GetTempPathA(MAX_PATH, tmp);
    if (tn == 0 || tn >= MAX_PATH) return 0;
    _snprintf_s(out, cap, _TRUNCATE, "%sghost_runs", tmp);
    _mkdir(out);
    return 1;
}

static void WriteRunReport(const char* reason) {
    /* Routine runs must not write run reports. Opt in with GHOST_TRACE=1 or
       GHOST_RUN_REPORTS=1; the directory is discovered dynamically. */
    if (!GhostRunReportOn()) return;
    char runsDir[MAX_PATH];
    if (!GhostRunsDir(runsDir, sizeof(runsDir))) return;
    
    /* Identify which DLL we are */
    char modName[MAX_PATH] = {0};
    HMODULE hSelf = NULL;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCSTR)WriteRunReport, &hSelf);
    if (hSelf) GetModuleFileNameA(hSelf, modName, MAX_PATH);
    char* modSlash = strrchr(modName, '\\');
    const char* modBase = modSlash ? modSlash + 1 : modName;
    /* Strip .dll extension for filename */
    char modTag[64] = {0};
    strncpy_s(modTag, sizeof(modTag), modBase, _TRUNCATE);
    char* dot = strrchr(modTag, '.');
    if (dot) *dot = '\0';
    
    SYSTEMTIME now;
    GetLocalTime(&now);
    char reportPath[MAX_PATH];
    _snprintf_s(reportPath, sizeof(reportPath), _TRUNCATE, 
        "%s\\run_%04d%02d%02d_%02d%02d%02d_%s.txt",
        runsDir, now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond, modTag);
    
    FILE* f = fopen(reportPath, "w");
    if (!f) return;
    
    LONG routeCount = g_RouteCount < MAX_ROUTE_ENTRIES ? g_RouteCount : MAX_ROUTE_ENTRIES;
    LONG zrCount = g_ZludaResultCount < MAX_ZLUDA_RESULTS ? g_ZludaResultCount : MAX_ZLUDA_RESULTS;
    LONG guidCount = g_GuidCount < MAX_GUID_ENTRIES ? g_GuidCount : MAX_GUID_ENTRIES;
    LONG dllCount = g_DllLoadCount < MAX_DLL_LOADS ? g_DllLoadCount : MAX_DLL_LOADS;
    
    fprintf(f, "================================================================\n");
    fprintf(f, "  GHOST FORENSIC RUN REPORT v5.0\n");
    fprintf(f, "  Module: %s\n", modBase);
    fprintf(f, "  Date: %04d-%02d-%02d %02d:%02d:%02d\n", now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);
    fprintf(f, "  PID:  %lu\n", GetCurrentProcessId());
    fprintf(f, "  Exit: %s\n", reason);
    fprintf(f, "================================================================\n\n");
    
    /* ═══ STATISTICS ═══ */
    fprintf(f, "STATISTICS\n");
    fprintf(f, "  Total API calls:         %ld\n", (long)g_StatTotal);
    fprintf(f, "  Ghost (local spoof):     %ld\n", (long)g_StatSpoof);
    fprintf(f, "  ZLUDA (traced):          %ld\n", (long)g_StatForward);
    fprintf(f, "  ZLUDA (raw/untraced):    %ld\n", (long)g_StatForwardRaw);
    fprintf(f, "  Export Table requests:   %ld  (failed: %ld)\n", (long)g_StatExportTable, (long)g_StatExportTableFail);
    fprintf(f, "  INTEGRITY_CHECK served:  %ld  (Ghost hash translator)\n", (long)g_IntegrityCheckServed);
    fprintf(f, "  DLL loads tracked:       %ld\n", (long)g_StatDllLoad);
    fprintf(f, "  Hook installations:      %ld\n", (long)g_StatHook);
    fprintf(f, "  NOP stubs assigned:      %ld\n", (long)g_StatNop);
    fprintf(f, "  NOP stubs EXECUTED:      %ld  %s\n", (long)g_StatNopExec, g_StatNopExec > 0 ? "<<< FAILURE SOURCE >>>" : "");
    fprintf(f, "  Errors:                  %ld\n\n", (long)g_StatError);
    
    /* ═══ TIMING HISTOGRAM ═══ */
    fprintf(f, "================================================================\n");
    fprintf(f, "  CALL DURATION HISTOGRAM\n");
    fprintf(f, "================================================================\n\n");
    for (int i = 0; i < HIST_BUCKETS; i++) {
        long count = (long)g_Histogram[i];
        fprintf(f, "  %-12s: %6ld  ", g_HistLabels[i], count);
        int bar = count > 0 ? (int)(count * 50 / (g_StatTotal > 0 ? g_StatTotal : 1)) : 0;
        if (bar < 1 && count > 0) bar = 1;
        for (int b = 0; b < bar; b++) fprintf(f, "#");
        fprintf(f, "\n");
    }
    
    /* ═══ EXPORT TABLE GUID REPORT ═══ */
    fprintf(f, "\n================================================================\n");
    fprintf(f, "  cuGetExportTable GUID REPORT\n");
    fprintf(f, "================================================================\n\n");
    if (guidCount == 0) {
        fprintf(f, "  (no cuGetExportTable calls recorded)\n");
    }
    for (LONG i = 0; i < guidCount; i++) {
        char guidStr[80];
        FormatGuid(g_GuidTable[i].guid, guidStr, sizeof(guidStr));
        const char* mark = g_GuidTable[i].result_code == 0 ? "OK" : "FAIL";
        if (g_GuidTable[i].api_name) {
            fprintf(f, "  [%s] %s  dark_api:%s[%d]  result=%d  calls=%d  (%s)\n",
                mark, guidStr, g_GuidTable[i].api_name, g_GuidTable[i].api_slots,
                g_GuidTable[i].result_code, g_GuidTable[i].call_count, g_GuidTable[i].label);
        } else {
            fprintf(f, "  [%s] %s  dark_api:UNKNOWN       result=%d  calls=%d  (%s)\n",
                mark, guidStr, g_GuidTable[i].result_code, g_GuidTable[i].call_count, g_GuidTable[i].label);
        }
    }
    if (g_IntegrityCheckServed > 0) {
        fprintf(f, "\n  INTEGRITY_CHECK NOTE\n");
        fprintf(f, "    The INTEGRITY_CHECK GUID is looked up correctly (result=0), so a\n");
        fprintf(f, "    lookup failure is NOT the Error 103 cause. cudart also recomputes\n");
        fprintf(f, "    a hash over what it sees through Ghost:\n");
        fprintf(f, "      version, unix_seconds, cuDriverGetVersion, pid, tid,\n");
        fprintf(f, "      CUDART_INTERFACE ptr, INTEGRITY_CHECK ptr, slot[1] fn ptr,\n");
        fprintf(f, "      cuDeviceGetCount, cuDeviceGetUuid, PCI attrs 33/34/50.\n");
        fprintf(f, "    Ghost serves a translator that hashes the Ghost-visible values.\n");
        fprintf(f, "    If 103 persists, diff the [INTEGRITY] HASH INPUTS lines against\n");
        fprintf(f, "    the values the caller queries (same driver/UUID/PCI/table ptrs).\n");
    }
    
    /* ═══ DLL LOAD REPORT ═══ */
    fprintf(f, "\n================================================================\n");
    fprintf(f, "  DLL LOAD REPORT\n");
    fprintf(f, "================================================================\n\n");
    for (LONG i = 0; i < dllCount; i++) {
        char ts_str[64];
        FormatTimestamp(g_DllLoads[i].timestamp_us, ts_str, sizeof(ts_str));
        fprintf(f, "  [%s] %s  base=%p  loads=%d\n",
            ts_str, g_DllLoads[i].name, g_DllLoads[i].base_addr, g_DllLoads[i].load_count);
    }

    /* ═══ MINDMAP / ROUTING TREE ═══ */
    fprintf(f, "\n================================================================\n");
    fprintf(f, "  CUDA API ROUTING MINDMAP\n");
    fprintf(f, "================================================================\n\n");
    
    fprintf(f, "CUDA API\n");
    fprintf(f, "|\n");
    
    fprintf(f, "+-- GHOST (handled locally, result known)\n");
    for (LONG i = 0; i < routeCount; i++) {
        if (g_RouteTable[i].route_type == TRACE_TYPE_SPOOF) {
            int is_last = 1;
            for (LONG j = i + 1; j < routeCount; j++) {
                if (g_RouteTable[j].route_type == TRACE_TYPE_SPOOF) { is_last = 0; break; }
            }
            fprintf(f, "|   %s-- [OK] %s  (returned 0, %dx)\n", is_last ? "\\":"|", g_RouteTable[i].symbol, g_RouteTable[i].call_count);
        }
    }
    fprintf(f, "|\n");
    
    fprintf(f, "+-- ZLUDA TRACED (forwarded, result captured)\n");
    int any_traced = 0;
    for (LONG i = 0; i < zrCount; i++) {
        int is_last = (i == zrCount - 1);
        const char* mark = g_ZludaResults[i].result_code == 0 ? "OK" : "FAIL!";
        uint64_t avg = g_ZludaResults[i].call_count > 0 ?
            g_ZludaResults[i].total_duration_us / g_ZludaResults[i].call_count : 0;
        fprintf(f, "|   %s-- [%s] %s -> returned %d (%dx, avg %llu us, max %llu us)\n",
            is_last ? "\\":"|",
            mark, g_ZludaResults[i].symbol, g_ZludaResults[i].result_code,
            g_ZludaResults[i].call_count, avg, g_ZludaResults[i].max_duration_us);
        any_traced = 1;
    }
    if (!any_traced) fprintf(f, "|   \\-- (none)\n");
    fprintf(f, "|\n");
    
    fprintf(f, "+-- ZLUDA RAW (forwarded, result UNKNOWN)\n");
    int raw_count = 0;
    for (LONG i = 0; i < routeCount; i++) {
        if (g_RouteTable[i].route_type == TRACE_TYPE_FWD_RAW) {
            int is_last = 1;
            for (LONG j = i + 1; j < routeCount; j++) {
                if (g_RouteTable[j].route_type == TRACE_TYPE_FWD_RAW) { is_last = 0; break; }
            }
            fprintf(f, "|   %s-- [???] %s  (%dx)\n", is_last ? "\\":"|", g_RouteTable[i].symbol, g_RouteTable[i].call_count);
            raw_count++;
        }
    }
    if (raw_count == 0) fprintf(f, "|   \\-- (none)\n");
    fprintf(f, "|\n");
    
    fprintf(f, "\\-- NOP STUBS (unimplemented, return 801 if called)\n");
    int nop_count = 0;
    for (LONG i = 0; i < routeCount; i++) {
        if (g_RouteTable[i].route_type == TRACE_TYPE_NOP) {
            int is_last = 1;
            for (LONG j = i + 1; j < routeCount; j++) {
                if (g_RouteTable[j].route_type == TRACE_TYPE_NOP) { is_last = 0; break; }
            }
            fprintf(f, "    %s-- [STUB] %s  (%dx)\n", is_last ? "\\":"|", g_RouteTable[i].symbol, g_RouteTable[i].call_count);
            nop_count++;
        }
    }
    if (nop_count == 0) fprintf(f, "    \\-- (none)\n");
    
    /* ═══ FIRST FAILURE REPORT ═══ */
    fprintf(f, "\n\n================================================================\n");
    LONG ff_idx = g_FirstFailureIdx;
    if (ff_idx >= 0 && ff_idx < (LONG)TRACE_BUFFER_SIZE) {
        TraceEntry* err = &g_TraceBuffer[ff_idx % TRACE_BUFFER_SIZE];
        char ts_str[64];
        FormatTimestamp(err->timestamp_us, ts_str, sizeof(ts_str));
        
        fprintf(f, "  FIRST FAILURE DETECTED\n");
        fprintf(f, "================================================================\n\n");
        fprintf(f, "  Timestamp:  %s\n", ts_str);
        fprintf(f, "  Thread:     %lu\n", err->thread_id);
        fprintf(f, "  Module:     %s\n", err->caller);
        fprintf(f, "  Call:       %s\n", err->symbol);
        fprintf(f, "  Return:     Error Code %d\n", err->status);
        fprintf(f, "  Address:    %p\n", err->return_address);
        if (err->extra[0]) fprintf(f, "  Extra:      %s\n", err->extra);
        fprintf(f, "\n");
        
        if (err->type == TRACE_TYPE_NOP_EXEC) {
            fprintf(f, "  DIAGNOSIS:\n");
            fprintf(f, "    UNIMPLEMENTED CUDA FUNCTION WAS CALLED!\n");
            fprintf(f, "    '%s' was resolved via cuGetProcAddress but\n", err->symbol);
            fprintf(f, "    neither Ghost nor ZLUDA implement it.\n");
            fprintf(f, "    NOP stub returned 801 (CUDA_ERROR_NOT_SUPPORTED).\n");
            fprintf(f, "    >>> This is the crash/hang cause. <<<\n\n");
        } else if (err->type == TRACE_TYPE_EXPORT_TBL) {
            fprintf(f, "  DIAGNOSIS:\n");
            fprintf(f, "    cuGetExportTable FAILED for a GUID!\n");
            fprintf(f, "    GUID: %s\n", err->extra);
            fprintf(f, "    This can trigger cudaErrorSoftwareValidityNotEstablished (Error 103).\n");
            fprintf(f, "    The calling module could not validate the CUDA driver.\n\n");
        } else if (err->type == TRACE_TYPE_FORWARD && err->status != 0) {
            fprintf(f, "  DIAGNOSIS:\n");
            fprintf(f, "    ZLUDA RETURNED AN ERROR!\n");
            fprintf(f, "    Ghost forwarded '%s' to ZLUDA.\n", err->symbol);
            fprintf(f, "    ZLUDA returned error code %d.\n", err->status);
            fprintf(f, "    HIP/ROCm backend failed this operation.\n\n");
        } else {
            fprintf(f, "  DIAGNOSIS:\n");
            fprintf(f, "    Error %d from %s (module: %s)\n\n", err->status, err->symbol, err->caller);
        }
        
        /* Previous 100 calls */
        fprintf(f, "  Previous 100 calls before failure:\n");
        LONG total = g_TraceCount < TRACE_BUFFER_SIZE ? g_TraceCount : TRACE_BUFFER_SIZE;
        LONG start_idx = (g_TraceHead > TRACE_BUFFER_SIZE) ? (g_TraceHead % TRACE_BUFFER_SIZE) : 0;
        LONG ff_buf = ff_idx % TRACE_BUFFER_SIZE;
        for (LONG scan = 0; scan < total; scan++) {
            LONG idx = (start_idx + scan) % TRACE_BUFFER_SIZE;
            if (idx == ff_buf) {
                LONG pstart = (scan >= 100) ? (scan - 100) : 0;
                for (LONG p = pstart; p < scan; p++) {
                    fprintf(f, "    ");
                    PrintTraceEntry(f, &g_TraceBuffer[(start_idx + p) % TRACE_BUFFER_SIZE]);
                }
                break;
            }
        }
        
        fprintf(f, "\n  >>> FAILURE HERE >>>\n    ");
        PrintTraceEntry(f, err);
        
        fprintf(f, "\n  Next 100 calls after failure:\n");
        LONG nstart = ff_idx + 1;
        LONG nend = nstart + 100;
        if (nend > g_TraceHead) nend = g_TraceHead;
        for (LONG n = nstart; n < nend; n++) {
            fprintf(f, "    ");
            PrintTraceEntry(f, &g_TraceBuffer[n % TRACE_BUFFER_SIZE]);
        }
        if (nstart >= g_TraceHead) fprintf(f, "    (process died immediately)\n");
    } else {
        fprintf(f, "  NO TRACED CUDA ERROR DETECTED\n");
        fprintf(f, "================================================================\n\n");
        if (g_StatForwardRaw > 0) {
            fprintf(f, "  WARNING: %ld functions forwarded as RAW ZLUDA pointers.\n", (long)g_StatForwardRaw);
            fprintf(f, "  Ghost cannot see if those calls failed.\n");
            fprintf(f, "  If the app crashed, one of these is likely the cause:\n\n");
            for (LONG i = 0; i < routeCount; i++) {
                if (g_RouteTable[i].route_type == TRACE_TYPE_FWD_RAW) {
                    fprintf(f, "    [???] %s  (%dx)\n", g_RouteTable[i].symbol, g_RouteTable[i].call_count);
                }
            }
        } else if (g_IntegrityCheckServed > 0) {
            fprintf(f, "  All traced calls succeeded, BUT the INTEGRITY_CHECK table was served.\n");
            fprintf(f, "  Error 103 is raised INSIDE cudart as a return value, not through a\n");
            fprintf(f, "  traced nvcuda export, so it will not appear as a failed call here.\n");
            fprintf(f, "  Check the [INTEGRITY] HASH INPUTS lines and the GUID report above.\n");
            fprintf(f, "  If 103 still occurs, one hash input changed after the table was served.\n");
        } else {
            fprintf(f, "  All traced calls succeeded. Crash is NOT CUDA-related.\n");
            fprintf(f, "  Check: Vulkan errors, DLL loading, memory corruption.\n");
        }
    }
    
    /* ═══ PER-DLL CALL TREE ═══ */
    fprintf(f, "\n\n================================================================\n");
    fprintf(f, "  PER-DLL CALL TREE (who called what, what they got)\n");
    fprintf(f, "================================================================\n\n");
    {
        LONG cdCount = g_CallerDllCount < MAX_CALLER_DLLS ? g_CallerDllCount : MAX_CALLER_DLLS;
        for (LONG d = 0; d < cdCount; d++) {
            CallerDllEntry* dll = &g_CallerDlls[d];
            int is_last_dll = (d == cdCount - 1);
            LONG fcount = dll->func_count < MAX_FUNCS_PER_DLL ? dll->func_count : MAX_FUNCS_PER_DLL;
            int has_failures = 0;
            for (LONG fi = 0; fi < fcount; fi++) {
                if (dll->funcs[fi].fail_count > 0) { has_failures = 1; break; }
            }
            fprintf(f, "%s── %s  (%ld calls%s)\n",
                is_last_dll ? "└" : "├",
                dll->dll_name, (long)dll->total_calls,
                has_failures ? ", HAS FAILURES" : "");
            const char* branch = is_last_dll ? "    " : "│   ";
            for (LONG fi = 0; fi < fcount; fi++) {
                CallerFuncEntry* fn = &dll->funcs[fi];
                int is_last_fn = (fi == fcount - 1);
                const char* route_str;
                switch (fn->trace_type) {
                    case TRACE_TYPE_SPOOF:      route_str = "GHOST"; break;
                    case TRACE_TYPE_FORWARD:    route_str = "ZLUDA"; break;
                    case TRACE_TYPE_RUNTIME:    route_str = "RUNTIME/HIP"; break;
                    case TRACE_TYPE_FWD_RAW:    route_str = "ZLUDA_RAW"; break;
                    case TRACE_TYPE_NOP:        route_str = "NOP_STUB"; break;
                    case TRACE_TYPE_NOP_EXEC:   route_str = "NOP_EXEC!"; break;
                    case TRACE_TYPE_EXPORT_TBL: route_str = "EXPORT_TBL"; break;
                    case TRACE_TYPE_HOOK:       route_str = "HOOK"; break;
                    default:                    route_str = "OTHER"; break;
                }
                const char* status_icon;
                if (fn->fail_count > 0 && fn->success_count == 0) status_icon = "[FAIL]";
                else if (fn->fail_count > 0) status_icon = "[PARTIAL]";
                else status_icon = "[OK]";
                uint64_t avg = fn->call_count > 0 ? fn->total_dur_us / fn->call_count : 0;
                fprintf(f, "%s%s── %s %-45s  via %-12s  %dx  last=%d  ok=%d fail=%d  avg=%lluus\n",
                    branch, is_last_fn ? "└" : "├",
                    status_icon, fn->func_name, route_str,
                    fn->call_count, fn->last_result,
                    fn->success_count, fn->fail_count, avg);
            }
            fprintf(f, "%s\n", is_last_dll ? "" : "│");
        }
        if (cdCount == 0) fprintf(f, "  (no caller DLL data recorded)\n");
    }
    
    /* ═══ FULL ROUTING TABLE ═══ */
    fprintf(f, "\n\n================================================================\n");
    fprintf(f, "  FULL ROUTING TABLE\n");
    fprintf(f, "================================================================\n\n");
    fprintf(f, "  %-60s %-12s %-8s %s\n", "SYMBOL", "ROUTE", "ZLUDA?", "LOOKUPS");
    fprintf(f, "  %-60s %-12s %-8s %s\n", "------", "-----", "------", "-------");
    for (LONG i = 0; i < routeCount; i++) {
        const char* route;
        switch (g_RouteTable[i].route_type) {
            case TRACE_TYPE_SPOOF:    route = "GHOST"; break;
            case TRACE_TYPE_FORWARD:  route = "ZLUDA_OK"; break;
            case TRACE_TYPE_FWD_RAW:  route = "ZLUDA_RAW"; break;
            case TRACE_TYPE_NOP:      route = "NOP_STUB"; break;
            default:                  route = "OTHER"; break;
        }
        fprintf(f, "  %-60s %-12s %-8s %d\n", g_RouteTable[i].symbol, route,
            g_RouteTable[i].zluda_available ? "YES" : "NO", g_RouteTable[i].call_count);
    }
    
    /* ═══ LAST 500 EVENTS ═══ */
    {
        LONG total = g_TraceCount < TRACE_BUFFER_SIZE ? g_TraceCount : TRACE_BUFFER_SIZE;
        LONG start_idx = (g_TraceHead > TRACE_BUFFER_SIZE) ? (g_TraceHead % TRACE_BUFFER_SIZE) : 0;
        fprintf(f, "\n\n================================================================\n");
        fprintf(f, "  LAST 500 EVENTS\n");
        fprintf(f, "================================================================\n\n");
        LONG lstart = (total > 500) ? (total - 500) : 0;
        for (LONG i = lstart; i < total; i++) {
            PrintTraceEntry(f, &g_TraceBuffer[(start_idx + i) % TRACE_BUFFER_SIZE]);
        }
    }
    
    fprintf(f, "\n================================================================\n");
    fprintf(f, "  END OF RUN REPORT\n");
    fprintf(f, "================================================================\n");
    fclose(f);
}

/* ================================================================ */
/* FLUSH                                                             */
/* ================================================================ */
static void FlushTraceBuffer(const char* reason) {
    WriteRunReport(reason);
    
    /* Close persistent trace file */
    if (g_TraceFile) {
        fprintf(g_TraceFile, "\n\n=== GHOST EXIT: %s ===\n", reason);
        fprintf(g_TraceFile, "Total: %ld | Ghost: %ld | ZLUDA traced: %ld | ZLUDA raw: %ld | NOP: %ld | NOP_EXEC: %ld | Errors: %ld | ExportTbl: %ld (fail: %ld)\n",
            (long)g_StatTotal, (long)g_StatSpoof, (long)g_StatForward, (long)g_StatForwardRaw,
            (long)g_StatNop, (long)g_StatNopExec, (long)g_StatError,
            (long)g_StatExportTable, (long)g_StatExportTableFail);
        
        LONG ff_idx = g_FirstFailureIdx;
        if (ff_idx >= 0 && ff_idx < (LONG)TRACE_BUFFER_SIZE) {
            TraceEntry* err = &g_TraceBuffer[ff_idx % TRACE_BUFFER_SIZE];
            char ts_str[64];
            FormatTimestamp(err->timestamp_us, ts_str, sizeof(ts_str));
            fprintf(g_TraceFile, "\nFIRST FAILURE: [%s] %s -> %d (from: %s @%p)\n",
                ts_str, err->symbol, err->status, err->caller, err->return_address);
            if (err->extra[0]) fprintf(g_TraceFile, "  Extra: %s\n", err->extra);
        } else {
            fprintf(g_TraceFile, "\nNO TRACED CUDA ERROR. If crashed: check %ld ZLUDA_RAW calls.\n", (long)g_StatForwardRaw);
        }
        
        char runsDir[MAX_PATH] = {0};
        if (GhostRunReportOn() && GhostRunsDir(runsDir, sizeof(runsDir)))
            fprintf(g_TraceFile, "Full report saved under: %s\n", runsDir);
        else
            fprintf(g_TraceFile, "Run report disabled (set GHOST_TRACE=1 or GHOST_RUN_REPORTS=1 to enable)\n");
        fprintf(g_TraceFile, "=== END ===\n\n");
        fclose(g_TraceFile);
        g_TraceFile = NULL;
    }
}

/* ================================================================ */
/* CRASH HANDLERS                                                   */
/* ================================================================ */
static void GhostLogStack(FILE* f) {
    void* frames[40];
    WORD n = RtlCaptureStackBackTrace(0, 40, frames, NULL);
    fprintf(f, "Stack:\n");
    for (WORD i = 0; i < n; i++) {
        HMODULE h = NULL;
        char path[MAX_PATH] = "<unknown>";
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)frames[i], &h);
        if (h) GetModuleFileNameA(h, path, MAX_PATH);
        const char* base = strrchr(path, '\\');
        base = base ? base + 1 : path;
        fprintf(f, "  [%02d] %s + 0x%llX (%p)\n", i, base,
                h ? (unsigned long long)((char*)frames[i] - (char*)h) : 0ULL,
                frames[i]);
    }
}

/* Scan the crashing thread's stack for return addresses.  The exception
   handler runs on its own frame, so RtlCaptureStackBackTrace above only sees
   the handler; reading from ContextRecord->Rsp recovers the real caller. */
static void GhostScanCrashStack(FILE* f, uint64_t rsp) {
    fprintf(f, "Crash stack scan (RSP=%016llX):\n", (unsigned long long)rsp);
    __try {
        const uint64_t* sp = (const uint64_t*)(uintptr_t)rsp;
        int shown = 0;
        for (int i = 0; i < 96 && shown < 32; i++) {
            uint64_t v = sp[i];
            if (v < 0x10000ULL || v > 0x00007FFFFFFFFFFFULL) continue;
            HMODULE h = NULL;
            if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                    (LPCSTR)(uintptr_t)v, &h) || !h)
                continue;
            char path[MAX_PATH] = "<unknown>";
            GetModuleFileNameA(h, path, MAX_PATH);
            const char* base = strrchr(path, '\\');
            base = base ? base + 1 : path;
            fprintf(f, "  [%02d] %s + 0x%llX (%p)\n", i, base,
                    (unsigned long long)(v - (uint64_t)(uintptr_t)h),
                    (void*)(uintptr_t)v);
            shown++;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        fprintf(f, "  <stack scan fault>\n");
    }
}

static LONG WINAPI GhostCrashHandler(EXCEPTION_POINTERS* ExceptionInfo) {
    if (ExceptionInfo && ExceptionInfo->ExceptionRecord) {
        DWORD code = ExceptionInfo->ExceptionRecord->ExceptionCode;
        void* addr = ExceptionInfo->ExceptionRecord->ExceptionAddress;
        
        char crash_msg[256];
        sprintf_s(crash_msg, sizeof(crash_msg), "CRASH:0x%08X:%s", code, GetExceptionName(code));
        _ghost_trace_fast(crash_msg, (int)code, TRACE_TYPE_ERROR, 0);
        
        /* Always print crash details to stderr */
        fprintf(stderr, "\033[91m\n!!! PROCESS CRASH !!!\n");
        fprintf(stderr, "Exception: 0x%08X (%s)\n", code, GetExceptionName(code));
        fprintf(stderr, "Address:   %p\n", addr);
        
        HMODULE hMod = NULL;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                (LPCSTR)addr, &hMod)) {
            char modPath[MAX_PATH];
            if (GetModuleFileNameA(hMod, modPath, MAX_PATH)) {
                fprintf(stderr, "Module:    %s\n", modPath);
                fprintf(stderr, "Offset:    +0x%llX\n", (uint64_t)((char*)addr - (char*)hMod));
            }
        }
        if (ExceptionInfo->ContextRecord) {
            CONTEXT* ctx = ExceptionInfo->ContextRecord;
            fprintf(stderr, "RAX=%016llX RBX=%016llX RCX=%016llX RDX=%016llX\n", ctx->Rax, ctx->Rbx, ctx->Rcx, ctx->Rdx);
            fprintf(stderr, "RSP=%016llX RBP=%016llX RIP=%016llX\n", ctx->Rsp, ctx->Rbp, ctx->Rip);
            GhostScanCrashStack(stderr, ctx->Rsp);
        }
        GhostLogStack(stderr);
        fprintf(stderr, "\033[0m\n");
        
        /* Also write to trace file */
        if (g_TraceFile) {
            fprintf(g_TraceFile, "\n!!! PROCESS CRASH !!!\n");
            fprintf(g_TraceFile, "Exception: 0x%08X (%s)\n", code, GetExceptionName(code));
            fprintf(g_TraceFile, "Address:   %p\n", addr);
            if (hMod) {
                char modPath[MAX_PATH];
                if (GetModuleFileNameA(hMod, modPath, MAX_PATH)) {
                    fprintf(g_TraceFile, "Module:    %s\n", modPath);
                    fprintf(g_TraceFile, "Offset:    +0x%llX\n", (uint64_t)((char*)addr - (char*)hMod));
                }
            }
            if (ExceptionInfo->ContextRecord) {
                CONTEXT* ctx = ExceptionInfo->ContextRecord;
                fprintf(g_TraceFile, "RAX=%016llX RBX=%016llX RCX=%016llX RDX=%016llX\n", ctx->Rax, ctx->Rbx, ctx->Rcx, ctx->Rdx);
                fprintf(g_TraceFile, "RSP=%016llX RBP=%016llX RIP=%016llX\n\n", ctx->Rsp, ctx->Rbp, ctx->Rip);
                GhostScanCrashStack(g_TraceFile, ctx->Rsp);
            }
            GhostLogStack(g_TraceFile);
        }
    }
    FlushTraceBuffer("UNHANDLED EXCEPTION / CRASH");
    return EXCEPTION_CONTINUE_SEARCH;
}

static BOOL WINAPI GhostCtrlHandler(DWORD fdwCtrlType) {
    switch (fdwCtrlType) {
        case CTRL_C_EVENT:          FlushTraceBuffer("CTRL+C EVENT"); break;
        case CTRL_CLOSE_EVENT:      FlushTraceBuffer("CONSOLE CLOSE EVENT"); break;
        case CTRL_BREAK_EVENT:      FlushTraceBuffer("CTRL+BREAK EVENT"); break;
        case CTRL_LOGOFF_EVENT:     FlushTraceBuffer("LOGOFF EVENT"); break;
        case CTRL_SHUTDOWN_EVENT:   FlushTraceBuffer("SHUTDOWN EVENT"); break;
        default:                    FlushTraceBuffer("UNKNOWN CONSOLE EVENT"); break;
    }
    return FALSE;
}

static void GhostAtExit() {
    FlushTraceBuffer("PROCESS EXIT");
}

static void InstallCrashHandlers() {
    SetUnhandledExceptionFilter(GhostCrashHandler);
    SetConsoleCtrlHandler(GhostCtrlHandler, TRUE);
    atexit(GhostAtExit);
}

/* ================================================================ */
/* REGISTRY TRACING — NVIDIA / NGX / DLSS                           */
/*   - GhostRegLog: timestamped log to ghost_registry_trace.log     */
/*   - IsNvidiaRelatedW: keyword filter for NVIDIA-related strings  */
/*   - RegStackTrace: capture call stack for registry operations    */
/* ================================================================ */

static FILE* g_RegTraceFile = NULL;
static char g_RegTracePath[MAX_PATH] = {0};

static int GhostRegTraceOn(void) {
    char tb[16] = {0};
    DWORD tn = GetEnvironmentVariableA("GHOST_TRACE", tb, (DWORD)sizeof(tb));
    return tn > 0 && !(tn == 1 && tb[0] == '0');
}

static void GhostRegLog(const char* fmt, ...) {
    if (!GhostRegTraceOn()) return;
    if (!g_RegTracePath[0]) {
        char tdir[MAX_PATH] = {0};
        DWORD dn = GetEnvironmentVariableA("GHOST_TRACE_DIR", tdir, MAX_PATH);
        if (dn == 0 || dn >= MAX_PATH) GetTempPathA(MAX_PATH, tdir);
        _snprintf_s(g_RegTracePath, sizeof(g_RegTracePath), _TRUNCATE, "%s\\ghost_registry_trace.log", tdir);
    }
    FILE* f = fopen(g_RegTracePath, "a");
    if (!f) return;
    SYSTEMTIME st; GetLocalTime(&st);
    fprintf(f, "[%02d:%02d:%02d.%03d] [T:%lu] ",
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, GetCurrentThreadId());
    va_list args;
    va_start(args, fmt);
    vfprintf(f, fmt, args);
    va_end(args);
    fprintf(f, "\n");
    fclose(f);
    /* Also print to stdout */
    printf("[GHOST-REG] ");
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    printf("\n");
}

static int IsNvidiaRelatedW(LPCWSTR str) {
    if (!str) return 0;
    const wchar_t* keywords[] = {
        L"NVIDIA", L"nvidia", L"Nvidia",
        L"NGX", L"ngx", L"nvngx",
        L"DLSS", L"dlss",
        L"nvlddmkm", L"NVLDDMKM",
        L"NvAPI", L"nvapi", L"NVAPI",
        L"OptiScaler", L"optiscaler",
        L"41FCC608",
        L"NvBackend", L"nvbackend",
        L"Display", L"GPU",
        NULL
    };
    for (int i = 0; keywords[i]; i++) {
        if (wcsstr(str, keywords[i])) return 1;
    }
    return 0;
}

static void RegStackTrace() {
    void* frames[8];
    WORD frameCount = RtlCaptureStackBackTrace(0, 8, frames, NULL);
    GhostRegLog("  Call stack:");
    for (WORD i = 0; i < frameCount; i++) {
        HMODULE hMod = NULL;
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)frames[i], &hMod);
        char moduleName[MAX_PATH] = "<unknown>";
        if (hMod) {
            GetModuleFileNameA(hMod, moduleName, MAX_PATH);
            char* filePart = strrchr(moduleName, '\\');
            if (filePart) filePart++; else filePart = moduleName;
            GhostRegLog("    [%d] %s + 0x%llX", i, filePart, (ULONGLONG)((BYTE*)frames[i] - (BYTE*)hMod));
        }
    }
}
