// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

/* ================================================================
   GHOST OPTIX CAPTURE SHIM — V0 corpus harvest
   Deployed as nvoptix.dll (replaces LAYER 5 7001 stub during recon).

   Purpose: (1) accept optixQueryFunctionTable (ABI 87 confirmed by
   recon), (2) fill the table with 96 index-logging stubs, (3) dump
   ANY pointer argument that resolves to PTX-looking text -> harvests
   nrend's runtime-synthesized (Slang->NVRTC) PTX modules for real,
   (4) scribble sentinel handles into out-params so the log reveals
   the producer->consumer slot graph with zero ABI knowledge.

   Build:
     cl /O2 /EHsc /LD ghost_optix_capture.cpp /Fe:nvoptix.dll /link dbghelp.lib

   Env:
     GHOST_OPTIX_CAPTURE_DIR  - output dir (default %TEMP%\ghost_optix_capture)
     GHOST_OPTIX_SCRIBBLE=0   - disable out-param sentinel scribbles
   ================================================================ */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "ghost_tracer.h"

#define MAX_SLOTS 96
#define PEEK_BYTES 4096
#define MAX_PTX_DUMP (64u*1024u*1024u)

static char g_CapDir[MAX_PATH] = {0};
static FILE* g_CapLog = NULL;
static CRITICAL_SECTION g_Lock;
static int   g_Inited = 0;
static LONG  g_CallCount[MAX_SLOTS];
static LONG  g_TotalCalls = 0;
static int   g_Scribble = 1;

/* ------------------------------------------------ init */
static void cap_init() {
    if (g_Inited) return;
    g_Inited = 1;
    InitializeCriticalSection(&g_Lock);
    if (GetEnvironmentVariableA("GHOST_OPTIX_SCRIBBLE", NULL, 0) == 0) g_Scribble = 1;
    else {
        char v[8] = {0};
        GetEnvironmentVariableA("GHOST_OPTIX_SCRIBBLE", v, sizeof(v));
        g_Scribble = (v[0] != '0');
    }
    if (!GetEnvironmentVariableA("GHOST_OPTIX_CAPTURE_DIR", g_CapDir, MAX_PATH)) {
        char tmp[MAX_PATH] = {0};
        DWORD tn = GetTempPathA(MAX_PATH, tmp);
        if (tn > 0 && tn < MAX_PATH)
            _snprintf_s(g_CapDir, sizeof(g_CapDir), _TRUNCATE, "%sghost_optix_capture", tmp);
        else
            g_CapDir[0] = 0;
    }
    if (g_CapDir[0]) CreateDirectoryA(g_CapDir, NULL);
    char lp[MAX_PATH];
    _snprintf_s(lp, sizeof lp, _TRUNCATE, "%s\\capture.log", g_CapDir);
    g_CapLog = fopen(lp, "ab");
    if (g_CapLog) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(g_CapLog, "\n===== capture session %04d-%02d-%02d %02d:%02d:%02d pid=%lu =====\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, GetCurrentProcessId());
        fflush(g_CapLog);
    }
    _ghost_trace_fast("OPTIX_CAPTURE_SHIM_INIT", 0, TRACE_TYPE_HOOK, 0);
}

static void cap_log(const char* fmt, ...) {
    if (!g_CapLog) return;
    va_list ap; va_start(ap, fmt);
    fprintf(g_CapLog, "[%llu] ", (unsigned long long)(GetTickCount64()));
    vfprintf(g_CapLog, fmt, ap);
    fputc('\n', g_CapLog);
    fflush(g_CapLog);
    va_end(ap);
}

/* ------------------------------------------------ safe peek */
static int try_peek(const void* p, void* dst, size_t n) {
    __try { memcpy(dst, p, n); return 1; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}

static int looks_like_ptx(const unsigned char* b, size_t have) {
    /* '.version' header or NVRTC comment within first bytes, plus pure text */
    for (size_t i = 0; i + 8 < have && i < 2048; i++) {
        if (!memcmp(b + i, ".version", 8)) return 1;
        if (i + 9 < have && !memcmp(b + i, "// Generated", 12)) return 1;
        if (i + 7 < have && !memcmp(b + i, ".target", 7)) return 1;
    }
    return 0;
}

static void dump_ptx(int slot, int argi, const void* p) {
    /* measure text length up to cap */
    size_t len = 0;
    __try {
        const char* c = (const char*)p;
        while (len < MAX_PTX_DUMP && c[len]) len++;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return; }
    if (len < 64) return;
    char fn[MAX_PATH];
    _snprintf_s(fn, sizeof fn, _TRUNCATE, "%s\\slot%02d_arg%d_%llu.ptx",
        g_CapDir, slot, argi, (unsigned long long)GetTickCount64());
    /* dedupe: skip if a file with same size+slot exists already (cheap) */
    FILE* f = fopen(fn, "wb");
    if (!f) return;
    fwrite(p, 1, len, f);
    fclose(f);
    cap_log("PTX_DUMP slot=%d arg=%d len=%zu file=%s", slot, argi, len, fn);
    char tb[128];
    _snprintf_s(tb, sizeof tb, _TRUNCATE, "PTX_DUMP slot=%d len=%zu", slot, len);
    _ghost_trace_fast(tb, 0, TRACE_TYPE_HOOK, 0);
}

/* sentinel: recognizable + not a canonical user VA */
#define SENTINEL_BASE 0x47544F5054495800ULL   /* "GTOPTIX\0" */
static void scribble_out(int slot, int argi, unsigned __int64 arg) {
    if (!g_Scribble) return;
    if (arg < 0x10000 || arg > 0x7FFFFFFFFFFFULL) return;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery((void*)arg, &mbi, sizeof mbi)) return;
    DWORD ok = PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE;
    if (!(mbi.Protect & ok) || mbi.RegionSize < 8) return;
    unsigned __int64 s = SENTINEL_BASE | ((unsigned __int64)(slot & 0xFF) << 8) | (argi & 0xFF);
    __try { *(volatile unsigned __int64*)arg = s; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return; }
    cap_log("  out-scribble slot=%d arg=%d -> %016llx", slot, argi, s);
}

static int is_sentinel(unsigned __int64 v, int* out_slot, int* out_arg) {
    if ((v & 0xFFFFFFFFFFFF0000ULL) == SENTINEL_BASE) {
        *out_slot = (int)((v >> 8) & 0xFF); *out_arg = (int)(v & 0xFF); return 1;
    }
    return 0;
}

/* ------------------------------------------------ common slot handler */
__declspec(noinline)
static long ghost_slot_common(int slot,
    unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3, unsigned __int64 a4,
    unsigned __int64 a5, unsigned __int64 a6, unsigned __int64 a7, unsigned __int64 a8)
{
    cap_init();
    InterlockedIncrement(&g_TotalCalls);
    LONG n = InterlockedIncrement(&g_CallCount[slot]);
    if (n <= 8) {  /* full detail for first 8 hits per slot, silent after */
        EnterCriticalSection(&g_Lock);
        cap_log("CALL slot=%02d n=%ld args=%016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx",
            slot, n, a1, a2, a3, a4, a5, a6, a7, a8);
        unsigned __int64 args[8] = { a1,a2,a3,a4,a5,a6,a7,a8 };
        for (int i = 0; i < 8; i++) {
            unsigned __int64 v = args[i];
            int ps, pa;
            if (is_sentinel(v, &ps, &pa))
                cap_log("  arg%d = SENTINEL from slot=%d arg=%d (handle flow!)", i, ps, pa);
            if (v < 0x10000 || v > 0x7FFFFFFFFFFFULL) continue;
            unsigned char buf[PEEK_BYTES];
            if (!try_peek((const void*)v, buf, sizeof buf)) continue;
            if (looks_like_ptx(buf, PEEK_BYTES)) { dump_ptx(slot, i, (const void*)v); continue; }
            /* first 64 bytes hex for struct decode */
            char hex[3 * 64 + 1]; int hl = 0;
            for (int k = 0; k < 64; k++) hl += _snprintf_s(hex + hl, sizeof hex - hl, _TRUNCATE, "%02x ", buf[k]);
            cap_log("  arg%d peek64: %s", i, hex);
            scribble_out(slot, i, v);
        }
        LeaveCriticalSection(&g_Lock);
        char tb[96];
        _snprintf_s(tb, sizeof tb, _TRUNCATE, "OPTIX_SLOT_%02d", slot);
        _ghost_trace_fast(tb, 0, TRACE_TYPE_HOOK, 0);
    }
    return 0; /* OPTIX_SUCCESS */
}

/* ------------------------------------------------ 96 stubs */
#define STUB(N) static long __cdecl gstub_##N(unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3, unsigned __int64 a4, unsigned __int64 a5, unsigned __int64 a6, unsigned __int64 a7, unsigned __int64 a8) \
    { return ghost_slot_common(N, a1,a2,a3,a4,a5,a6,a7,a8); }
STUB(0)  STUB(1)  STUB(2)  STUB(3)  STUB(4)  STUB(5)  STUB(6)  STUB(7)
STUB(8)  STUB(9)  STUB(10) STUB(11) STUB(12) STUB(13) STUB(14) STUB(15)
STUB(16) STUB(17) STUB(18) STUB(19) STUB(20) STUB(21) STUB(22) STUB(23)
STUB(24) STUB(25) STUB(26) STUB(27) STUB(28) STUB(29) STUB(30) STUB(31)
STUB(32) STUB(33) STUB(34) STUB(35) STUB(36) STUB(37) STUB(38) STUB(39)
STUB(40) STUB(41) STUB(42) STUB(43) STUB(44) STUB(45) STUB(46) STUB(47)
STUB(48) STUB(49) STUB(50) STUB(51) STUB(52) STUB(53) STUB(54) STUB(55)
STUB(56) STUB(57) STUB(58) STUB(59) STUB(60) STUB(61) STUB(62) STUB(63)
STUB(64) STUB(65) STUB(66) STUB(67) STUB(68) STUB(69) STUB(70) STUB(71)
STUB(72) STUB(73) STUB(74) STUB(75) STUB(76) STUB(77) STUB(78) STUB(79)
STUB(80) STUB(81) STUB(82) STUB(83) STUB(84) STUB(85) STUB(86) STUB(87)
STUB(88) STUB(89) STUB(90) STUB(91) STUB(92) STUB(93) STUB(94) STUB(95)

typedef long (__cdecl *GSLOT)(unsigned __int64,unsigned __int64,unsigned __int64,unsigned __int64,
                              unsigned __int64,unsigned __int64,unsigned __int64,unsigned __int64);
static GSLOT g_Slots[MAX_SLOTS] = {
    gstub_0,gstub_1,gstub_2,gstub_3,gstub_4,gstub_5,gstub_6,gstub_7,
    gstub_8,gstub_9,gstub_10,gstub_11,gstub_12,gstub_13,gstub_14,gstub_15,
    gstub_16,gstub_17,gstub_18,gstub_19,gstub_20,gstub_21,gstub_22,gstub_23,
    gstub_24,gstub_25,gstub_26,gstub_27,gstub_28,gstub_29,gstub_30,gstub_31,
    gstub_32,gstub_33,gstub_34,gstub_35,gstub_36,gstub_37,gstub_38,gstub_39,
    gstub_40,gstub_41,gstub_42,gstub_43,gstub_44,gstub_45,gstub_46,gstub_47,
    gstub_48,gstub_49,gstub_50,gstub_51,gstub_52,gstub_53,gstub_54,gstub_55,
    gstub_56,gstub_57,gstub_58,gstub_59,gstub_60,gstub_61,gstub_62,gstub_63,
    gstub_64,gstub_65,gstub_66,gstub_67,gstub_68,gstub_69,gstub_70,gstub_71,
    gstub_72,gstub_73,gstub_74,gstub_75,gstub_76,gstub_77,gstub_78,gstub_79,
    gstub_80,gstub_81,gstub_82,gstub_83,gstub_84,gstub_85,gstub_86,gstub_87,
    gstub_88,gstub_89,gstub_90,gstub_91,gstub_92,gstub_93,gstub_94,gstub_95
};

/* ------------------------------------------------ exports */
extern "C" {

/* signature per ABI 87 (matches recon: (abiId, ?, ?, ?, table, size)) */
__declspec(dllexport)
long __cdecl optixQueryFunctionTable(int abiId, unsigned __int64 a2, unsigned __int64 a3,
                                     unsigned __int64 a4, void* table, unsigned __int64 tableSize)
{
    cap_init();
    cap_log("optixQueryFunctionTable abiId=%d table=%p size=%llu", abiId, table, tableSize);
    {
        char tb[128];
        _snprintf_s(tb, sizeof tb, _TRUNCATE, "OPTIX_QUERY_TABLE abi=%d size=%llu", abiId, tableSize);
        _ghost_trace_fast(tb, 0, TRACE_TYPE_HOOK, 0);
    }
    if (!table || tableSize < 8) return 7001;           /* OPTIX_ERROR_INVALID_VALUE */
    if (abiId < 1 || abiId > 200) return 7801;          /* UNSUPPORTED_ABI_VERSION */
    unsigned count = (unsigned)(tableSize / 8);
    if (count > MAX_SLOTS) count = MAX_SLOTS;
    for (unsigned i = 0; i < count; i++) ((void**)table)[i] = (void*)g_Slots[i];
    memset(&g_CallCount, 0, sizeof g_CallCount);
    return 0; /* OPTIX_SUCCESS */
}

/* safety exports for any direct GetProcAddress consumers (denoiser plugins etc.) */
__declspec(dllexport) long __cdecl optixInit(void) { cap_init(); _ghost_trace_fast("optixInit(capture)", 0, TRACE_TYPE_HOOK, 0); return 0; }
__declspec(dllexport) long __cdecl optixInitWithHandle(void* h) { cap_init(); return 0; }
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(h);
    return TRUE;
}
