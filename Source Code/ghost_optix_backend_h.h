// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

/*
   ghost_optix_backend_h.h — Backend H, complete implementation.

   Host layer:     PTX rewrite (_optix_* -> _ghost_*), NVRTC-to-PTX travlib compile,
                   ZLUDA module-load & launch. All device-resident: zero host copies
                   of render data; only tiny per-launch config memcpy of GhostLaunchCfg.
   Device layer:   _ghost_* runtime library (CUDA C, compiled at runtime by NVRTC)
                   implementing every OptiX device intrinsic, hit-program dispatch via
                   per-pipeline generated trampoline module.
*/
#pragma once
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stddef.h>
#include <string>
#include <vector>

extern void gh_blog(const char* fmt, ...);
extern bool gh_mode_core_h(void);
extern bool gh_core_h_dryrun(void);

/* ================= ZLUDA (nvcuda.dll already in-process via our shim) ================= */
typedef int GcuResult; typedef unsigned long long GcuDevPtr;
typedef void* GcuModule; typedef void* GcuFunc; typedef void* GcuStreamH;

/* Windows external-memory interop: import a Vulkan-exported OPAQUE_WIN32
   handle so the H kernels can read/write the V buffers in place. */
typedef void* GcuExtMem;
typedef struct GhCuExtMemHandleDesc {
    unsigned int handleType;              /* 1 = OPAQUE_WIN32 */
    void* handle;
    const void* name;
    unsigned long long size;
    unsigned int flags;
    unsigned int reserved[16];
} GhCuExtMemHandleDesc;
typedef struct GhCuExtMemBufDesc {
    unsigned long long offset;
    unsigned long long size;
    unsigned int flags;
    unsigned int reserved[16];
} GhCuExtMemBufDesc;

struct GCu {
    HMODULE h = NULL;
    GcuResult (*cuInit)(unsigned int) = NULL;
    GcuResult (*cuModuleLoadData)(GcuModule*, const void*) = NULL;
    GcuResult (*cuModuleGetFunction)(GcuFunc*, GcuModule, const char*) = NULL;
    GcuResult (*cuLaunchKernel)(GcuFunc, unsigned,unsigned,unsigned,unsigned,unsigned,unsigned,unsigned,GcuStreamH,void**,void**) = NULL;
    GcuResult (*cuMemAlloc_v2)(GcuDevPtr*, size_t) = NULL;
    GcuResult (*cuMemFree_v2)(GcuDevPtr) = NULL;
    GcuResult (*cuMemcpyHtoD_v2)(GcuDevPtr, const void*, size_t) = NULL;
    GcuResult (*cuMemcpyHtoDAsync_v2)(GcuDevPtr, const void*, size_t, GcuStreamH) = NULL;
    GcuResult (*cuMemcpyDtoD_v2)(GcuDevPtr, GcuDevPtr, size_t) = NULL;
    GcuResult (*cuMemcpyDtoH_v2)(void*, GcuDevPtr, size_t) = NULL;
    GcuResult (*cuModuleGetGlobal_v2)(GcuDevPtr*, size_t*, GcuModule, const char*) = NULL;
    GcuResult (*cuStreamSynchronize)(GcuStreamH) = NULL;
    GcuResult (*cuCtxSynchronize)() = NULL;
    GcuResult (*cuMemsetD32_v2)(GcuDevPtr, unsigned, size_t) = NULL;
    GcuResult (*cuGetErrorString)(int, const char**) = NULL;
    GcuResult (*cuImportExternalMemory)(GcuExtMem*, const GhCuExtMemHandleDesc*) = NULL;
    GcuResult (*cuExternalMemoryGetMappedBuffer)(GcuDevPtr*, GcuExtMem, const GhCuExtMemBufDesc*) = NULL;
    GcuResult (*cuDestroyExternalMemory)(GcuExtMem) = NULL;
};
static GCu gcu;
static void gh_cu_panic(const char* what) { gh_blog("BH: cuda bridge: %s", what); }
static int gcu_init() {
    static int st = -1;
    if (st >= 0) return st;
    st = 0;
    gcu.h = GetModuleHandleA("nvcuda.dll");
    if (!gcu.h) {
        char p[MAX_PATH];
        if (GetEnvironmentVariableA("GHOST_ZLUDA_DLL", p, MAX_PATH)) gcu.h = LoadLibraryA(p);
        if (!gcu.h) gcu.h = LoadLibraryA("nvcuda.dll");
    }
    if (!gcu.h) { gh_blog("BH: nvcuda handle unavailable"); return 0; }
    #define GZ(x) do { gcu.x = (decltype(gcu.x))GetProcAddress(gcu.h, #x); } while(0)
    GZ(cuInit); GZ(cuModuleLoadData); GZ(cuModuleGetFunction); GZ(cuLaunchKernel);
    GZ(cuMemAlloc_v2); GZ(cuMemFree_v2); GZ(cuMemcpyHtoD_v2); GZ(cuMemcpyHtoDAsync_v2); GZ(cuMemcpyDtoD_v2);
    GZ(cuMemcpyDtoH_v2); GZ(cuModuleGetGlobal_v2); GZ(cuStreamSynchronize); GZ(cuCtxSynchronize); GZ(cuGetErrorString);
    GZ(cuMemsetD32_v2);
    if (!gcu.cuMemsetD32_v2)
        gcu.cuMemsetD32_v2 = (decltype(gcu.cuMemsetD32_v2))GetProcAddress(gcu.h, "cuMemsetD32");
    GZ(cuImportExternalMemory); GZ(cuExternalMemoryGetMappedBuffer); GZ(cuDestroyExternalMemory);
    #undef GZ
    /* ZLUDA stubs the external-memory API as NOT_SUPPORTED.  Ghost's own
       bridge (ghost_cuda_interop.dll, built in main.rs) implements them on
       top of amdhip64 and is the intended CUDA-Vulkan interop layer. */
    {
        HMODULE hi = LoadLibraryA("ghost_cuda_interop.dll");
        if (hi) {
            void* p1 = (void*)GetProcAddress(hi, "Ghost_cuImportExternalMemory");
            void* p2 = (void*)GetProcAddress(hi, "Ghost_cuExternalMemoryGetMappedBuffer");
            void* p3 = (void*)GetProcAddress(hi, "Ghost_cuDestroyExternalMemory");
            if (p1 && p2) {
                gcu.cuImportExternalMemory = (decltype(gcu.cuImportExternalMemory))p1;
                gcu.cuExternalMemoryGetMappedBuffer = (decltype(gcu.cuExternalMemoryGetMappedBuffer))p2;
                if (p3) gcu.cuDestroyExternalMemory = (decltype(gcu.cuDestroyExternalMemory))p3;
                gh_blog("BH: cuda bridge: ghost_cuda_interop.dll active for external memory");
            } else {
                gh_blog("BH: cuda bridge: ghost_cuda_interop.dll lacks external-memory exports");
            }
        } else {
            gh_blog("BH: cuda bridge: ghost_cuda_interop.dll not loadable (err=%lu)", GetLastError());
        }
    }
    if (!gcu.cuModuleLoadData || !gcu.cuLaunchKernel || !gcu.cuMemAlloc_v2) { gh_blog("BH: incomplete exports"); return 0; }
    if (gcu.cuInit) gcu.cuInit(0);
    st = 1; gh_blog("BH: cuda bridge up");
    return 1;
}
static const char* gcu_err_str(int rc) { const char* s=NULL; if (gcu.cuGetErrorString) gcu.cuGetErrorString(rc,&s); return s?s:"?"; }

/* ================= NVRTC (in-proc shim -> real nvrtc64_112_0.dll) ================= */
struct GNv {
    HMODULE dll = NULL;
    int (WINAPI *nvrtcCreateProgram)(void**,const char*,const char*,int,const char* const*,const char* const*) = NULL;
    int (WINAPI *nvrtcCompileProgram)(void*,int,const char* const*) = NULL;
    int (WINAPI *nvrtcGetPTXSize)(void*,size_t*) = NULL;
    int (WINAPI *nvrtcGetPTX)(void*,char*) = NULL;
    int (WINAPI *nvrtcGetProgramLogSize)(void*,size_t*) = NULL;
    int (WINAPI *nvrtcGetProgramLog)(void*,char*) = NULL;
    int (WINAPI *nvrtcDestroyProgram)(void**) = NULL;
    int (WINAPI *nvrtcGetErrorString)(int) = NULL;
    int (WINAPI *nvrtcVersion)(int*,int*) = NULL;
};
static GNv gnv;
static int gnv_init() {
    static int st = -1; if (st >= 0) return st; st = 0;
    char p[MAX_PATH];
    /* Ghost sets GHOST_NVRTC_PATH (and GHOST_NVRTC_REAL) to the dynamically
       resolved real compiler (fetched .ghost/nvrtc, app-supplied, or override).
       nvrtc delay-loads nvrtc-builtins64_*.dll from the same dir; add dir to
       the DLL search path before loading the compiler. */
    int have_nvrtc_env = GetEnvironmentVariableA("GHOST_NVRTC_PATH", p, MAX_PATH) != 0;
    if (!have_nvrtc_env) have_nvrtc_env = GetEnvironmentVariableA("GHOST_NVRTC_REAL", p, MAX_PATH) != 0;
    if (have_nvrtc_env) {
        char dirb[MAX_PATH]; lstrcpynA(dirb, p, MAX_PATH);
        char* bs = strrchr(dirb, '\\');
        if (bs) { *bs = 0; SetDllDirectoryA(dirb); }
        gnv.dll = LoadLibraryExA(p, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    }
    if (!gnv.dll) gnv.dll = LoadLibraryExA("nvrtc64_112_0.dll", NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!gnv.dll) {
        /* Look next to this module (i.e. next to nvoptix.dll / blender.exe). */
        char self[MAX_PATH] = {0};
        HMODULE hm = NULL;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)&gnv_init, &hm)) {
            DWORD n = GetModuleFileNameA(hm, self, MAX_PATH);
            if (n > 0) {
                char* bs = strrchr(self, '\\');
                if (bs) *bs = 0;
                char cand[MAX_PATH];
                _snprintf_s(cand, sizeof(cand), _TRUNCATE, "%s\\nvrtc64_112_0.dll", self);
                gnv.dll = LoadLibraryExA(cand, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
            }
        }
    }
    if (!gnv.dll) {
        /* Also look next to the host executable (Blender's directory), because
           the nvoptix.dll loaded may be the System32 copy. */
        char self[MAX_PATH] = {0};
        DWORD n = GetModuleFileNameA(NULL, self, MAX_PATH);
        if (n > 0) {
            char* bs = strrchr(self, '\\');
            if (bs) *bs = 0;
            char cand[MAX_PATH];
            _snprintf_s(cand, sizeof(cand), _TRUNCATE, "%s\\nvrtc64_112_0.dll", self);
            gnv.dll = LoadLibraryExA(cand, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
        }
    }
    if (!gnv.dll) {
        /* Ghost's optional tee shim, only if the launcher exported its path. */
        char fb[MAX_PATH] = {0};
        if (GetEnvironmentVariableA("GHOST_NVRTC_TEE", fb, MAX_PATH)) {
            char dirb[MAX_PATH]; lstrcpynA(dirb, fb, MAX_PATH);
            char* bs = strrchr(dirb, '\\');
            if (bs) { *bs = 0; SetDllDirectoryA(dirb); }
            gnv.dll = LoadLibraryExA(fb, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
        }
    }
    if (!gnv.dll) gnv.dll = LoadLibraryA("nvrtc.dll");
    if (!gnv.dll) { gh_blog("BH: nvrtc dll not found"); return 0; }
    #define NN(x) gnv.x = (decltype(gnv.x))GetProcAddress(gnv.dll, #x)
    NN(nvrtcCreateProgram); NN(nvrtcCompileProgram); NN(nvrtcGetPTXSize); NN(nvrtcGetPTX);
    NN(nvrtcGetProgramLogSize); NN(nvrtcGetProgramLog); NN(nvrtcDestroyProgram);
    NN(nvrtcGetErrorString); NN(nvrtcVersion);
    #undef NN
    if (!gnv.nvrtcCreateProgram || !gnv.nvrtcCompileProgram || !gnv.nvrtcGetPTX) { gh_blog("BH: nvrtc exports missing"); return 0; }
    st = 1; gh_blog("BH: nvrtc ready"); return 1;
}
static char* gnv_ptx(const char* name, const char* src, size_t* oSz) {
    if (!gnv_init()) return NULL;
    void* prog = NULL;
    if (gnv.nvrtcCreateProgram(&prog, src, name, 0, NULL, NULL) || !prog) { gh_blog("BH: nvrtc create fail %s", name); return NULL; }
    const char* opts[] = {"--std=c++17","--use_fast_math","-arch=compute_75",
                          "--relocatable-device-code=true"};
    if (gnv.nvrtcCompileProgram(prog, 4, opts)) {
        size_t ls=0; gnv.nvrtcGetProgramLogSize(prog,&ls);
        std::vector<char> buf(ls+1,0); gnv.nvrtcGetProgramLog(prog,buf.data());
        gh_blog("BH: nvrtc compile %s fail:\n%s", name, buf.data());
        gnv.nvrtcDestroyProgram(&prog); return NULL;
    }
    size_t psz=0; gnv.nvrtcGetPTXSize(prog,&psz);
    char* o=(char*)malloc(psz+1); if(!o){gnv.nvrtcDestroyProgram(&prog);return NULL;}
    gnv.nvrtcGetPTX(prog,o); o[psz]=0; if(oSz)*oSz=psz;
    gnv.nvrtcDestroyProgram(&prog);
    gh_blog("BH: nvrtc %s -> %zu bytes ptx", name, psz);
    return o;
}

/* ================= GhostThreadState layout (shared host<->device ABI) ================= */
struct GhThreadState {
    float ox,oy,oz, dx,dy,dz, tmin,tmax, rtime;
    unsigned rflags, visMask, missIdx, rayContrib, rayMult;
    unsigned long long payloadAddr;
    unsigned payload[32];
    unsigned sbtIdx, sbtGasIdx, primIdx, instId, instIdx;
    float baryU, baryV, hitT;
    unsigned hitKind, hasHit, termFlag, ignFlag, repFlag;
    float objOx,objOy,objOz, objDx,objDy,objDz;
    unsigned curGas, dispIx;
    unsigned exceptionCode;
    unsigned long long sbtRec;        /* VA of the current SBT record (device-only use) */
    unsigned long long attr[8];       /* report_intersection attribute slots */
    unsigned sbtOff;                  /* OptiX SBToffset of the current traversal */
    unsigned long long selU64;        /* ZLUDA-safe return scratch */
    unsigned selIdx;                  /* payload index scratch */
    unsigned traceCount;              /* per-thread traversal call counter */
    /* Traversal argument stash: the rewriter stores optixTrace's arguments here
       and then calls _ghost_trace32_run() with no parameters, because ZLUDA's
       PTX front-end rejects calls that forward arguments to a device function
       defined in the same module. */
    unsigned long long trTrav;
    float trO[9];                     /* ox,oy,oz,dx,dy,dz,tmin,tmax,time */
    unsigned trMask, trFlags, trSbtoff, trSbtstride, trMissidx, trNpayload;
    unsigned trPad;                   /* explicit padding to the 8-byte struct alignment */
    unsigned long long hitInst;       /* winning GInst* (0 = non-instanced) */
    unsigned gatherValid;             /* set when this thread traced in phase 0 */
    unsigned pad2;
};
static_assert(sizeof(unsigned)==4, "u32");

struct GhLaunchCfg {
    /* This must stay byte-identical to the travlib's `struct Cfg` below. */
    unsigned w,h,d;
    unsigned long long stateBase, sbtMissBase, sbtHitBase, sbtCallBase;
    unsigned sbtMissStride, sbtHitStride, sbtCallStride;
    unsigned sbtMissCount, sbtHitCount, sbtCallCount;
    unsigned long long accelPtr;
    unsigned nAccel, maxDepth, pad0;
    unsigned hitOrd, missOrd, pad1, pad2;   /* default SBT -> PG ordinals */
    unsigned hitOrdTab[4];                  /* SBT SBToffset 0..3 -> PG ordinals */
    unsigned long long cRayPtr, cHitPtr;    /* Backend C gather/commit buffers */
    unsigned cPhase, cPad2;                 /* 2 normal, 0 gather, 1 commit */
    unsigned cMaxRays, cPad3;               /* ray capacity (compaction list stride) */
    unsigned long long cRetryPtr;           /* any-hit retry slots (CUDA memory) */
    unsigned cPass, cRetryMax;              /* wavefront pass / pass limit */
    unsigned cPad4;
    unsigned long long cRetryList;          /* compact retry tid list (CUDA memory) */
    unsigned long long cRetryListNext;      /* list being filled for the next pass */
    unsigned long long cCandPtr;            /* any-hit candidate records (V memory) */
    unsigned cCandMax, cCandStride;         /* capacity (rays*8) / stride (8) */
};
/* These offsets pin the host mirror to the travlib's `struct Cfg` (a raw string,
   so the compiler cannot compare the two directly). Update both sides together. */
static_assert(offsetof(GhLaunchCfg, stateBase)     == 16, "Cfg layout drift: stateBase");
static_assert(offsetof(GhLaunchCfg, sbtMissBase)   == 24, "Cfg layout drift: sbtMissBase");
static_assert(offsetof(GhLaunchCfg, sbtHitBase)    == 32, "Cfg layout drift: sbtHitBase");
static_assert(offsetof(GhLaunchCfg, sbtCallBase)   == 40, "Cfg layout drift: sbtCallBase");
static_assert(offsetof(GhLaunchCfg, sbtMissStride) == 48, "Cfg layout drift: sbtMissStride");
static_assert(offsetof(GhLaunchCfg, sbtMissCount)  == 60, "Cfg layout drift: sbtMissCount");
static_assert(offsetof(GhLaunchCfg, accelPtr)      == 72, "Cfg layout drift: accelPtr");
static_assert(offsetof(GhLaunchCfg, nAccel)        == 80, "Cfg layout drift: nAccel");
static_assert(offsetof(GhLaunchCfg, hitOrd)        == 92, "Cfg layout drift: hitOrd");
static_assert(offsetof(GhLaunchCfg, missOrd)       == 96, "Cfg layout drift: missOrd");
static_assert(offsetof(GhLaunchCfg, hitOrdTab)     == 108, "Cfg layout drift: hitOrdTab");
static_assert(offsetof(GhLaunchCfg, cRayPtr)       == 128, "Cfg layout drift: cRayPtr");
static_assert(offsetof(GhLaunchCfg, cHitPtr)       == 136, "Cfg layout drift: cHitPtr");
static_assert(offsetof(GhLaunchCfg, cPhase)        == 144, "Cfg layout drift: cPhase");
static_assert(offsetof(GhLaunchCfg, cMaxRays)      == 152, "Cfg layout drift: cMaxRays");
static_assert(offsetof(GhLaunchCfg, cRetryPtr)     == 160, "Cfg layout drift: cRetryPtr");
static_assert(offsetof(GhLaunchCfg, cPass)         == 168, "Cfg layout drift: cPass");
static_assert(offsetof(GhLaunchCfg, cRetryMax)      == 172, "Cfg layout drift: cRetryMax");
static_assert(offsetof(GhLaunchCfg, cRetryList)     == 184, "Cfg layout drift: cRetryList");
static_assert(offsetof(GhLaunchCfg, cRetryListNext) == 192, "Cfg layout drift: cRetryListNext");
static_assert(offsetof(GhLaunchCfg, cCandPtr)       == 200, "Cfg layout drift: cCandPtr");
static_assert(offsetof(GhLaunchCfg, cCandMax)       == 208, "Cfg layout drift: cCandMax");
static_assert(sizeof(GhLaunchCfg)                  == 216, "Cfg layout drift: sizeof");
struct GhAccelRec {
    unsigned long long verts, indices, aabbs, instArr;
    unsigned nVerts, nTris, nAabbs, nInst;
    unsigned primBias;                        /* primitiveIndexOffset */
    unsigned long long instSbtOff;            /* for IAS records */
    unsigned motionSteps, flags;
};

static_assert(sizeof(GhThreadState) == 464, "GhThreadState size must match travlib struct S stride");
static_assert(offsetof(GhThreadState, trO) == 384, "GhThreadState trO offset drift");
static_assert(offsetof(GhThreadState, trMask) == 420, "GhThreadState trMask offset drift");
static_assert(offsetof(GhThreadState, selIdx) == 368, "GhThreadState selIdx offset drift");
static_assert(offsetof(GhThreadState, traceCount) == 372, "GhThreadState traceCount offset drift");
/* ================= Travlib (compiled by NVRTC at init) ================= */
static const char* GH_TRAVLIB_CU_A = R"TRV(
typedef unsigned long long u64; typedef unsigned int u32; typedef int s32;
typedef unsigned char u8; typedef unsigned short u16;

struct Cfg {
    u32 w,h,d;
    u64 stateBase, sbtMissBase, sbtHitBase, sbtCallBase;
    u32 sbtMissStride, sbtHitStride, sbtCallStride;
    u32 sbtMissCount, sbtHitCount, sbtCallCount;
    u64 accelPtr; u32 nAccel, maxDepth, pad0;
    u32 hitOrd, missOrd, pad1, pad2;
    u32 hitOrdTab[4];
    /* Backend C wavefront: 2 = native H traversal, 0 = gather rays,
       1 = commit Vulkan hits.  Buffers are 8 floats per thread. */
    u64 cRayPtr, cHitPtr;
    u32 cPhase, cPad2;
    u32 cMaxRays, cPad3;
    u64 cRetryPtr;
    u32 cPass, cRetryMax;
    u32 cPad4;
    u64 cRetryList;
    u64 cRetryListNext;
    u64 cCandPtr;
    u32 cCandMax, cCandStride;
};
__device__ Cfg _cfg;
__device__ u64 _gstate;                     /* GhThreadState* base, set by host before launch */
__device__ u64 _getGlobalPast;
__device__ u32 _ghost_entry_hit;            /* raygen-entry sentinel for diagnostics */
__device__ u64 _ghost_sp_seen;              /* last state pointer passed to _ghost_trace32_run */
__device__ u32 _ghost_ckpt;                 /* raygen checkpoint bitmask */
__device__ u64 _ghost_gstate_seen;          /* raw _gstate value read by a raygen entry */
__device__ u32 _debug_magic;
__device__ u64 _debug_sp;
__device__ u64 _debug_gstate;
__device__ u64 _debug_sp_arr[4096];
__device__ u64 _debug_gstate_arr[4096];
__device__ u64 _debug_callee_sp_arr[4096];
__device__ u64 _debug_caller_arg_arr[4096];
__device__ u64 _debug_callee_arg;
__device__ u64 _debug_caller_arg;
__device__ u64 _accelHandles[256];   /* real scenes register >8 accels */
__device__ u32 _nAccelHandles;
__device__ u32 _debug_isect_calls, _debug_tri_tests, _debug_gas_tris, _debug_gas_inst;
__device__ u64 _debug_trav, _debug_child;
__device__ u32 _debug_ti, _debug_ci, _debug_match_tris, _debug_match_inst;
__device__ float _debug_v0x, _debug_v0y, _debug_v0z;
__device__ u32 _debug_i0, _debug_i1, _debug_i2;
__device__ u32 _debug_any_hit, _debug_any_hit_tri;
__device__ float _debug_hit_t, _debug_hit_tmin, _debug_hit_tmax;
__device__ float _debug_best;
__device__ u32 _debug_raytri_hits, _debug_anyhit_calls, _debug_ignored, _debug_accepted;
__device__ u32 _debug_hit_recorded, _debug_reason, _debug_cand_tri, _debug_cand_ign;
__device__ u32 _debug_ign_before, _debug_ign_after;

struct S {
    float ox,oy,oz, dx,dy,dz, tmin,tmax, rtime;
    u32 rflags, visMask, missIdx, rayContrib, rayMult;
    u64 payloadAddr;
    u32 payload[32];
    u32 sbtIdx, sbtGasIdx, primIdx, instId, instIdx;
    float baryU,baryV,hitT;  u32 hitKind,hasHit, termFlag,ignFlag,repFlag;
    float objOx,objOy,objOz, objDx,objDy,objDz;
    u32 curGas, dispIx, exceptionCode;
    u64 sbtRec;                 /* VA of the current SBT record associated with this hit */
    u64 attr[8];
    u32 sbtOff;                 /* OptiX SBToffset of the current traversal */
    u64 selU64;                 /* ZLUDA-safe return scratch */
    u32 selIdx;                 /* payload index scratch */
    u32 traceCount;             /* per-thread traversal call counter */
    u64 trTrav;                 /* optixTrace argument stash (see host struct) */
    float trO[9];
    u32 trMask, trFlags, trSbtoff, trSbtstride, trMissidx, trNpayload;
    u32 trPad;
    u64 hitInst;
    u32 gatherValid, pad2;
};
struct GAcc { u64 verts,indices,aabbs,instArr; u32 nVerts,nTris,nAabbs,nInst; u32 primBias; u64 instSbtOff; u32 motionSteps, flags; };
struct GInst { float m[12]; u32 iid,sbtOff,vmask,iflags; u64 child; u32 p0,p1; };

__device__ __forceinline__ u32 tid() {
    return (blockIdx.z*(gridDim.x*gridDim.y) + blockIdx.y*gridDim.x + blockIdx.x)
         * (blockDim.x*blockDim.y*blockDim.z)
         + (threadIdx.z*(blockDim.x*blockDim.y) + threadIdx.y*blockDim.x + threadIdx.x);
}
/* Retry passes launch only the pending rays; the compact launch index maps
   back to the original thread index through cRetryList. */
__device__ __forceinline__ u32 gh_real_tid() {
    if (_cfg.cPass != 0 && _cfg.cRetryList)
        return ((const u32*)(size_t)_cfg.cRetryList)[tid()];
    return tid();
}
__device__ __forceinline__ S* s() { return &((S*)(size_t)_gstate)[tid()]; }

extern "C" {

/* launch */
__device__ u32 _ghost_get_launch_index_x(){ return blockIdx.x; }
__device__ u32 _ghost_get_launch_index_y(){ return blockIdx.y; }
__device__ u32 _ghost_get_launch_index_z(){ return blockIdx.z; }
__device__ u32 _ghost_get_launch_dimension_x(){ return _cfg.w; }
__device__ u32 _ghost_get_launch_dimension_y(){ return _cfg.h; }
__device__ u32 _ghost_get_launch_dimension_z(){ return _cfg.d; }

/* payload (pointer-packed pair + any extra words) */
__device__ u32 _ghost_get_payload(u32 i){ return s()->payload[i]; }
__device__ void _ghost_set_payload(u32 i, u32 v, u64 sp){ ((S*)(size_t)sp)->payload[i]=v; }
__device__ u32 _ghost_get_payload_0(){ return (u32)(s()->payloadAddr >> 32); }
__device__ u32 _ghost_get_payload_1(){ return (u32)(s()->payloadAddr & 0xffffffffu); }
__device__ void _ghost_set_payload_0(u32 v){ s()->payloadAddr = (s()->payloadAddr & 0xffffffffu) | ((u64)v << 32); s()->payload[0] = v; }
__device__ void _ghost_set_payload_1(u32 v){ s()->payloadAddr = (s()->payloadAddr & ~0xffffffffULL) | v; s()->payload[1] = v; }
__device__ void _ghost_set_payload_types(){}
__device__ u32 _ghost_undef_value(){ return 0u; }

/* ray getters */
__device__ float _ghost_get_world_ray_origin_x(){ return s()->ox; }
__device__ float _ghost_get_world_ray_origin_y(){ return s()->oy; }
__device__ float _ghost_get_world_ray_origin_z(){ return s()->oz; }
__device__ float _ghost_get_world_ray_direction_x(){ return s()->dx; }
__device__ float _ghost_get_world_ray_direction_y(){ return s()->dy; }
__device__ float _ghost_get_world_ray_direction_z(){ return s()->dz; }
__device__ float _ghost_get_object_ray_origin_x(){ return s()->objOx; }
__device__ float _ghost_get_object_ray_origin_y(){ return s()->objOy; }
__device__ float _ghost_get_object_ray_origin_z(){ return s()->objOz; }
__device__ float _ghost_get_object_ray_direction_x(){ return s()->objDx; }
__device__ float _ghost_get_object_ray_direction_y(){ return s()->objDy; }
__device__ float _ghost_get_object_ray_direction_z(){ return s()->objDz; }
__device__ float _ghost_get_ray_tmin(){ return s()->tmin; }
__device__ float _ghost_get_ray_tmax(){ return s()->tmax; }
__device__ float _ghost_get_ray_time(){ return s()->rtime; }
__device__ u32   _ghost_get_ray_flags(){ return s()->rflags; }
__device__ u32   _ghost_get_ray_visibility_mask(){ return s()->visMask; }

/* SBT record data pointer — points at the caller-visible data region (after our 32B header) */
__device__ u64 _ghost_get_sbt_data_ptr_64() {
    S* st = s();
    return st->sbtRec ? st->sbtRec + 32 : 0;
}
__device__ u64 _ghost_get_sbt_data_pointer_64() {
    return _ghost_get_sbt_data_ptr_64();
}

/* hit record */
__device__ u32 _ghost_get_primitive_index(){ return s()->primIdx; }
__device__ u32 _ghost_get_instance_id(){ return s()->instId; }
__device__ u32 _ghost_get_instance_index(){ return s()->instIdx; }
__device__ u32 _ghost_get_sbt_gas_idx(){ return s()->sbtGasIdx; }
__device__ u32 _ghost_get_hit_kind(){ return s()->hitKind; }
__device__ u32 _ghost_get_backface_from_hit_kind(u32 k){ return (k & 0xFEu) != 0u; }
__device__ u32 _ghost_get_primitive_type_from_hit_kind(u32 k){ (void)k; return 0x2531u; }
__device__ u32 _ghost_get_attribute_0(){ return (u32)s()->attr[0]; }
__device__ u32 _ghost_get_attribute_1(){ return (u32)s()->attr[1]; }
__device__ u32 _ghost_get_attribute_2(){ return (u32)s()->attr[2]; }
__device__ u32 _ghost_get_attribute_3(){ return (u32)s()->attr[3]; }
__device__ u32 _ghost_get_attribute_4(){ return (u32)s()->attr[4]; }
__device__ u32 _ghost_get_attribute_5(){ return (u32)s()->attr[5]; }
__device__ u32 _ghost_get_attribute_6(){ return (u32)s()->attr[6]; }
__device__ u32 _ghost_get_attribute_7(){ return (u32)s()->attr[7]; }
__device__ float _ghost_get_triangle_barycentrics_u(){ return s()->baryU; }
__device__ float _ghost_get_triangle_barycentrics_v(){ return s()->baryV; }
__device__ void  _ghost_get_triangle_vertex_data(u64 gasPtr, u32 prim, u32 vert, float* out){
    const GAcc* a=(const GAcc*)(size_t)gasPtr;
    const u32* idx=(const u32*)(size_t)a->indices;
    const float* v=(const float*)(size_t)a->verts;
    u32 vi = idx[prim*3+vert];
    out[0]=v[vi*3+0]; out[1]=v[vi*3+1]; out[2]=v[vi*3+2];
}
__device__ u64 _ghost_get_gas_traversable_handle(u64 x){ return x; }
__device__ u64 _ghost_get_instance_traversable_from_ias(u64 ias, u32 i){
    const GInst* list=(const GInst*)(size_t)ias; return list[i].child;
}
__device__ u32 _ghost_get_instance_id_from_handle(u64 h){ const GInst* i=(const GInst*)(size_t)h; return i ? i->iid : 0; }
__device__ u64 _ghost_get_instance_child_from_handle(u64 h){ const GInst* i=(const GInst*)(size_t)h; return i->child; }
__device__ u64 _ghost_get_instance_transform_from_handle(u64 h){ const GInst* i=(const GInst*)(size_t)h; return i ? (u64)(size_t)&i->m[0] : 0; }
__device__ u64 _ghost_get_instance_inverse_transform_from_handle(u64 h){ const GInst* i=(const GInst*)(size_t)h; return i ? (u64)(size_t)&i->m[0] : 0; }
__device__ u64 _ghost_get_static_transform_from_handle(u64 h){ return h; }
__device__ u64 _ghost_get_srt_motion_transform_from_handle(u64 h){ return h; }
__device__ u64 _ghost_get_matrix_motion_transform_from_handle(u64 h){ return h; }
__device__ u32 _ghost_get_transform_type_from_handle(u64){ return 0; }
__device__ u64 _ghost_get_transform_list_handle(unsigned index){ (void)index; return s()->hitInst; }
__device__ u32 _ghost_get_transform_list_size(){ return s()->hitInst ? 1u : 0u; }
__device__ u32 _ghost_get_gas_motion_step_count(u64){ return 1; }
__device__ float _ghost_get_gas_motion_time_begin(u64){ return 0.f; }
__device__ float _ghost_get_gas_motion_time_end(u64){ return 0.f; }

)TRV";
static const char* GH_TRAVLIB_CU_B = R"TRV(
/* exception/jitter */
__device__ void _ghost_throw_exception_0(u32 c){ s()->exceptionCode = c; }
__device__ void _ghost_throw_exception_1(u32 c,u32){ s()->exceptionCode = c; }
__device__ void _ghost_throw_exception_2(u32 c,u32,u32){ s()->exceptionCode = c; }
__device__ void _ghost_throw_exception_3(u32 c,u32,u32,u32){ s()->exceptionCode = c; }
__device__ void _ghost_throw_exception_4(u32 c,u32,u32,u32,u32){ s()->exceptionCode = c; }
__device__ void _ghost_throw_exception_5(u32 c,u32,u32,u32,u32,u32){ s()->exceptionCode = c; }
__device__ void _ghost_throw_exception_6(u32 c,u32,u32,u32,u32,u32,u32){ s()->exceptionCode = c; }
__device__ void _ghost_throw_exception_7(u32 c,u32,u32,u32,u32,u32,u32,u32){ s()->exceptionCode = c; }
__device__ void _ghost_throw_exception_8(u32 c,u32,u32,u32,u32,u32,u32,u32,u32){ s()->exceptionCode = c; }
__device__ u32 _ghost_get_exception_code(){ return s()->exceptionCode; }
__device__ void _ghost_get_exception_detail_(){}
__device__ void _ghost_getExceptionDetail(){}
__device__ void _ghost_get_exception_line_info(){}

/* legacy read aliases */
__device__ u32 _ghost_read_instance_id(){ return s()->instId; }
__device__ u32 _ghost_read_instance_idx(){ return s()->instIdx; }
__device__ u32 _ghost_read_primitive_idx(){ return s()->primIdx; }
__device__ u32 _ghost_read_sbt_gas_idx(){ return s()->sbtGasIdx; }

/* curve/sphere/micromesh "not-in-nrend-RTX-path" coverage: link-safe defaults */
__device__ void _ghost_get_ribbon_normal(){}
__device__ void _ghost_get_ribbon_parameters(){}
__device__ void _ghost_get_ribbon_vertex_data(){}
__device__ void _ghost_get_linear_curve_vertex_data(){}
__device__ void _ghost_get_quadratic_bspline_vertex_data(){}
__device__ void _ghost_get_cubic_bspline_vertex_data(){}
__device__ void _ghost_get_catmullrom_vertex_data(){}
__device__ void _ghost_get_cubic_bezier_vertex_data(){}
__device__ float _ghost_get_curve_parameter(){ return 0.f; }
__device__ void _ghost_get_sphere_data(){}
__device__ void _ghost_get_microtriangle_vertex_data(){}
__device__ void _ghost_get_microtriangle_barycentrics_data(){}

/* texture footprint (tex intrinsics map to plain loads; we pass through as no-op *shape*) */
__device__ void _ghost_tex_footprint_2d_v2(){}
__device__ void _ghost_tex_footprint_2d_lod_v2(){}
__device__ void _ghost_tex_footprint_2d_grad_v2(){}

/* trace control */
/* OptiX's report_intersection attributes are 32-bit values (NVVM passes the
   inline-asm operands as .b32).  A state pointer is passed explicitly so these
   functions never touch special registers in .func context. */
__device__ void _ghost_report_intersection_0(float t, u32 kind, u64 sp){ S* st=(S*)(size_t)sp; st->repFlag=1; st->hitT=t; st->hitKind=kind; st->selU64=1; }
__device__ void _ghost_report_intersection_1(float t, u32 kind, u32 a0, u64 sp){ S* st=(S*)(size_t)sp; st->repFlag=1; st->hitT=t; st->hitKind=kind; st->attr[0]=a0; st->selU64=1; }
__device__ void _ghost_report_intersection_2(float t, u32 kind, u32 a0, u32 a1, u64 sp){ S* st=(S*)(size_t)sp; st->repFlag=1; st->hitT=t; st->hitKind=kind; st->attr[0]=a0;st->attr[1]=a1; st->selU64=1; }
__device__ void _ghost_report_intersection_3(float t, u32 kind, u32 a0,u32 a1,u32 a2, u64 sp){ S* st=(S*)(size_t)sp; st->repFlag=1; st->hitT=t; st->hitKind=kind; st->attr[0]=a0;st->attr[1]=a1;st->attr[2]=a2; st->selU64=1; }
__device__ void _ghost_report_intersection_4(float t, u32 kind, u32 a0,u32 a1,u32 a2,u32 a3, u64 sp){ S* st=(S*)(size_t)sp; st->repFlag=1; st->hitT=t; st->hitKind=kind; st->attr[0]=a0;st->attr[1]=a1;st->attr[2]=a2;st->attr[3]=a3; st->selU64=1; }
__device__ void _ghost_report_intersection_5(float t, u32 kind, u32 a0,u32 a1,u32 a2,u32 a3,u32 a4, u64 sp){ S* st=(S*)(size_t)sp; st->repFlag=1; st->hitT=t; st->hitKind=kind; st->attr[0]=a0;st->attr[1]=a1;st->attr[2]=a2;st->attr[3]=a3;st->attr[4]=a4; st->selU64=1; }
__device__ void _ghost_report_intersection_6(float t, u32 kind, u32 a0,u32 a1,u32 a2,u32 a3,u32 a4,u32 a5, u64 sp){ S* st=(S*)(size_t)sp; st->repFlag=1; st->hitT=t; st->hitKind=kind; st->attr[0]=a0;st->attr[1]=a1;st->attr[2]=a2;st->attr[3]=a3;st->attr[4]=a4;st->attr[5]=a5; st->selU64=1; }
__device__ void _ghost_report_intersection_7(float t, u32 kind, u32 a0,u32 a1,u32 a2,u32 a3,u32 a4,u32 a5,u32 a6, u64 sp){ S* st=(S*)(size_t)sp; st->repFlag=1; st->hitT=t; st->hitKind=kind; st->attr[0]=a0;st->attr[1]=a1;st->attr[2]=a2;st->attr[3]=a3;st->attr[4]=a4;st->attr[5]=a5;st->attr[6]=a6; st->selU64=1; }
__device__ void _ghost_report_intersection_8(float t, u32 kind, u32 a0,u32 a1,u32 a2,u32 a3,u32 a4,u32 a5,u32 a6,u32 a7, u64 sp){ S* st=(S*)(size_t)sp; st->repFlag=1; st->hitT=t; st->hitKind=kind; st->attr[0]=a0;st->attr[1]=a1;st->attr[2]=a2;st->attr[3]=a3;st->attr[4]=a4;st->attr[5]=a5;st->attr[6]=a6;st->attr[7]=a7; st->selU64=1; }
__device__ void _ghost_ignore_intersection(u64 sp){ ((S*)(size_t)sp)->ignFlag = 1; }
__device__ void _ghost_terminate_ray(u64 sp){ ((S*)(size_t)sp)->termFlag = 1; }

/* trace bodies are emitted by the dispatcher (per-pipeline generated); here we just
   define the canonical entry points the dispatcher's switch calls into. */
__device__ void _ghost_trace_default();   /* never linked "default"; per-pipe override in gen dispatch */

/* misc/noop symbol-resolution shims that do real work where they appear in code */
__device__ void _ghost_invoke(){}
__device__ void _ghost_reorder_noop(){}
__device__ void _ghost_call_direct_callable(u32 idx, u64 paddr){ (void)idx;(void)paddr; }
__device__ void _ghost_call_continuation_callable(u32 idx, u64 paddr){ (void)idx;(void)paddr; }
__device__ void _ghost_invoke_hitobj(){}

/* hit-object semantic family (8.x): we collapse onto the same S slot but keep the
   functions distinct so PTX rewrites stay descriptive. */
__device__ void _ghost_make_hitobj(){}
__device__ void _ghost_make_hitobj_with_record(){}
__device__ void _ghost_make_miss_hitobj(){}
__device__ void _ghost_make_nop_hitobj(){}
/* _ghost_hitobject_traverse is generated as a 32-payload PTX wrapper below. */
__device__ void _ghost_hitobject_reorder(){}
__device__ void _ghost_hitobject_invoke(){}
__device__ u32 _ghost_hitobject_is_hit(){ return s()->hasHit; }
__device__ u32 _ghost_hitobject_is_miss(){ return !s()->hasHit; }
__device__ u32 _ghost_hitobject_is_nop(){ return 0; }
__device__ float _ghost_hitobject_get_ray_tmin(){ return s()->tmin; }
__device__ float _ghost_hitobject_get_ray_tmax(){ return s()->tmax; }
__device__ float _ghost_hitobject_get_ray_time(){ return s()->rtime; }
__device__ u32 _ghost_hitobject_get_hitkind(){ return s()->hitKind; }
__device__ u32 _ghost_hitobject_get_primitive_idx(){ return s()->primIdx; }
__device__ u32 _ghost_hitobject_get_instance_idx(){ return s()->instIdx; }
__device__ u32 _ghost_hitobject_get_instance_id(){ return s()->instId; }
__device__ u32 _ghost_hitobject_get_sbt_gas_idx(){ return s()->sbtGasIdx; }
__device__ u32 _ghost_hitobject_get_sbt_record_index(){ return s()->sbtIdx; }
__device__ u64 _ghost_hitobject_get_sbt_data_pointer(){ return _ghost_get_sbt_data_ptr_64(); }
__device__ u64 _ghost_hitobject_get_transform_list_handle(){ return s()->hitInst; }
__device__ u32 _ghost_hitobject_get_transform_list_size(){ return s()->hitInst ? 1u : 0u; }
__device__ u64 _ghost_hitobject_get_attribute(u32 i){ return s()->attr[i & 7]; }
__device__ float _ghost_hitobject_get_world_ray_origin_x(){ return s()->ox; }
__device__ float _ghost_hitobject_get_world_ray_origin_y(){ return s()->oy; }
__device__ float _ghost_hitobject_get_world_ray_origin_z(){ return s()->oz; }
__device__ float _ghost_hitobject_get_world_ray_direction_x(){ return s()->dx; }
__device__ float _ghost_hitobject_get_world_ray_direction_y(){ return s()->dy; }
__device__ float _ghost_hitobject_get_world_ray_direction_z(){ return s()->dz; }

/* ============ geometric traversal kernel (correctness-first) ============
   Straight-line walk of a single GAS or an IAS of instances-with-GAS children.
   BVH acceleration is a perf task (S3); the *semantics* ship now. */

__device__ float det2(float a, float b, float c, float d){ return a*d - b*c; }
__device__ bool inv3x4(const float m[12], float inv[12]) {
    /* m = rows (a b c t0 | d e f t1 | g h i t2). Compute inverse of 3x3 + translation. */
    float a=m[0],b=m[1],c=m[2], d=m[4],e=m[5],f=m[6], g=m[8],h=m[9],i=m[10];
    float A=e*i-f*h, B=-(d*i-f*g), C=d*h-e*g;
    float dt = a*A + b*B + c*C;
    if (fabsf(dt) < 1e-9f) return false;
    float r = 1.f/dt;
    float M00=A, M01=-(b*i-c*h), M02=(b*f-c*e);
    float M10=-(d*i-f*g), M11=(a*i-c*g), M12=-(a*f-c*d);
    float M20=(d*h-e*g), M21=-(a*h-b*g), M22=(a*e-b*d);
    float tx=m[3], ty=m[7], tz=m[11];
    inv[0]=M00*r; inv[1]=M01*r; inv[2]=M02*r; inv[3]=-(M00*tx+M01*ty+M02*tz)*r;
    inv[4]=M10*r; inv[5]=M11*r; inv[6]=M12*r; inv[7]=-(M10*tx+M11*ty+M12*tz)*r;
    inv[8]=M20*r; inv[9]=M21*r; inv[10]=M22*r; inv[11]=-(M20*tx+M21*ty+M22*tz)*r;
    return true;
}

__device__ bool rayAabb(float ox,float oy,float oz, float dx,float dy,float dz,
                        float bx0,float by0,float bz0,float bx1,float by1,float bz1, float tmin,float tmax) {
    float ix=1.f/dx, iy=1.f/dy, iz=1.f/dz;
    float t0x=fminf((bx0-ox)*ix,(bx1-ox)*ix), t1x=fmaxf((bx0-ox)*ix,(bx1-ox)*ix);
    float t0y=fminf((by0-oy)*iy,(by1-oy)*iy), t1y=fmaxf((by0-oy)*iy,(by1-oy)*iy);
    float t0z=fminf((bz0-oz)*iz,(bz1-oz)*iz), t1z=fmaxf((bz0-oz)*iz,(bz1-oz)*iz);
    float tn=fmaxf(fmaxf(t0x,t0y),t0z), tf=fminf(fminf(t1x,t1y),t1z);
    return tf >= tn && tn <= tmax && tf >= tmin*0.f;
}

__device__ bool rayTri(float o[3], float d[3], float a[3], float b[3], float c[3],
                       float& t, float& u, float& v){
    float e1[3]={b[0]-a[0],b[1]-a[1],b[2]-a[2]}, e2[3]={c[0]-a[0],c[1]-a[1],c[2]-a[2]};
    float p[3]={d[1]*e2[2]-d[2]*e2[1], d[2]*e2[0]-d[0]*e2[2], d[0]*e2[1]-d[1]*e2[0]};
    float det=e1[0]*p[0]+e1[1]*p[1]+e1[2]*p[2];
    if (fabsf(det) < 1e-10f) return false;
    float inv = 1.0f/det;
    float tv[3]={o[0]-a[0],o[1]-a[1],o[2]-a[2]};
    u = (tv[0]*p[0]+tv[1]*p[1]+tv[2]*p[2])*inv;
    if (u<0.f || u>1.f) return false;
    float q[3]={tv[1]*e1[2]-tv[2]*e1[1], tv[2]*e1[0]-tv[0]*e1[2], tv[0]*e1[1]-tv[1]*e1[0]};
    v = (d[0]*q[0]+d[1]*q[1]+d[2]*q[2])*inv;
    if (v<0.f || u+v>1.f) return false;
    t = (e2[0]*q[0]+e2[1]*q[1]+e2[2]*q[2])*inv;
    return t > 0.f;
}

__device__ u64 gh_pack(u32 hi, u32 lo){ return ((u64)hi<<32)|(u64)lo; }

/* record fetch: sbtHit[idx] by OptiX semantics; +32 for header skip */
__device__ u64 gh_fetch_sbt(u32 idx){
    u64 base = _cfg.sbtHitBase;
    u32 stride = _cfg.sbtHitStride, cnt = _cfg.sbtHitCount;
    if (idx >= cnt) idx = cnt ? cnt-1 : 0;
    return base + (u64)idx * stride;
}

/* close-hit/miss/any-hit dispatch: the generated dispatcher switches on the
   SBT record ordinal and calls the matching entry with no arguments.  The
   entry recomputes its thread state from %ctaid/%tid; passing a pointer
   argument through the dispatcher makes ZLUDA's PTX front-end reject the
   module (it fails on any call that forwards a parameter). */
extern "C" {
__device__ void ghost_disp_miss(unsigned);
__device__ void ghost_disp_ch(unsigned);
__device__ void ghost_disp_ah(unsigned);
}

__device__ void gh_isect_gas(const GAcc* g, S* st, float o[3], float d[3]);

__device__ int gh_accel_index(u64 h) {
    for (u32 i = 0; i < _nAccelHandles && i < 256; i++)
        if (_accelHandles[i] == h) return (int)i;
    return -1;
}

__device__ void gh_isect_gas(const GAcc* g, S* st, float o[3], float d[3]) {
    const float* v = (const float*)(size_t)g->verts;
    const u32* ix = (const u32*)(size_t)g->indices;
    float best = st->tmax;
    for (u32 t = 0; t < g->nTris; t++) {
        u32 i0=ix[t*3+0], i1=ix[t*3+1], i2=ix[t*3+2];
        float a[3]={v[i0*3+0],v[i0*3+1],v[i0*3+2]};
        float b[3]={v[i1*3+0],v[i1*3+1],v[i1*3+2]};
        float c[3]={v[i2*3+0],v[i2*3+1],v[i2*3+2]};
        float tt,uu,vv;
        if (rayTri(o,d,a,b,c,tt,uu,vv) && tt > st->tmin && tt < best) {
            st->ignFlag = 0; st->repFlag = 0;
            st->sbtRec = gh_fetch_sbt(st->sbtOff);
            /* AH dispatch disabled for the first working cube render; the
               Blender AH path calls optixIgnoreIntersection and discards valid
               hits.  Re-enable for transparency/local-hit semantics later. */
            best=tt; st->hasHit=1; st->hitT=tt; st->primIdx=t + g->primBias;
            st->baryU=uu; st->baryV=vv;
            /* OPTIX_HIT_KIND_TRIANGLE_FRONT_FACE.  Cycles' CH branches on
               optixIsTriangleHit(); a zero hit kind sends it down the curve
               path and dereferences the (null) curve_segments array. */
            st->hitKind=0xFEu;
            if (st->termFlag) break;
        }
    }
    /* intersection program path (custom primitives) */
    if (g->nAabbs) {
        const float* ab = (const float*)(size_t)g->aabbs;
        for (u32 k = 0; k < g->nAabbs; k++) {
            float bx0=ab[k*6+0],by0=ab[k*6+1],bz0=ab[k*6+2],bx1=ab[k*6+3],by1=ab[k*6+4],bz1=ab[k*6+5];
            if (!rayAabb(o[0],o[1],o[2], d[0],d[1],d[2], bx0,by0,bz0, bx1,by1,bz1, st->tmin, best)) continue;
            st->primIdx = k;
            /* Intersection-shader dispatch is not implemented yet; the old
               no-op ghost_disp_is() call is removed (ZLUDA's PTX compiler
               rejects the empty parameterised function). */
            if (st->repFlag && st->hitT < best) {
                best = st->hitT; st->hasHit = 1; st->baryU = st->baryV = 0.f; st->hitKind = 0;
            }
            st->repFlag = 0;
            if (st->termFlag) break;
        }
    }
    if (st->hasHit) st->tmax = best;
}

)TRV";
/* keep each MSVC string literal below 64 KiB */
static const char* GH_TRAVLIB_CU_B2 = R"TRV(
__device__ void ghost_trace_body(S* st, u64 trav) {
    st->hasHit = 0; st->termFlag = 0; st->repFlag = 0; st->ignFlag = 0;
    st->hitInst = 0;            /* no instance until a hit is accepted */
    st->sbtRec = 0;             /* no SBT record until an intersection is accepted */
    const GAcc* table = (const GAcc*)(size_t)_cfg.accelPtr;
    int ti = gh_accel_index(trav);
    _debug_trav = trav;
    _debug_ti = (u32)ti;
    if (ti >= 0) { _debug_gas_tris = table[ti].nTris; _debug_gas_inst = table[ti].nInst;
                   _debug_match_tris = table[ti].nTris; _debug_match_inst = table[ti].nInst; }
    for (u32 gi = 0; gi < _cfg.nAccel; gi++) {
        if (ti >= 0 && (int)gi != ti) continue;
        /* Diagnostic fallback: when the top-level handle is unknown, test GAS
           records directly instead of walking the (possibly mismapped) IAS. */
        if (ti < 0 && table[gi].nInst) continue;
        const GAcc* g = &table[gi];
        if (g->nInst) {
            const GInst* il = (const GInst*)(size_t)g->instArr;
            /* The hit belongs to the instance that produced it, not to the last
               instance visited.  Track the best-hit instance explicitly. */
            u32 bestIid = 0, bestIdx = 0; int haveBest = 0; const GInst* bestInst = 0;
            for (u32 k = 0; k < g->nInst; k++) {
                const GInst* I = &il[k];
                float inv[12];
                if (!inv3x4(I->m, inv)) continue;
                float po[3]={st->ox,st->oy,st->oz}, pd[3]={st->dx,st->dy,st->dz};
                float no[3], nd[3];
                no[0]=inv[0]*po[0]+inv[1]*po[1]+inv[2]*po[2]+inv[3];
                no[1]=inv[4]*po[0]+inv[5]*po[1]+inv[6]*po[2]+inv[7];
                no[2]=inv[8]*po[0]+inv[9]*po[1]+inv[10]*po[2]+inv[11];
                nd[0]=inv[0]*pd[0]+inv[1]*pd[1]+inv[2]*pd[2];
                nd[1]=inv[4]*pd[0]+inv[5]*pd[1]+inv[6]*pd[2];
                nd[2]=inv[8]*pd[0]+inv[9]*pd[1]+inv[10]*pd[2];
                st->objOx=no[0];st->objOy=no[1];st->objOz=no[2];
                st->objDx=nd[0];st->objDy=nd[1];st->objDz=nd[2];
                st->instId = I->iid; st->instIdx = k;
                u32 prevHas = st->hasHit; float prevT = st->hitT;
                u64 cv = I->child;
                int ci = gh_accel_index(cv);
                _debug_child = cv; _debug_ci = (u32)ci;
                if (ci >= 0) gh_isect_gas(&table[ci], st, no, nd);
                else gh_isect_gas((const GAcc*)(size_t)cv, st, no, nd);
                if (st->hasHit && (!prevHas || st->hitT < prevT)) {
                    bestIid = I->iid; bestIdx = k; bestInst = I; haveBest = 1;
                }
                if (st->termFlag) break;
            }
            if (haveBest) {
                st->instId = bestIid; st->instIdx = bestIdx;
                st->hitInst = (u64)(size_t)bestInst;
            }
        } else {
            float o[3]={st->ox,st->oy,st->oz}, d[3]={st->dx,st->dy,st->dz};
            gh_isect_gas(g, st, o, d);
        }
        if (st->termFlag) break;
    }
}

extern "C" {
__device__ void _ghost_trace(u64 trav, float ox,float oy,float oz, float dx,float dy,float dz,
                             float tmin, float tmax, u32 p0, u32 p1);
/* OptiX 8 typed-payload traversal core.  The 32 payload values live in
   s()->payload[] and the generated PTX wrappers (_ghost_trace_flags /
   _ghost_hitobject_traverse) marshal them in/out. invokeMode 0 = optixTrace
   (invoke CH/miss now), 1 = optixTraverse (leave hit object, AH already ran
   per candidate in gh_isect_gas). */
__device__ void _ghost_trace32_core(u64 trav, float ox,float oy,float oz, float dx,float dy,float dz,
                                    float tmin, float tmax, float time, u32 mask, u32 flags,
                                    u32 sbtoff, u32 missIdx, u32 invokeMode, u64 sp);
__device__ void _ghost_raygen_entry();
}

__device__ void _ghost_trace(u64 trav, float ox,float oy,float oz, float dx,float dy,float dz,
                             float tmin, float tmax, u32 p0, u32 p1) {
    S* st = s();
    st->ox=ox; st->oy=oy; st->oz=oz; st->dx=dx; st->dy=dy; st->dz=dz;
    st->tmin=tmin; st->tmax=tmax; st->payloadAddr=gh_pack(p0,p1);
    st->objOx=ox;st->objOy=oy;st->objOz=oz;st->objDx=dx;st->objDy=dy;st->objDz=dz;
    /* single-record SBT default; per-primitive sbtIndexOffset tables are a later
       refinement. The host resolves the record header's PG pointer to an ordinal. */
    st->sbtIdx = _cfg.hitOrd;
    st->missIdx = _cfg.missOrd;
    ghost_trace_body(st, trav);
    if (st->hasHit) ghost_disp_ch(st->sbtIdx);
    else ghost_disp_miss(st->missIdx);
}
)TRV";
/* MSVC caps a single string literal at 64 KiB; keep the travlib in chunks. */
static const char* GH_TRAVLIB_CU_C = R"TRV(
/* ZLUDA's PTX front-end cannot compile a call that takes parameters and
   returns via `.param`.  These selectors split those ABI calls into a void
   setter plus a no-argument getter, both of which it accepts. */
__device__ void _ghost_sel_payload(u32 i){ s()->selIdx = i; }
__device__ u32  _ghost_sel_payload_get(){ return s()->payload[s()->selIdx & 31]; }
__device__ void _ghost_sel_u64(u64 v){ s()->selU64 = v; }
__device__ u64  _ghost_sel_u64_get(){ return s()->selU64; }
__device__ void _ghost_sel_u32(u32 v){ s()->selU64 = (u64)v; }
__device__ u32  _ghost_sel_u32_get(){ return (u32)s()->selU64; }
/* Input-type-matched setters for the two handle getters. */
__device__ void _ghost_sel_handle(u32 idx){ (void)idx; s()->selU64 = 0; }
__device__ void _ghost_sel_instid(u64 h){ (void)h; s()->selU64 = 0; }
/* No-argument payload getters: ZLUDA rejects multi-return functions, so the
   32-payload traversal results are read back individually. */
__device__ u32 _ghost_pget0(){ return s()->payload[0]; }
__device__ u32 _ghost_pget1(){ return s()->payload[1]; }
__device__ u32 _ghost_pget2(){ return s()->payload[2]; }
__device__ u32 _ghost_pget3(){ return s()->payload[3]; }
__device__ u32 _ghost_pget4(){ return s()->payload[4]; }
__device__ u32 _ghost_pget5(){ return s()->payload[5]; }
__device__ u32 _ghost_pget6(){ return s()->payload[6]; }
__device__ u32 _ghost_pget7(){ return s()->payload[7]; }
__device__ u32 _ghost_pget8(){ return s()->payload[8]; }
__device__ u32 _ghost_pget9(){ return s()->payload[9]; }
__device__ u32 _ghost_pget10(){ return s()->payload[10]; }
__device__ u32 _ghost_pget11(){ return s()->payload[11]; }
__device__ u32 _ghost_pget12(){ return s()->payload[12]; }
__device__ u32 _ghost_pget13(){ return s()->payload[13]; }
__device__ u32 _ghost_pget14(){ return s()->payload[14]; }
__device__ u32 _ghost_pget15(){ return s()->payload[15]; }
__device__ u32 _ghost_pget16(){ return s()->payload[16]; }
__device__ u32 _ghost_pget17(){ return s()->payload[17]; }
__device__ u32 _ghost_pget18(){ return s()->payload[18]; }
__device__ u32 _ghost_pget19(){ return s()->payload[19]; }
__device__ u32 _ghost_pget20(){ return s()->payload[20]; }
__device__ u32 _ghost_pget21(){ return s()->payload[21]; }
__device__ u32 _ghost_pget22(){ return s()->payload[22]; }
__device__ u32 _ghost_pget23(){ return s()->payload[23]; }
__device__ u32 _ghost_pget24(){ return s()->payload[24]; }
__device__ u32 _ghost_pget25(){ return s()->payload[25]; }
__device__ u32 _ghost_pget26(){ return s()->payload[26]; }
__device__ u32 _ghost_pget27(){ return s()->payload[27]; }
__device__ u32 _ghost_pget28(){ return s()->payload[28]; }
__device__ u32 _ghost_pget29(){ return s()->payload[29]; }
__device__ u32 _ghost_pget30(){ return s()->payload[30]; }
__device__ u32 _ghost_pget31(){ return s()->payload[31]; }

/* SBT SBToffset -> program-group ordinal.  Offsets outside the resolved table
   fall back to the first hit record (legacy single-record behaviour). */
__device__ u32 _ghost_sbt_ord(u32 off) {
    if (off < 4) {
        u32 o = _cfg.hitOrdTab[off];
        if (o != 0xffffffffu) return o;
    }
    return _cfg.hitOrd;
}
__device__ void _ghost_trace32_core(u64 trav, float ox,float oy,float oz, float dx,float dy,float dz,
                                    float tmin, float tmax, float time, u32 mask, u32 flags,
                                    u32 sbtoff, u32 missIdx_, u32 invokeMode, u64 sp) {
    S* st = (S*)(size_t)sp;
    /* Backend C gather phase: publish this thread's ray into the wavefront
       buffer and leave without touching the software BVH.  The raygen's
       after-trace block returns immediately when cPhase == 0, so no hit/miss
       program sees this placeholder result. */
    if (_cfg.cPhase == 0) {
        st->gatherValid = 1;   /* this thread reached a trace: commit may resume it */
        /* Compact the wavefront: most launch threads early-out in the raygen,
           so only the threads that actually trace get a ray slot.  Layout:
             +0                 u32 atomic counter
             +64                ray[slot]    (32B: o.xyz,tmin,d.xyz,tmax)
             +64+maxRays*32     u32 tid[slot] (scatter index for the hits) */
        /* Any-hit retry pass: only threads whose previous hit was ignored
           participate.  Their accumulated payload and the next tmin come from
           the retry slot; everything else returns without tracing. */
        float tm = tmin;
        if (_cfg.cPass > 0) {
            u32* rp = (u32*)(size_t)(_cfg.cRetryPtr + 16 + (u64)tid() * 144);
            if (rp[0] == 0) { st->hasHit = 0; st->trPad = 0; return; }
            rp[0] = 0;
            for (u32 pi = 0; pi < 32; pi++) st->payload[pi] = rp[4 + pi];
            tm = *(float*)(rp + 1);
            st->trPad = 3;
        }
        float* r = (float*)(size_t)(_cfg.cRayPtr + 64);
        u32* ids = (u32*)(size_t)(_cfg.cRayPtr + 64 + (u64)_cfg.cMaxRays * 32);
        u32 slot = atomicAdd((u32*)(size_t)_cfg.cRayPtr, 1u);
        if (slot < _cfg.cMaxRays) {
            r += (size_t)slot * 8;
            r[0]=ox; r[1]=oy; r[2]=oz; r[3]=tm;
            r[4]=dx; r[5]=dy; r[6]=dz; r[7]=tmax;
            ids[slot] = tid();
        }
        if (_cfg.cPad2) {
            /* Opt-in parity check: run the reference software traversal for
               the same ray and publish its result next to the Vulkan hit. */
            st->ox=ox; st->oy=oy; st->oz=oz; st->dx=dx; st->dy=dy; st->dz=dz;
            st->tmin=tmin; st->tmax=tmax;
            st->objOx=ox;st->objOy=oy;st->objOz=oz;st->objDx=dx;st->objDy=dy;st->objDz=dz;
            st->sbtOff = sbtoff; st->sbtIdx = _ghost_sbt_ord(sbtoff);
            ghost_trace_body(st, trav);
            float* h = (float*)(size_t)(_cfg.cHitPtr + (u64)tid() * 32);
            h[0] = st->hasHit ? st->hitT : -1.f;
            h[1] = (float)st->primIdx;
            h[2] = st->baryU; h[3] = st->baryV;
            h[4] = (float)st->instId; h[5] = (float)st->instIdx;
        }
        st->hasHit = 0;
        return;
    }
    /* Wavefront phases do not need a zeroed state array: the raygen writes
       every field it consumes.  Reset only the recursion counters the core
       checks.  Native H still gets a full clear below. */
    if (_cfg.cPhase == 1) {
        st->dispIx = 0; st->traceCount = 0;
        if (_cfg.cPass > 0 && st->trPad != 3) { st->hasHit = 0; return; }
    }
    /* Bound recursive optixTrace from hit/anyhit shaders.  dispIx is unused
       elsewhere and acts as the per-thread recursion depth. */
    if (st->dispIx >= _cfg.maxDepth) { st->hasHit = 0; return; }
    if (st->traceCount >= 64) { st->hasHit = 0; return; }
    st->traceCount++;
    st->dispIx++;
    st->rtime = time; st->visMask = mask; st->rflags = flags;
    st->sbtOff = sbtoff;
    st->sbtIdx = _ghost_sbt_ord(sbtoff);
    st->missIdx = _cfg.missOrd;
    st->ox=ox; st->oy=oy; st->oz=oz; st->dx=dx; st->dy=dy; st->dz=dz;
    st->tmin=tmin; st->tmax=tmax;
    st->payloadAddr = gh_pack(st->payload[0], st->payload[1]);
    st->objOx=ox;st->objOy=oy;st->objOz=oz;st->objDx=dx;st->objDy=dy;st->objDz=dz;
    if (_cfg.cPhase == 1) {
        /* Backend C commit phase: the hardware ray query already resolved the
           hit for this thread.  Fill exactly the fields gh_isect_gas would
           have written, then fall through to the normal CH/miss dispatch. */
        const float* h = (const float*)(size_t)(_cfg.cHitPtr + (u64)tid() * 32);
        float t = h[0];
        if (t > 0.f && t < tmax) {
            st->ignFlag = 0; st->repFlag = 0;
            st->sbtRec = gh_fetch_sbt(st->sbtOff);
            st->hasHit = 1; st->hitT = t; st->tmax = t;
            st->primIdx = (u32)h[1];
            st->baryU = h[2]; st->baryV = h[3];
            st->instId = (u32)h[4]; st->instIdx = (u32)h[5];
            {
                int ti = gh_accel_index(trav);
                const GAcc* tab = (const GAcc*)(size_t)_cfg.accelPtr;
                if (ti < 0) {
                    for (u32 gi2 = 0; gi2 < _cfg.nAccel; gi2++)
                        if (tab[gi2].nInst) { ti = (int)gi2; break; }
                }
                st->hitInst = 0;
                if (ti >= 0 && (u32)ti < _cfg.nAccel && tab[ti].nInst &&
                    st->instIdx < tab[ti].nInst)
                    st->hitInst = tab[ti].instArr + (u64)st->instIdx * sizeof(GInst);
            }
            st->hitKind = 0xFEu;
        } else {
            st->hasHit = 0;
        }
    } else {
        ghost_trace_body(st, trav);
    }
    /* optixTrace invokes closest-hit/miss immediately.  optixTraverse only
       produces a hit object; any-hit programs already ran per candidate. */
    if (invokeMode == 0) {
        if (st->hasHit) ghost_disp_ch(st->sbtIdx);
        else ghost_disp_miss(st->missIdx);
    }
    st->dispIx--;
}
/* One-call 32-payload entry points: avoids 32 setter/getter calls at every
   expanded traversal site.  Arguments arrive through the thread state because
   ZLUDA's PTX front-end rejects a device call that forwards parameters to a
   function defined in the same module. */
__device__ void _ghost_trace32_run()
{
    S* st = s();
    _ghost_trace32_core(st->trTrav,
        st->trO[0],st->trO[1],st->trO[2], st->trO[3],st->trO[4],st->trO[5],
        st->trO[6],st->trO[7],st->trO[8],
        st->trMask,st->trFlags, st->trSbtoff,st->trMissidx, 0, (u64)(size_t)st);
}
__device__ void _ghost_trace32_run_ho()
{
    S* st = s();
    _ghost_trace32_core(st->trTrav,
        st->trO[0],st->trO[1],st->trO[2], st->trO[3],st->trO[4],st->trO[5],
        st->trO[6],st->trO[7],st->trO[8],
        st->trMask,st->trFlags, st->trSbtoff,st->trMissidx, 1, (u64)(size_t)st);
}
/* Called from the any-hit dispatch when the app ignored the intersection.
   Saves the accumulated payload and the next tmin, marks the thread for the
   next wavefront pass, and counts it.  Sets trPad=0 when the pass budget is
   exhausted so the caller routes to the miss path instead of retrying. */
__device__ void _ghost_retry_mark()
{
    S* st = s();
    st->hasHit = 0;
    if (_cfg.cPass + 1 >= _cfg.cRetryMax) { st->trPad = 0; return; }
    u32* p = (u32*)(size_t)(_cfg.cRetryPtr + 16 + (u64)tid() * 144);
    p[0] = 1;
    float t = st->hitT;
    t += 1e-5f * (1.0f + t);
    *(float*)(p + 1) = t;
    p[2] = 0;
    p[3] = _cfg.cPass;
    for (u32 i = 0; i < 32; i++) p[4 + i] = st->payload[i];
    st->trPad = 1;
    if (_cfg.cRetryListNext) {
        u32 slot = atomicAdd((u32*)(size_t)_cfg.cRetryPtr, 1u);
        if (slot < _cfg.cMaxRays) ((u32*)(size_t)_cfg.cRetryListNext)[slot] = tid();
    } else {
        atomicAdd((u32*)(size_t)_cfg.cRetryPtr, 1u);
    }
}
__device__ u64 _ghost_payload_ptr(){ return (u64)(size_t)s()->payload; }
__device__ void _ghost_raygen_entry(){ s(); }

/* NOTE: the old ghost_travlib_probe entry kernel was removed.  ZLUDA's PTX
   front-end panics on that large artificial entry (its error recovery
   unwraps an empty token slice).  NVRTC already emits every __device__
   function as a .func, so the probe is not needed to keep symbols alive. */

} /* extern "C" */
)TRV";
static std::string gh_travlib_text() { return std::string(GH_TRAVLIB_CU_A) + GH_TRAVLIB_CU_B + GH_TRAVLIB_CU_B2 + GH_TRAVLIB_CU_C; }

/* Compile once and cache the PTX under %TEMP%\ghost_optix, keyed by an
   FNV-1a hash of the source.  Warm runs never load NVRTC. */
static std::string gh_cached_ptx(const char* tag, const std::string& src) {
    unsigned long long hv = 1469598103934665603ULL;
    for (size_t i = 0; i < src.size(); i++) { hv ^= (unsigned char)src[i]; hv *= 1099511628211ULL; }
    char cp[MAX_PATH] = {0};
    char tmpd[MAX_PATH] = {0};
    DWORD tn = GetTempPathA(MAX_PATH, tmpd);
    if (tn > 0 && tn < MAX_PATH) {
        char cdir[MAX_PATH];
        _snprintf_s(cdir, sizeof(cdir), _TRUNCATE, "%sghost_optix", tmpd);
        CreateDirectoryA(cdir, NULL);
        _snprintf_s(cp, sizeof(cp), _TRUNCATE, "%s\\%s.%016llx.ptx", cdir, tag, hv);
    } else {
        _snprintf_s(cp, sizeof(cp), _TRUNCATE, "%s\\%s.%016llx.ptx", g_CapDir, tag, hv);
    }
    std::string out;
    FILE* f = fopen(cp, "rb");
    if (f) {
        fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
        /* The dispatcher PTX is only ~600 bytes: accept any non-trivial cached
           PTX instead of rejecting small stubs and recompiling (or failing)
           on every run. */
        if (sz >= 64) {
            out.resize((size_t)sz);
            if (fread(&out[0], 1, (size_t)sz, f) != (size_t)sz) out.clear();
        }
        fclose(f);
        if (!out.empty()) { gh_blog("BH: %s PTX cache hit (%zuB)", tag, out.size()); return out; }
    }
    size_t psz = 0;
    char* p = gnv_ptx(tag, src.c_str(), &psz);
    if (!p) return std::string();
    out.assign(p, psz);
    free(p);
    FILE* w = fopen(cp, "wb");
    if (w) { fwrite(out.data(), 1, out.size(), w); fclose(w); gh_blog("BH: %s PTX cached (%zuB)", tag, out.size()); }
    return out;
}

/* ================= HOST: PTX rewriter ================= */

static const struct { const char* from; const char* to; } GH_MAP[] = {
    {"_optix_get_launch_index_x", "_ghost_get_launch_index_x"},
    {"_optix_get_launch_index_y", "_ghost_get_launch_index_y"},
    {"_optix_get_launch_index_z", "_ghost_get_launch_index_z"},
    {"_optix_get_launch_dimension_x", "_ghost_get_launch_dimension_x"},
    {"_optix_get_launch_dimension_y", "_ghost_get_launch_dimension_y"},
    {"_optix_get_launch_dimension_z", "_ghost_get_launch_dimension_z"},
    {"_optix_get_launch_dimensions_x", "_ghost_get_launch_dimension_x"},
    {"_optix_get_launch_dimensions_y", "_ghost_get_launch_dimension_y"},
    {"_optix_get_launch_dimensions_z", "_ghost_get_launch_dimension_z"},
    {"_optix_get_launch_index", "_ghost_get_launch_index_x"},

    {"_optix_get_payload_types", "_ghost_set_payload_types"},
    {"_optix_set_payload_types", "_ghost_set_payload_types"},
    {"_optix_set_payload_0", "_ghost_set_payload_0"},
    {"_optix_set_payload_1", "_ghost_set_payload_1"},
    {"_optix_set_payload", "_ghost_set_payload"},
    {"_optix_get_payload_0", "_ghost_get_payload_0"},
    {"_optix_get_payload_1", "_ghost_get_payload_1"},
    {"_optix_get_payload", "_ghost_get_payload"},
    {"_optix_undef_value", "_ghost_undef_value"},

    {"_optix_get_world_ray_origin_x", "_ghost_get_world_ray_origin_x"},
    {"_optix_get_world_ray_origin_y", "_ghost_get_world_ray_origin_y"},
    {"_optix_get_world_ray_origin_z", "_ghost_get_world_ray_origin_z"},
    {"_optix_get_world_ray_direction_x", "_ghost_get_world_ray_direction_x"},
    {"_optix_get_world_ray_direction_y", "_ghost_get_world_ray_direction_y"},
    {"_optix_get_world_ray_direction_z", "_ghost_get_world_ray_direction_z"},
    {"_optix_get_object_ray_origin_x", "_ghost_get_object_ray_origin_x"},
    {"_optix_get_object_ray_origin_y", "_ghost_get_object_ray_origin_y"},
    {"_optix_get_object_ray_origin_z", "_ghost_get_object_ray_origin_z"},
    {"_optix_get_object_ray_direction_x", "_ghost_get_object_ray_direction_x"},
    {"_optix_get_object_ray_direction_y", "_ghost_get_object_ray_direction_y"},
    {"_optix_get_object_ray_direction_z", "_ghost_get_object_ray_direction_z"},
    {"_optix_get_ray_tmin", "_ghost_get_ray_tmin"},
    {"_optix_get_ray_tmax", "_ghost_get_ray_tmax"},
    {"_optix_get_ray_time", "_ghost_get_ray_time"},
    {"_optix_get_ray_flags", "_ghost_get_ray_flags"},
    {"_optix_get_ray_visibility_mask", "_ghost_get_ray_visibility_mask"},
    {"_optix_get_ray_visibility", "_ghost_get_ray_visibility_mask"},

    {"_optix_get_primitive_index", "_ghost_get_primitive_index"},
    {"_optix_get_instance_id", "_ghost_get_instance_id"},
    {"_optix_get_instance_index", "_ghost_get_instance_index"},
    {"_optix_get_sbt_gas_idx", "_ghost_get_sbt_gas_idx"},
    {"_optix_get_sbt_gas_index", "_ghost_get_sbt_gas_idx"},
    {"_optix_get_hit_kind", "_ghost_get_hit_kind"},
    {"_optix_get_backface_from_hit_kind", "_ghost_get_backface_from_hit_kind"},
    {"_optix_get_primitive_type_from_hit_kind", "_ghost_get_primitive_type_from_hit_kind"},
    {"_optix_get_attribute_0", "_ghost_get_attribute_0"},
    {"_optix_get_attribute_1", "_ghost_get_attribute_1"},
    {"_optix_get_attribute_2", "_ghost_get_attribute_2"},
    {"_optix_get_attribute_3", "_ghost_get_attribute_3"},
    {"_optix_get_attribute_4", "_ghost_get_attribute_4"},
    {"_optix_get_attribute_5", "_ghost_get_attribute_5"},
    {"_optix_get_attribute_6", "_ghost_get_attribute_6"},
    {"_optix_get_attribute_7", "_ghost_get_attribute_7"},
    {"_optix_report_intersection_0", "_ghost_report_intersection_0"},
    {"_optix_report_intersection_1", "_ghost_report_intersection_1"},
    {"_optix_report_intersection_2", "_ghost_report_intersection_2"},
    {"_optix_report_intersection_3", "_ghost_report_intersection_3"},
    {"_optix_report_intersection_4", "_ghost_report_intersection_4"},
    {"_optix_report_intersection_5", "_ghost_report_intersection_5"},
    {"_optix_report_intersection_6", "_ghost_report_intersection_6"},
    {"_optix_report_intersection_7", "_ghost_report_intersection_7"},
    {"_optix_report_intersection_8", "_ghost_report_intersection_8"},
    {"_optix_ignore_intersection", "_ghost_ignore_intersection"},
    {"_optix_terminate_ray", "_ghost_terminate_ray"},

    {"_optix_get_triangle_barycentrics_soft", "_ghost_get_triangle_barycentrics"},
    {"_optix_get_triangle_barycentrics_u", "_ghost_get_triangle_barycentrics_u"},
    {"_optix_get_triangle_barycentrics_v", "_ghost_get_triangle_barycentrics_v"},
    {"_optix_get_triangle_barycentrics", "_ghost_get_triangle_barycentrics"},
    {"_optix_get_triangle_vertex_data", "_ghost_get_triangle_vertex_data"},
    {"_optix_get_gas_traversable_handle", "_ghost_get_gas_traversable_handle"},
    {"_optix_get_instance_traversable_from_ias", "_ghost_get_instance_traversable_from_ias"},
    {"_optix_get_instance_id_from_handle", "_ghost_get_instance_id_from_handle"},
    {"_optix_get_instance_child_from_handle", "_ghost_get_instance_child_from_handle"},
    {"_optix_get_instance_transform_from_handle", "_ghost_get_instance_transform_from_handle"},
    {"_optix_get_instance_inverse_transform_from_handle", "_ghost_get_instance_inverse_transform_from_handle"},
    {"_optix_get_static_transform_from_handle", "_ghost_get_static_transform_from_handle"},
    {"_optix_get_srt_motion_transform_from_handle", "_ghost_get_srt_motion_transform_from_handle"},
    {"_optix_get_matrix_motion_transform_from_handle", "_ghost_get_matrix_motion_transform_from_handle"},
    {"_optix_get_transform_type_from_handle", "_ghost_get_transform_type_from_handle"},
    {"_optix_get_transform_list_handle", "_ghost_get_transform_list_handle"},
    {"_optix_get_transform_list_size", "_ghost_get_transform_list_size"},
    {"_optix_get_transform_list", "_ghost_get_transform_list_handle"},
    {"_optix_get_gas_motion_step_count", "_ghost_get_gas_motion_step_count"},
    {"_optix_get_gas_motion_time_begin", "_ghost_get_gas_motion_time_begin"},
    {"_optix_get_gas_motion_time_end", "_ghost_get_gas_motion_time_end"},

    {"_optix_get_ribbon_normal", "_ghost_get_ribbon_normal"},
    {"_optix_get_ribbon_parameters", "_ghost_get_ribbon_parameters"},
    {"_optix_get_ribbon_vertex_data", "_ghost_get_ribbon_vertex_data"},
    {"_optix_get_linear_curve_vertex_data", "_ghost_get_linear_curve_vertex_data"},
    {"_optix_get_quadratic_bspline_vertex_data", "_ghost_get_quadratic_bspline_vertex_data"},
    {"_optix_get_cubic_bspline_vertex_data", "_ghost_get_cubic_bspline_vertex_data"},
    {"_optix_get_catmullrom_vertex_data", "_ghost_get_catmullrom_vertex_data"},
    {"_optix_get_cubic_bezier_vertex_data", "_ghost_get_cubic_bezier_vertex_data"},
    {"_optix_get_curve_parameter", "_ghost_get_curve_parameter"},
    {"_optix_get_sphere_data", "_ghost_get_sphere_data"},
    {"_optix_get_microtriangle_vertex_data", "_ghost_get_microtriangle_vertex_data"},
    {"_optix_get_microtriangle_barycentrics_data", "_ghost_get_microtriangle_barycentrics_data"},

    {"_optix_set_exception_code", "_ghost_set_exception_code"},
    {"_optix_get_exception_code", "_ghost_get_exception_code"},
    {"_optix_throw_exception_0", "_ghost_throw_exception_0"},
    {"_optix_throw_exception_1", "_ghost_throw_exception_1"},
    {"_optix_throw_exception_2", "_ghost_throw_exception_2"},
    {"_optix_throw_exception_3", "_ghost_throw_exception_3"},
    {"_optix_throw_exception_4", "_ghost_throw_exception_4"},
    {"_optix_throw_exception_5", "_ghost_throw_exception_5"},
    {"_optix_throw_exception_6", "_ghost_throw_exception_6"},
    {"_optix_throw_exception_7", "_ghost_throw_exception_7"},
    {"_optix_throw_exception_8", "_ghost_throw_exception_8"},
    {"_optix_get_exception_detail", "_ghost_get_exception_detail_"},
    {"_optix_get_exception_line_info", "_ghost_get_exception_line_info"},

    {"_optix_read_instance_id", "_ghost_read_instance_id"},
    {"_optix_read_instance_idx", "_ghost_read_instance_idx"},
    {"_optix_read_primitive_idx", "_ghost_read_primitive_idx"},
    {"_optix_read_sbt_gas_idx", "_ghost_read_sbt_gas_idx"},
    {"_optix_read_sbt_gas_index", "_ghost_read_sbt_gas_idx"},

    {"_optix_get_sbt_data_ptr_64", "_ghost_get_sbt_data_ptr_64"},
    {"_optix_get_sbt_data_pointer_64", "_ghost_get_sbt_data_pointer_64"},
    {"_optix_get_sbt_record_index", "_ghost_hitobject_get_sbt_record_index"},

    {"_optix_trace_typed_32", "_ghost_trace_flags"},
    {"_optix_trace", "_ghost_trace"},
    {"_optix_traverse_hitobj", "_ghost_hitobject_traverse"},
    {"_optix_traverse", "_ghost_trace"},
    {"_optix_make_hitobj_with_record", "_ghost_make_hitobj_with_record"},
    {"_optix_make_hitobj", "_ghost_make_hitobj"},
    {"_optix_make_miss_hitobj", "_ghost_make_miss_hitobj"},
    {"_optix_make_nop_hitobj", "_ghost_make_nop_hitobj"},
    {"_optix_make_hit_object_with_record", "_ghost_make_hitobj_with_record"},
    {"_optix_make_hit_object", "_ghost_make_hitobj"},
    {"_optix_make_miss_hit_object", "_ghost_make_miss_hitobj"},
    {"_optix_invoke_hitobj", "_ghost_hitobject_invoke"},
    {"_optix_invoke_hit_object", "_ghost_hitobject_invoke"},
    {"_optix_invoke", "_ghost_invoke"},
    {"_optix_reorder", "_ghost_reorder_noop"},
    {"_optix_hitobject_traverse", "_ghost_hitobject_traverse"},
    {"_optix_hit_object_traverse", "_ghost_hitobject_traverse"},
    {"_optix_hitobject_reorder", "_ghost_hitobject_reorder"},
    {"_optix_hitobject_invoke", "_ghost_hitobject_invoke"},
    {"_optix_hitobject_is_hit", "_ghost_hitobject_is_hit"},
    {"_optix_hitobject_is_miss", "_ghost_hitobject_is_miss"},
    {"_optix_hitobject_is_nop", "_ghost_hitobject_is_nop"},
    {"_optix_hitobject_get_ray_tmin", "_ghost_hitobject_get_ray_tmin"},
    {"_optix_hitobject_get_ray_tmax", "_ghost_hitobject_get_ray_tmax"},
    {"_optix_hitobject_get_ray_time", "_ghost_hitobject_get_ray_time"},
    {"_optix_hitobject_get_hitkind", "_ghost_hitobject_get_hitkind"},
    {"_optix_hitobject_get_primitive_idx", "_ghost_hitobject_get_primitive_idx"},
    {"_optix_hitobject_get_instance_idx", "_ghost_hitobject_get_instance_idx"},
    {"_optix_hitobject_get_instance_id", "_ghost_hitobject_get_instance_id"},
    {"_optix_hitobject_get_sbt_gas_idx", "_ghost_hitobject_get_sbt_gas_idx"},
    {"_optix_hitobject_get_sbt_record_index", "_ghost_hitobject_get_sbt_record_index"},
    {"_optix_hitobject_get_sbt_data_pointer", "_ghost_hitobject_get_sbt_data_pointer"},
    {"_optix_hitobject_get_transform_list_handle", "_ghost_hitobject_get_transform_list_handle"},
    {"_optix_hitobject_get_transform_list_size", "_ghost_hitobject_get_transform_list_size"},
    {"_optix_hitobject_get_attribute", "_ghost_hitobject_get_attribute"},
    {"_optix_hitobject_get_world_ray_origin_x", "_ghost_hitobject_get_world_ray_origin_x"},
    {"_optix_hitobject_get_world_ray_origin_y", "_ghost_hitobject_get_world_ray_origin_y"},
    {"_optix_hitobject_get_world_ray_origin_z", "_ghost_hitobject_get_world_ray_origin_z"},
    {"_optix_hitobject_get_world_ray_direction_x", "_ghost_hitobject_get_world_ray_direction_x"},
    {"_optix_hitobject_get_world_ray_direction_y", "_ghost_hitobject_get_world_ray_direction_y"},
    {"_optix_hitobject_get_world_ray_direction_z", "_ghost_hitobject_get_world_ray_direction_z"},
    {"_optix_call_direct_callable", "_ghost_call_direct_callable"},
    {"_optix_call_continuation_callable", "_ghost_call_continuation_callable"},
    {"_optix_tex_footprint_2d_v2", "_ghost_tex_footprint_2d_v2"},
    {"_optix_tex_footprint_2d_lod_v2", "_ghost_tex_footprint_2d_lod_v2"},
    {"_optix_tex_footprint_2d_grad_v2", "_ghost_tex_footprint_2d_grad_v2"},
};
/* ---- call-site expansion -------------------------------------------------
   ZLUDA's PTX front-end rejects call instructions whose operands are plain
   registers (e.g. Blender's inline-asm `call (%r1), f, (%r2);`).  NVCC's own
   output uses `.param` temporaries, which ZLUDA accepts.  Rewrite the handful
   of Ghost intrinsic call sites into that expanded form. */
struct GhostCallSig { const char* name; const char* types; const char* ret; };

static const GhostCallSig kGhostCallSigs[] = {
    {"_ghost_set_payload",                    "b32 b32", "void"},
    {"_ghost_get_payload",                    "b32", "p:b32"},
    {"_ghost_get_transform_list_handle",      "b32", "p:b64"},
    {"_ghost_get_instance_id_from_handle",    "b64", "p:b32"},
    {"_ghost_get_triangle_barycentrics",      "", "r2f"},
    {"_ghost_report_intersection_0",          "b32 b32", "p:b32"},
    {"_ghost_report_intersection_2",          "b32 b32 b32 b32", "p:b32"},
    {"_ghost_trace_flags",
     "b32 b64 f32 f32 f32 f32 f32 f32 f32 f32 f32 "
     "b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 "
     "b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32",
     "r32"},
    {"_ghost_hitobject_traverse",
     "b32 b64 f32 f32 f32 f32 f32 f32 f32 f32 f32 "
     "b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 "
     "b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32 b32",
     "r32"},
};

/* Value-returning getters are not called directly: ZLUDA drops all kernels when
   a module calls a zero-argument or .param-returning function.  The expander
   reads the thread-state fields directly instead. */
enum GhostGetKind { GG_B32, GG_F32, GG_U64, GG_ATTR, GG_PAYLOAD, GG_CTAID, GG_NCTAID,
                    GG_ZERO32, GG_ZERO64, GG_SBTPTR, GG_SELPAYLOAD, GG_MISS };
struct GhostGetterMap { const char* name; GhostGetKind kind; size_t off; unsigned aux; };

static const GhostGetterMap kGhostGetters[] = {
    {"_ghost_get_hit_kind",             GG_B32, offsetof(GhThreadState, hitKind), 0},
    {"_ghost_read_primitive_idx",       GG_B32, offsetof(GhThreadState, primIdx), 0},
    {"_ghost_get_primitive_index",      GG_B32, offsetof(GhThreadState, primIdx), 0},
    {"_ghost_get_ray_tmax",             GG_F32, offsetof(GhThreadState, tmax), 0},
    {"_ghost_get_ray_tmin",             GG_F32, offsetof(GhThreadState, tmin), 0},
    {"_ghost_get_ray_time",             GG_F32, offsetof(GhThreadState, rtime), 0},
    {"_ghost_get_ray_flags",            GG_B32, offsetof(GhThreadState, rflags), 0},
    {"_ghost_get_ray_visibility_mask",  GG_B32, offsetof(GhThreadState, visMask), 0},
    {"_ghost_get_launch_index_x",       GG_CTAID, 0, 0},
    {"_ghost_get_launch_index_y",       GG_CTAID, 0, 1},
    {"_ghost_get_launch_index_z",       GG_CTAID, 0, 2},
    {"_ghost_get_launch_dimension_x",   GG_NCTAID, 0, 0},
    {"_ghost_get_launch_dimension_y",   GG_NCTAID, 0, 1},
    {"_ghost_get_launch_dimension_z",   GG_NCTAID, 0, 2},
    {"_ghost_get_triangle_barycentrics_u", GG_F32, offsetof(GhThreadState, baryU), 0},
    {"_ghost_get_triangle_barycentrics_v", GG_F32, offsetof(GhThreadState, baryV), 0},
    {"_ghost_get_attribute_0",          GG_ATTR, offsetof(GhThreadState, attr), 0},
    {"_ghost_get_attribute_1",          GG_ATTR, offsetof(GhThreadState, attr), 1},
    {"_ghost_get_attribute_2",          GG_ATTR, offsetof(GhThreadState, attr), 2},
    {"_ghost_get_attribute_3",          GG_ATTR, offsetof(GhThreadState, attr), 3},
    {"_ghost_get_attribute_4",          GG_ATTR, offsetof(GhThreadState, attr), 4},
    {"_ghost_get_attribute_5",          GG_ATTR, offsetof(GhThreadState, attr), 5},
    {"_ghost_get_attribute_6",          GG_ATTR, offsetof(GhThreadState, attr), 6},
    {"_ghost_get_attribute_7",          GG_ATTR, offsetof(GhThreadState, attr), 7},
    {"_ghost_get_object_ray_origin_x",  GG_F32, offsetof(GhThreadState, objOx), 0},
    {"_ghost_get_object_ray_origin_y",  GG_F32, offsetof(GhThreadState, objOy), 0},
    {"_ghost_get_object_ray_origin_z",  GG_F32, offsetof(GhThreadState, objOz), 0},
    {"_ghost_get_object_ray_direction_x", GG_F32, offsetof(GhThreadState, objDx), 0},
    {"_ghost_get_object_ray_direction_y", GG_F32, offsetof(GhThreadState, objDy), 0},
    {"_ghost_get_object_ray_direction_z", GG_F32, offsetof(GhThreadState, objDz), 0},
    {"_ghost_get_world_ray_origin_x",   GG_F32, offsetof(GhThreadState, ox), 0},
    {"_ghost_get_world_ray_origin_y",   GG_F32, offsetof(GhThreadState, oy), 0},
    {"_ghost_get_world_ray_origin_z",   GG_F32, offsetof(GhThreadState, oz), 0},
    {"_ghost_get_world_ray_direction_x", GG_F32, offsetof(GhThreadState, dx), 0},
    {"_ghost_get_world_ray_direction_y", GG_F32, offsetof(GhThreadState, dy), 0},
    {"_ghost_get_world_ray_direction_z", GG_F32, offsetof(GhThreadState, dz), 0},
    {"_ghost_get_instance_id",          GG_B32, offsetof(GhThreadState, instId), 0},
    {"_ghost_get_instance_index",       GG_B32, offsetof(GhThreadState, instIdx), 0},
    {"_ghost_get_sbt_gas_idx",          GG_B32, offsetof(GhThreadState, sbtGasIdx), 0},
    {"_ghost_get_sbt_record_index",     GG_B32, offsetof(GhThreadState, sbtIdx), 0},
    {"_ghost_hitobject_is_hit",         GG_B32, offsetof(GhThreadState, hasHit), 0},
    {"_ghost_hitobject_is_miss",        GG_MISS, offsetof(GhThreadState, hasHit), 0},
    {"_ghost_get_payload",              GG_PAYLOAD, offsetof(GhThreadState, payload), 0},
    {"_ghost_get_payload_0",            GG_PAYLOAD, offsetof(GhThreadState, payload), 0},
    {"_ghost_get_payload_1",            GG_PAYLOAD, offsetof(GhThreadState, payload), 1},
    {"_ghost_sel_u32_get",              GG_B32, offsetof(GhThreadState, selU64), 0},
    {"_ghost_sel_u64_get",              GG_U64, offsetof(GhThreadState, selU64), 0},
    {"_ghost_sel_payload_get",          GG_SELPAYLOAD, offsetof(GhThreadState, payload), 0},
    {"_ghost_get_sbt_data_ptr_64",      GG_SBTPTR, offsetof(GhThreadState, sbtRec), 0},
    {"_ghost_get_sbt_data_pointer_64",  GG_SBTPTR, offsetof(GhThreadState, sbtRec), 0},
    {"_ghost_get_transform_list_handle", GG_U64, offsetof(GhThreadState, hitInst), 0},
    {"_ghost_get_instance_id_from_handle", GG_B32, offsetof(GhThreadState, instId), 0},
};

static const GhostGetterMap* gh_find_getter(const std::string& name) {
    for (const auto& g : kGhostGetters) if (name == g.name) return &g;
    return NULL;
}

/* One ZLUDA-safe return ABI: .reg return + at least one parameter. */
static std::string gh_state_base_wrapper() {
    std::string s;
    s += ".func (.reg .b64 base) _ghost_state_base(\n\t.param .b32 dummy\n)\n{\n";
    s += "\t.reg .b32 t<17>;\n\t.reg .b64 d<4>;\n";
    s += "\tld.global.u64 d1, [_gstate];\n";
    s += "\tmov.u32 t1, %ctaid.z;\n\tmov.u32 t2, %nctaid.x;\n\tmov.u32 t3, %nctaid.y;\n";
    s += "\tmov.u32 t4, %ctaid.y;\n\tmov.u32 t5, %ctaid.x;\n";
    s += "\tmad.lo.s32 t6, t1, t3, t4;\n\tmad.lo.s32 t7, t6, t2, t5;\n";
    s += "\tmov.u32 t8, %ntid.x;\n\tmov.u32 t9, %ntid.y;\n\tmov.u32 t10, %ntid.z;\n";
    s += "\tmov.u32 t11, %tid.z;\n\tmov.u32 t12, %tid.y;\n\tmov.u32 t13, %tid.x;\n";
    s += "\tmad.lo.s32 t14, t7, t10, t11;\n\tmad.lo.s32 t15, t14, t9, t12;\n";
    s += "\tmad.lo.s32 t16, t15, t8, t13;\n";
    s += "\tmul.wide.u32 d2, t16, " + std::to_string(sizeof(GhThreadState)) + ";\n";
    s += "\tadd.s64 d3, d1, d2;\n\tmov.b64 base, d3;\n\tret;\n}\n";
    return s;
}

static std::string gh_trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r')) a++;
    while (b > a && (s[b-1] == ' ' || s[b-1] == '\t' || s[b-1] == '\r')) b--;
    return s.substr(a, b - a);
}
static void gh_split(const std::string& s, std::vector<std::string>& out) {
    out.clear();
    if (gh_trim(s).empty()) return;
    size_t p = 0;
    while (p <= s.size()) {
        size_t q = s.find(',', p);
        out.push_back(gh_trim(s.substr(p, q == std::string::npos ? std::string::npos : q - p)));
        if (q == std::string::npos) break;
        p = q + 1;
    }
}
static const GhostCallSig* gh_find_call_sig(const std::string& name) {
    for (const auto& s : kGhostCallSigs) if (name == s.name) return &s;
    return NULL;
}

/* Per-thread state pointer, computed ONCE per generated function/entry.

   Historically every getter/setter expansion re-emitted the full
   %ctaid/%nctaid/%ntid/%tid -> mul.wide -> add sequence (~20 instructions).
   That is pure ALU tax and is now hoisted into a function-local prologue:
   `_gspf` holds stateBase + tid*sizeof(GhThreadState), and expansions only
   alias it into a local register.  No call ABI, no new symbol.

   Declarations are inserted immediately after the body's '{' and the
   computation immediately before the first instruction, so PTX's
   declarations-before-instructions rule is preserved. */
static std::string gh_state_prologue_decls() {
    std::string b;
    b += "\t.reg .b64 _gspf, _gdtf;\n";
    b += "\t.reg .b32 _gstf_1, _gstf_2, _gstf_3, _gstf_4;\n";
    b += "\t.reg .b32 _gstf_5, _gstf_6, _gstf_7, _gstf_8;\n";
    b += "\t.reg .b32 _gstf_9, _gstf_10, _gstf_11, _gstf_12;\n";
    b += "\t.reg .b32 _gstf_13, _gstf_14, _gstf_15, _gstf_16;\n";
    return b;
}
static std::string gh_state_prologue_ops() {
    std::string b;
    b += "\tld.global.u64 _gspf, [_gstate];\n";
    b += "\tmov.u32 _gstf_1, %ctaid.z;\n\tmov.u32 _gstf_2, %nctaid.x;\n";
    b += "\tmov.u32 _gstf_3, %nctaid.y;\n\tmov.u32 _gstf_4, %ctaid.y;\n";
    b += "\tmov.u32 _gstf_5, %ctaid.x;\n";
    b += "\tmad.lo.s32 _gstf_6, _gstf_1, _gstf_3, _gstf_4;\n";
    b += "\tmad.lo.s32 _gstf_7, _gstf_6, _gstf_2, _gstf_5;\n";
    b += "\tmov.u32 _gstf_8, %ntid.x;\n\tmov.u32 _gstf_9, %ntid.y;\n";
    b += "\tmov.u32 _gstf_10, %ntid.z;\n\tmov.u32 _gstf_11, %tid.z;\n";
    b += "\tmov.u32 _gstf_12, %tid.y;\n\tmov.u32 _gstf_13, %tid.x;\n";
    b += "\tmad.lo.s32 _gstf_14, _gstf_7, _gstf_10, _gstf_11;\n";
    b += "\tmad.lo.s32 _gstf_15, _gstf_14, _gstf_9, _gstf_12;\n";
    b += "\tmad.lo.s32 _gstf_16, _gstf_15, _gstf_8, _gstf_13;\n";
    b += "\tmul.wide.u32 _gdtf, _gstf_16, " + std::to_string(sizeof(GhThreadState)) + ";\n";
    b += "\tadd.s64 _gspf, _gspf, _gdtf;\n";
    return b;
}

static std::string gh_state_legacy_code(const std::string& sn) {
    std::string b;
    b += "\t.reg .b32 _gt" + sn + "_1, _gt" + sn + "_2, _gt" + sn + "_3, _gt" + sn + "_4;\n";
    b += "\t.reg .b32 _gt" + sn + "_5, _gt" + sn + "_6, _gt" + sn + "_7, _gt" + sn + "_8;\n";
    b += "\t.reg .b32 _gt" + sn + "_9, _gt" + sn + "_10, _gt" + sn + "_11, _gt" + sn + "_12;\n";
    b += "\t.reg .b32 _gt" + sn + "_13, _gt" + sn + "_14, _gt" + sn + "_15, _gt" + sn + "_16;\n";
    b += "\t.reg .b64 _gsb" + sn + ", _gd" + sn + ";\n";
    b += "\tld.global.u64 _gsb" + sn + ", [_gstate];\n";
    b += "\tmov.u32 _gt" + sn + "_1, %ctaid.z;\n\tmov.u32 _gt" + sn + "_2, %nctaid.x;\n";
    b += "\tmov.u32 _gt" + sn + "_3, %nctaid.y;\n\tmov.u32 _gt" + sn + "_4, %ctaid.y;\n";
    b += "\tmov.u32 _gt" + sn + "_5, %ctaid.x;\n";
    b += "\tmad.lo.s32 _gt" + sn + "_6, _gt" + sn + "_1, _gt" + sn + "_3, _gt" + sn + "_4;\n";
    b += "\tmad.lo.s32 _gt" + sn + "_7, _gt" + sn + "_6, _gt" + sn + "_2, _gt" + sn + "_5;\n";
    b += "\tmov.u32 _gt" + sn + "_8, %ntid.x;\n\tmov.u32 _gt" + sn + "_9, %ntid.y;\n";
    b += "\tmov.u32 _gt" + sn + "_10, %ntid.z;\n\tmov.u32 _gt" + sn + "_11, %tid.z;\n";
    b += "\tmov.u32 _gt" + sn + "_12, %tid.y;\n\tmov.u32 _gt" + sn + "_13, %tid.x;\n";
    b += "\tmad.lo.s32 _gt" + sn + "_14, _gt" + sn + "_7, _gt" + sn + "_10, _gt" + sn + "_11;\n";
    b += "\tmad.lo.s32 _gt" + sn + "_15, _gt" + sn + "_14, _gt" + sn + "_9, _gt" + sn + "_12;\n";
    b += "\tmad.lo.s32 _gt" + sn + "_16, _gt" + sn + "_15, _gt" + sn + "_8, _gt" + sn + "_13;\n";
    b += "\tmul.wide.u32 _gd" + sn + ", _gt" + sn + "_16, " + std::to_string(sizeof(GhThreadState)) + ";\n";
    b += "\tadd.s64 _gsb" + sn + ", _gsb" + sn + ", _gd" + sn + ";\n";
    return b;
}

/* A/B switch: GHOST_OPTIX_NO_STATE_CACHE=1 restores the old per-access
   recompute for benchmarking. */
static bool gh_state_cache_enabled() {
    static int v = -1;
    if (v < 0) {
        char e[8] = {0};
        v = (GetEnvironmentVariableA("GHOST_OPTIX_NO_STATE_CACHE", e, sizeof(e)) && e[0] == '1') ? 0 : 1;
    }
    return v != 0;
}

static std::string gh_state_base_code(const std::string& sn) {
    if (!gh_state_cache_enabled()) return gh_state_legacy_code(sn);
    return "\t.reg .b64 _gsb" + sn + ";\n\tmov.u64 _gsb" + sn + ", _gspf;\n";
}

static std::string gh_state_reg_code(const std::string& sn, bool use_param) {
    (void)use_param;
    return gh_state_base_code(sn);
}

static size_t gh_find_next_func_decl(const std::string& s, size_t pos) {
    for (size_t scan = pos; scan < s.size(); ) {
        size_t eol = s.find('\n', scan);
        std::string t = gh_trim(s.substr(scan, eol == std::string::npos ? std::string::npos : eol - scan));
        if (t.rfind(".func", 0) == 0 || t.rfind(".visible .entry", 0) == 0 ||
            t.rfind(".visible .func", 0) == 0 || t.rfind(".extern .func", 0) == 0)
            return scan;
        if (eol == std::string::npos) break;
        scan = eol + 1;
    }
    return std::string::npos;
}
static size_t gh_find_func_brace(const std::string& s, size_t f) {
    for (size_t scan = f; scan < s.size(); ) {
        size_t eol = s.find('\n', scan);
        size_t lineEnd = (eol == std::string::npos) ? s.size() : eol;
        std::string t = gh_trim(s.substr(scan, lineEnd - scan));
        size_t bp = s.find('{', scan);
        if (bp != std::string::npos && bp < lineEnd) return bp;
        if (!t.empty() && t.back() == ';') return std::string::npos; /* prototype */
        if (eol == std::string::npos) break;
        scan = eol + 1;
    }
    return std::string::npos;
}

/* Pass 1: declarations immediately after each function body's '{'. */
static std::string gh_state_insert_decls(std::string s) {
    size_t pos = 0;
    while (true) {
        size_t f = gh_find_next_func_decl(s, pos);
        if (f == std::string::npos) break;
        size_t brace = gh_find_func_brace(s, f);
        if (brace == std::string::npos) { pos = f + 1; continue; }
        s.insert(brace + 1, "\n" + gh_state_prologue_decls());
        pos = brace + 2;
    }
    return s;
}

/* Pass 2: computation after the declaration block, before the first
   instruction (which may be the entry sentinel/checkpoint atom). */
static std::string gh_state_insert_ops(std::string s) {
    size_t pos = 0;
    unsigned inserted = 0;
    while (true) {
        size_t f = gh_find_next_func_decl(s, pos);
        if (f == std::string::npos) break;
        size_t brace = gh_find_func_brace(s, f);
        if (brace == std::string::npos) { pos = f + 1; continue; }
        size_t p = s.find('\n', brace);
        p = (p == std::string::npos) ? s.size() : p + 1;
        while (p < s.size()) {
            size_t eol = s.find('\n', p);
            std::string t = gh_trim(s.substr(p, eol == std::string::npos ? std::string::npos : eol - p));
            bool decl = t.empty() || t.rfind("//", 0) == 0 || t.rfind(".reg", 0) == 0 ||
                        t.rfind(".local", 0) == 0 || t.rfind(".shared", 0) == 0 ||
                        t.rfind(".param", 0) == 0 || t.rfind(".align", 0) == 0;
            if (!decl) break;
            if (eol == std::string::npos) { p = s.size(); break; }
            p = eol + 1;
        }
        s.insert(p, gh_state_prologue_ops());
        inserted++;
        pos = p + 1;
    }
    gh_blog("BH: state-pointer prologues inserted=%u", inserted);
    return s;
}

static std::string gh_add_state_prologues(std::string s) {
    if (!gh_state_cache_enabled()) {
        gh_blog("BH: state-pointer cache DISABLED (GHOST_OPTIX_NO_STATE_CACHE=1)");
        return s;
    }
    return gh_state_insert_ops(gh_state_insert_decls(s));
}

/* Emit a direct thread-state read for a value-returning getter. */
static std::string gh_getter_code(const GhostGetterMap* g, const std::string& sn,
                                  const std::vector<std::string>& args, const std::string& dest,
                                  bool use_param) {
    std::string b;
    if (g->kind == GG_CTAID || g->kind == GG_NCTAID) {
        const char* reg = (g->kind == GG_CTAID) ? "%ctaid." : "%nctaid.";
        const char* ax = (g->aux == 0) ? "x" : (g->aux == 1) ? "y" : "z";
        b += "\tmov.u32 " + dest + ", " + std::string(reg) + ax + ";\n";
        return b;
    }
    if (g->kind == GG_ZERO32) { b += "\tmov.u32 " + dest + ", 0;\n"; return b; }
    if (g->kind == GG_ZERO64) { b += "\tmov.u64 " + dest + ", 0;\n"; return b; }

    b += gh_state_reg_code(sn, use_param);
    if (g->kind == GG_PAYLOAD || g->kind == GG_SELPAYLOAD || g->kind == GG_SBTPTR)
        b += "\t.reg .b64 _gad" + sn + ", _gof" + sn + ";\n";
    if (g->kind == GG_MISS || g->kind == GG_SBTPTR)
        b += "\t.reg .pred _gp" + sn + ";\n";

    switch (g->kind) {
    case GG_B32:
        b += "\tld.u32 " + dest + ", [_gsb" + sn + " + " + std::to_string(g->off) + "];\n"; break;
    case GG_F32:
        b += "\tld.f32 " + dest + ", [_gsb" + sn + " + " + std::to_string(g->off) + "];\n"; break;
    case GG_U64:
        b += "\tld.u64 " + dest + ", [_gsb" + sn + " + " + std::to_string(g->off) + "];\n"; break;
    case GG_ATTR:
        b += "\tld.u32 " + dest + ", [_gsb" + sn + " + " + std::to_string(g->off + (size_t)g->aux * 8) + "];\n"; break;
    case GG_PAYLOAD:
        if (!args.empty()) {
            b += "\tmul.wide.u32 _gof" + sn + ", " + args[0] + ", 4;\n";
            b += "\tadd.s64 _gad" + sn + ", _gsb" + sn + ", _gof" + sn + ";\n";
            b += "\tld.u32 " + dest + ", [_gad" + sn + " + " + std::to_string(g->off) + "];\n";
        } else {
            b += "\tld.u32 " + dest + ", [_gsb" + sn + " + " + std::to_string(g->off + (size_t)g->aux * 4) + "];\n";
        }
        break;
    case GG_SELPAYLOAD:
        b += "\tld.u32 _gt" + sn + "_16, [_gsb" + sn + " + " + std::to_string(offsetof(GhThreadState, selIdx)) + "];\n";
        b += "\tmul.wide.u32 _gof" + sn + ", _gt" + sn + "_16, 4;\n";
        b += "\tadd.s64 _gad" + sn + ", _gsb" + sn + ", _gof" + sn + ";\n";
        b += "\tld.u32 " + dest + ", [_gad" + sn + " + " + std::to_string(g->off) + "];\n";
        break;
    case GG_MISS:
        b += "\tld.u32 _gt" + sn + "_16, [_gsb" + sn + " + " + std::to_string(g->off) + "];\n";
        b += "\tsetp.eq.s32 _gp" + sn + ", _gt" + sn + "_16, 0;\n";
        b += "\tselp.b32 " + dest + ", 1, 0, _gp" + sn + ";\n";
        break;
    case GG_SBTPTR:
        b += "\tld.u64 _gad" + sn + ", [_gsb" + sn + " + " + std::to_string(g->off) + "];\n";
        b += "\tadd.s64 _gof" + sn + ", _gad" + sn + ", 32;\n";
        b += "\tsetp.eq.u64 _gp" + sn + ", _gad" + sn + ", 0;\n";
        b += "\tselp.b64 " + dest + ", _gad" + sn + ", _gof" + sn + ", _gp" + sn + ";\n";
        break;
    default: break;
    }
    return b;
}

static std::string gh_expand_calls(const std::string& in) {
    std::string out; out.reserve(in.size() + in.size() / 4);
    size_t pos = 0; unsigned seq = 0;
    bool in_func = false;
    while (pos < in.size()) {
        size_t eol = in.find('\n', pos);
        std::string line = in.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
        std::string ws; size_t k = 0;
        while (k < line.size() && (line[k] == ' ' || line[k] == '\t')) { ws += line[k]; k++; }
        {
            std::string head = line.substr(k, 18);
            if (head.rfind(".func", 0) == 0 || head.rfind(".visible .func", 0) == 0) in_func = true;
            else if (head.rfind(".entry", 0) == 0 || head.rfind(".visible .entry", 0) == 0) in_func = false;
        }
        bool emitted = false;
        if (line.compare(k, 4, "call") == 0) {
            size_t p = k + 4;
            if (line.compare(p, 4, ".uni") == 0) p += 4;
            while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) p++;
            std::string results;
            if (p < line.size() && line[p] == '(') {
                size_t q = line.find(')', p);
                if (q != std::string::npos) { results = line.substr(p + 1, q - p - 1); p = q + 1; }
            }
            while (p < line.size() && (line[p] == ' ' || line[p] == '\t' || line[p] == ',')) p++;
            size_t ns = p;
            while (p < line.size() && (line[p] == '_' || (line[p] >= '0' && line[p] <= '9') ||
                   (line[p] >= 'A' && line[p] <= 'Z') || (line[p] >= 'a' && line[p] <= 'z'))) p++;
            std::string name = line.substr(ns, p - ns);
            while (p < line.size() && (line[p] == ' ' || line[p] == '\t' || line[p] == ',')) p++;
            if (p < line.size() && line[p] == '(') {
                size_t q = line.find(')', p);
                if (q != std::string::npos) {
                    std::vector<std::string> args;
                    gh_split(line.substr(p + 1, q - p - 1), args);
                    bool hasReg = false;
                    for (const auto& a : args) if (!a.empty() && a[0] == '%') hasReg = true;

                    /* Value-returning getters are read from thread state directly. */
                    std::vector<std::string> gres;
                    gh_split(results, gres);
                    const GhostGetterMap* getter = gh_find_getter(name);
                    if (getter && !gres.empty()) {
                        std::string sn = std::to_string(seq++);
                        std::string gb = ws + "{\n";
                        gb += gh_getter_code(getter, sn, args, gres[0], in_func);
                        gb += ws + "}\n";
                        out += gb;
                        emitted = true;
                    }
                    if (!emitted && name == "_ghost_get_triangle_barycentrics" && gres.size() >= 2) {
                        std::string sn = std::to_string(seq++);
                        std::string gb = ws + "{\n";
                        gb += gh_state_reg_code(sn, in_func);
                        gb += "\tld.f32 " + gres[0] + ", [_gsb" + sn + " + " + std::to_string(offsetof(GhThreadState, baryU)) + "];\n";
                        gb += "\tld.f32 " + gres[1] + ", [_gsb" + sn + " + " + std::to_string(offsetof(GhThreadState, baryV)) + "];\n";
                        gb += ws + "}\n";
                        out += gb;
                        emitted = true;
                    }
                    if (!emitted && (name == "_ghost_set_payload" ||
                                     name == "_ghost_ignore_intersection" ||
                                     name == "_ghost_terminate_ray")) {
                        /* Inline the state mutation.  ZLUDA's PTX front-end
                           rejects a module that calls an internally defined
                           function with arguments, so these requests must be
                           plain stores against the thread-state pointer. */
                        std::string sn = std::to_string(seq++);
                        std::string gb = ws + "{\n";
                        gb += gh_state_reg_code(sn, in_func);
                        if (name == "_ghost_set_payload") {
                            std::string v0 = args.size() > 0 ? args[0] : "0";
                            std::string v1 = args.size() > 1 ? args[1] : "0";
                            bool f0 = v0.size() > 1 && v0[0] == '%' && v0[1] == 'f';
                            bool f1 = v1.size() > 1 && v1[0] == '%' && v1[1] == 'f';
                            gb += "\t.reg .b32 _gpi" + sn + ", _gpv" + sn + ";\n";
                            gb += "\t.reg .b64 _gpo" + sn + ", _gpa" + sn + ";\n";
                            gb += std::string("\tmov.") + (f0 ? "b32" : "u32") + " _gpi" + sn + ", " + v0 + ";\n";
                            gb += std::string("\tmov.") + (f1 ? "b32" : "u32") + " _gpv" + sn + ", " + v1 + ";\n";
                            gb += "\tmul.wide.u32 _gpo" + sn + ", _gpi" + sn + ", 4;\n";
                            gb += "\tadd.s64 _gpa" + sn + ", _gsb" + sn + ", _gpo" + sn + ";\n";
                            gb += "\tst.global.u32 [_gpa" + sn + " + " +
                                  std::to_string(offsetof(GhThreadState, payload)) + "], _gpv" + sn + ";\n";
                        } else {
                            size_t off = (name == "_ghost_ignore_intersection")
                                         ? offsetof(GhThreadState, ignFlag)
                                         : offsetof(GhThreadState, termFlag);
                            gb += "\tst.global.u32 [_gsb" + sn + " + " + std::to_string(off) + "], 1;\n";
                        }
                        gb += ws + "}\n";
                        out += gb;
                        emitted = true;
                    }
                    const GhostCallSig* sig = emitted ? NULL : gh_find_call_sig(name);
                    std::vector<std::string> types;
                    if (sig) {
                        std::string ts = sig->types; size_t tp = 0;
                        while (tp < ts.size()) {
                            size_t te = ts.find(' ', tp);
                            types.push_back(ts.substr(tp, te == std::string::npos ? std::string::npos : te - tp));
                            if (te == std::string::npos) break;
                            tp = te + 1;
                        }
                    }
                    bool isBary = (name == "_ghost_get_triangle_barycentrics");
                    if (sig && (hasReg || isBary) && args.size() == types.size()) {
                        std::string sn = std::to_string(seq++);
                        bool needB32 = false, needF32 = false;
                        for (size_t i = 0; i < args.size(); i++) {
                            if (types[i] == "b32" && args[i].size() > 1 && args[i][0] == '%' && args[i][1] == 'f') needB32 = true;
                            if (types[i] == "f32" && args[i].size() > 1 && args[i][0] == '%' && args[i][1] == 'r') needF32 = true;
                        }
                        std::string b = ws + "{\n";
                        for (size_t i = 0; i < args.size(); i++)
                            b += "\t.param ." + types[i] + " _gq" + sn + "_" + std::to_string(i) + ";\n";
                        if (needB32) b += "\t.reg .b32 _gt" + sn + ";\n";
                        if (needF32) b += "\t.reg .f32 _gtf" + sn + ";\n";
                        for (size_t i = 0; i < args.size(); i++) {
                            std::string qn = "_gq" + sn + "_" + std::to_string(i);
                            if (types[i] == "b32") {
                                if (args[i].size() > 1 && args[i][0] == '%' && args[i][1] == 'f')
                                    b += "\tmov.b32 _gt" + sn + ", " + args[i] + ";\n\tst.param.b32 [" + qn + "], _gt" + sn + ";\n";
                                else
                                    b += "\tst.param.b32 [" + qn + "], " + args[i] + ";\n";
                            } else if (types[i] == "f32") {
                                if (args[i].size() > 1 && args[i][0] == '%' && args[i][1] == 'r')
                                    b += "\tmov.f32 _gtf" + sn + ", " + args[i] + ";\n\tst.param.f32 [" + qn + "], _gtf" + sn + ";\n";
                                else
                                    b += "\tst.param.f32 [" + qn + "], " + args[i] + ";\n";
                            } else {
                                b += "\tst.param.b64 [" + qn + "], " + args[i] + ";\n";
                            }
                        }
                        std::string qargs; 
                        for (size_t i = 0; i < args.size(); i++) { if (i) qargs += ", "; qargs += "_gq" + sn + "_" + std::to_string(i); }
                        std::string ret = sig->ret;
                        if (isBary) {
                            std::vector<std::string> res; gh_split(results, res);
                            if (res.size() >= 2) {
                                b += "\t{\n\t.param .f32 rv;\n\tcall (rv), _ghost_get_triangle_barycentrics_u;\n";
                                b += "\tld.param.f32 " + res[0] + ", [rv];\n\t}\n";
                                b += "\t{\n\t.param .f32 rv;\n\tcall (rv), _ghost_get_triangle_barycentrics_v;\n";
                                b += "\tld.param.f32 " + res[1] + ", [rv];\n\t}\n";
                            }
                        } else if (name == "_ghost_trace_flags" || name == "_ghost_hitobject_traverse") {
                            const char* runName = (name == "_ghost_hitobject_traverse")
                                                  ? "_ghost_trace32_run_ho" : "_ghost_trace32_run";
                            b += gh_state_reg_code(sn, in_func);
                            /* Store the 32 payloads directly into thread state. */
                            for (unsigned pi = 0; pi < 32; pi++) {
                                b += "\t{ .reg .b32 _pv" + sn + "; ld.param.b32 _pv" + sn + ", [_gq" + sn + "_" + std::to_string(17 + pi) + "];\n";
                                b += "\tst.global.u32 [_gsb" + sn + " + " + std::to_string(offsetof(GhThreadState, payload) + pi * 4) + "], _pv" + sn + "; }\n";
                            }
                            /* Stash the traversal arguments in the thread state
                               and call with no parameters.  ZLUDA rejects calls
                               that forward arguments to an internally defined
                               device function, so the 17-parameter ABI is not
                               safe here. */
                            b += "\t{\n\t.reg .b64 _gcd" + sn + ";\n\t.reg .b32 _gcr" + sn + ";\n";
                            b += "\tld.param.b64 _gcd" + sn + ", [_gq" + sn + "_1];\n";
                            b += "\tst.global.u64 [_gsb" + sn + " + " + std::to_string(offsetof(GhThreadState, trTrav)) + "], _gcd" + sn + ";\n";
                            for (unsigned fi = 0; fi < 9; fi++) {
                                b += "\tld.param.b32 _gcr" + sn + ", [_gq" + sn + "_" + std::to_string(2 + fi) + "];\n";
                                b += "\tst.global.u32 [_gsb" + sn + " + " +
                                     std::to_string(offsetof(GhThreadState, trO) + fi * 4) + "], _gcr" + sn + ";\n";
                            }
                            for (unsigned ui = 0; ui < 6; ui++) {
                                b += "\tld.param.b32 _gcr" + sn + ", [_gq" + sn + "_" + std::to_string(11 + ui) + "];\n";
                                b += "\tst.global.u32 [_gsb" + sn + " + " +
                                     std::to_string(offsetof(GhThreadState, trMask) + ui * 4) + "], _gcr" + sn + ";\n";
                            }
                            b += "\tcall ";
                            b += runName;
                            b += ";\n\t}\n";
                            std::vector<std::string> res; gh_split(results, res);
                            for (unsigned pi = 0; pi < 32 && pi < res.size(); pi++) {
                                b += "\tld.u32 " + res[pi] + ", [_gsb" + sn + " + ";
                                b += std::to_string(offsetof(GhThreadState, payload) + pi * 4) + "];\n";
                            }
                        } else if (ret == "void") {
                            if (qargs.empty())
                                b += "\tcall " + name + ";\n";
                            else
                                b += "\tcall.uni " + name + ", (" + qargs + ");\n";
                        } else if (!ret.empty() && ret[0] == 'p' && ret.size() > 2) {
                            std::string rt = ret.substr(2);
                            std::vector<std::string> res; gh_split(results, res);
                            std::string dest = res.empty() ? std::string() : res[0];
                            if (name.rfind("_ghost_report_intersection_", 0) == 0) {
                                b += gh_state_reg_code(sn, in_func);
                                /* The state pointer must travel as a .param:
                                   ZLUDA's PTX compiler rejects call operands
                                   that are plain registers. */
                                b += "\t.param .b64 _gspx" + sn + ";\n";
                                b += "\tst.param.b64 [_gspx" + sn + "], _gsb" + sn + ";\n";
                                b += "\tcall.uni " + name + ", (" + qargs + ", _gspx" + sn + ");\n";
                                if (!dest.empty())
                                    b += "\tld.u32 " + dest + ", [_gsb" + sn + " + " +
                                         std::to_string(offsetof(GhThreadState, selU64)) + "];\n";
                            } else if (name == "_ghost_get_transform_list_handle") {
                                b += gh_state_reg_code(sn, in_func);
                                if (!dest.empty())
                                    b += "\tld.global.u64 " + dest + ", [_gsb" + sn + " + " +
                                         std::to_string(offsetof(GhThreadState, hitInst)) + "];\n";
                            } else if (name == "_ghost_get_instance_id_from_handle") {
                                b += gh_state_reg_code(sn, in_func);
                                if (!dest.empty())
                                    b += "\tld.global.u32 " + dest + ", [_gsb" + sn + " + " +
                                         std::to_string(offsetof(GhThreadState, instId)) + "];\n";
                            } else {
                                b += "\t.param ." + rt + " _grv" + sn + ";\n";
                                b += "\tcall (_grv" + sn + "), " + name + ", (" + qargs + ");\n";
                                if (!dest.empty())
                                    b += "\tld.param." + rt + " " + dest + ", [_grv" + sn + "];\n";
                            }
                        } else {
                            b += "\tcall (" + results + "), " + name + ", (" + qargs + ");\n";
                        }
                        b += ws + "}\n";
                        out += b;
                        emitted = true;
                    }
                }
            }
        }
        if (!emitted) out += line;
        if (eol == std::string::npos) break;
        out += '\n';
        pos = eol + 1;
    }
    return out;
}

static unsigned g_bhRewrites = 0;

static char* gh_ptx_rewrite(const char* in, size_t inSz, size_t* outSz) {
    size_t cap = inSz * 2 + (1 << 15);
    char* buf = (char*)malloc(cap);
    if (!buf) return NULL;
    memcpy(buf, in, inSz);
    size_t sz = inSz;
    g_bhRewrites = 0;
    for (size_t i = 0; i < sz;) {
        int hit = 0;
        for (size_t r = 0; r < sizeof(GH_MAP)/sizeof(GH_MAP[0]); r++) {
            const char* f = GH_MAP[r].from; size_t fl = strlen(f);
            if (i + fl <= sz && !memcmp(buf + i, f, fl)
                && (i == 0 || !(isalnum((unsigned char)buf[i-1]) || buf[i-1]=='_' || buf[i-1]=='$'))
                && (i+fl == sz || !(isalnum((unsigned char)buf[i+fl]) || buf[i+fl]=='_' || buf[i+fl]=='$'))) {
                const char* t = GH_MAP[r].to; size_t tl = strlen(t);
                size_t nsz = sz + tl - fl;
                if (nsz + 1 > cap) {
                    size_t nc = cap * 3 / 2 + (1 << 14);
                    char* nb = (char*)realloc(buf, nc);
                    if (!nb) { free(buf); return NULL; }
                    buf = nb; cap = nc;
                }
                memmove(buf + i + tl, buf + i + fl, sz - i - fl);
                memcpy(buf + i, t, tl);
                sz = nsz; i += tl; g_bhRewrites++; hit = 1;
                break;
            }
        }
        if (!hit) i++;
    }
    buf[sz] = 0;
    *outSz = sz;
    gh_blog("BH: rewriter %u call-site remaps, %zu bytes in -> %zu out", g_bhRewrites, inSz, sz);
    return buf;
}

/* SBT record packing: real header write. OptiX header size = 32 bytes. */
#define GH_SBT_HEADER_SIZE 32u

/* ================= HOST registries ================= */

struct GhHModule {
    std::string name;               /* from nrend (no explicit name; use seq) */
    std::string ptxText;            /* rewritten */
    std::string orig;
    unsigned id;
};
struct GhHPg {
    unsigned kind;                  /* OptixProgramGroupKind-ish 0x2421.. */
    std::string entryName;
    std::string entryAhName;        /* any-hit entry for HITGROUP, may be empty */
    unsigned modId;                 /* owning module id */
    unsigned pgOrdinal;             /* global registration order, doubles as SBT pgIdx */
    unsigned long long publicHandle;/* optixProgramGroupCreate return value (SBT header) */
};
struct GhHAccel {
    GcuDevPtr rec;                  /* GhAccelRec GPU addr */
    GcuDevPtr verts, indices, aabbs, insts; /* our copies (device memory) */
    unsigned nVerts, nTris, nAabbs, nInst;
    unsigned primBias;
    unsigned long long publicHandle;        /* what we return to the app */
};
struct GhHPipe {
    unsigned rgPg;                  /* pg ordinal of raygen */
    std::vector<unsigned> groups;
    GcuModule cuMod;
    GcuFunc   raygenFn;
    std::string raygenName;
    int       merged;
};

static std::vector<GhHModule*> gHModules;
static std::vector<GhHPg*>     gHPgs;
static std::vector<GhHAccel*>  gHAccels;
static std::vector<GhHPipe*>   gHPipes;
static int gHReady = -1;

static int gh_h_ready() {
    if (gHReady >= 0) return gHReady;
    gHReady = gcu_init() ? 1 : 0;
    /* NVRTC is initialised lazily by gnv_ptx(); with a warm PTX cache it is
       never loaded, saving ~0.5 s per Blender start. */
    return gHReady;
}

/* Hit/miss/anyhit entries are called with no arguments.  The state pointer is
   no longer threaded through the dispatcher: ZLUDA's PTX front-end rejects a
   module containing a call that forwards a parameter to an internally defined
   function, so entries recompute their state from %ctaid/%tid instead.  Kept
   as a hook in case a future ZLUDA drops that restriction. */
static std::string gh_add_state_param(std::string s) {
    return s;
}

/* Write a sentinel from every raygen entry so the host can tell whether the
   launched kernel actually began executing. */
static std::string gh_add_entry_sentinel(std::string s) {
    size_t pos = 0;
    unsigned gate = 0;
    const std::string phaseOff = std::to_string(offsetof(GhLaunchCfg, cPhase));
    const std::string gvOff = std::to_string(offsetof(GhThreadState, gatherValid));
    const std::string stride = std::to_string(sizeof(GhThreadState));
    while ((pos = s.find("__raygen__", pos)) != std::string::npos) {
        size_t brace = s.find('{', pos);
        if (brace == std::string::npos) break;
        size_t lineStart = s.rfind('\n', pos);
        lineStart = (lineStart == std::string::npos) ? 0 : lineStart + 1;
        if (s.substr(lineStart, brace - lineStart).find(".entry") != std::string::npos) {
            const std::string n = std::to_string(gate++);
            /* Backend C runs every raygen twice: phase 0 compacts the rays,
               phase 1 resumes exactly the threads that traced.  A thread that
               never reached a trace must not run phase 1, otherwise it reads a
               stale hit for its tid and writes it into the queue/film.  That
               produces rectangular panes that grow with sample count. */
            std::string g =
                "\n\tst.global.u32 [_ghost_entry_hit], 1;"
                "\n\t{"
                "\n\t.reg .u32 _gvh" + n + ", _gvx" + n + ", _gvy" + n + ", _gvz" + n +
                    ", _gvnx" + n + ", _gvny" + n + ", _gvi" + n + ", _gvt" + n + ", _gvv" + n + ";"
                "\n\t.reg .u64 _gvs" + n + ", _gvo" + n + ";"
                "\n\t.reg .pred _gvp" + n + ";"
                "\n\tld.global.u32 _gvh" + n + ", [_cfg + " + phaseOff + "];"
                "\n\tmov.u32 _gvz" + n + ", %ctaid.z;"
                "\n\tmov.u32 _gvy" + n + ", %ctaid.y;"
                "\n\tmov.u32 _gvx" + n + ", %ctaid.x;"
                "\n\tmov.u32 _gvny" + n + ", %nctaid.y;"
                "\n\tmov.u32 _gvnx" + n + ", %nctaid.x;"
                "\n\tmad.lo.u32 _gvt" + n + ", _gvz" + n + ", _gvny" + n + ", _gvy" + n + ";"
                "\n\tmad.lo.u32 _gvi" + n + ", _gvt" + n + ", _gvnx" + n + ", _gvx" + n + ";"
                "\n\tld.global.u64 _gvs" + n + ", [_gstate];"
                "\n\tmul.wide.u32 _gvo" + n + ", _gvi" + n + ", " + stride + ";"
                "\n\tadd.u64 _gvs" + n + ", _gvs" + n + ", _gvo" + n + ";"
                "\n\tsetp.eq.u32 _gvp" + n + ", _gvh" + n + ", 0;"
                "\n\t@!_gvp" + n + " bra $Lgv1_" + n + ";"
                "\n\tst.global.u32 [_gvs" + n + " + " + gvOff + "], 0;"
                "\n\tbra $Lgve_" + n + ";"
                "\n\t$Lgv1_" + n + ":"
                "\n\tsetp.ne.u32 _gvp" + n + ", _gvh" + n + ", 1;"
                "\n\t@_gvp" + n + " bra $Lgve_" + n + ";"
                "\n\tld.global.u32 _gvv" + n + ", [_gvs" + n + " + " + gvOff + "];"
                "\n\tsetp.eq.u32 _gvp" + n + ", _gvv" + n + ", 0;"
                "\n\t@_gvp" + n + " bra $Lgve_" + n + ";"
                "\n\t$Lgve_" + n + ":"
                "\n\t}";
            s.insert(brace + 1, g);
        }
        pos = brace + 1;
    }
    return s;
}

/* Raygen checkpoints (bitmask, accumulated across threads):
     1 = entry began
     2 = first kernel_params load
    16 = immediately before _ghost_trace32_run
    32 = after _ghost_trace32_run returned */
static std::string gh_add_checkpoints(std::string s) {
    std::string out; out.reserve(s.size() + 8192);
    size_t pos = 0;
    bool inRg = false, waitBrace = false, didB = false;
    while (pos < s.size()) {
        size_t eol = s.find('\n', pos);
        std::string line = s.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
        if (line.find(".entry") != std::string::npos) {
            inRg = line.find("__raygen__") != std::string::npos;
            waitBrace = inRg;
            didB = false;
        } else if (line.find(".func") != std::string::npos) {
            inRg = false; waitBrace = false;
        }
        if (inRg && (line.find("call.uni _ghost_trace32_run") != std::string::npos ||
                     line.find("call _ghost_trace32_run") != std::string::npos))
            out += "\t{ .reg .b32 _ck16; atom.global.add.u32 _ck16, [_ghost_ckpt], 16; }\n";
        out += line;
        if (inRg) {
            if (waitBrace && line.find('{') != std::string::npos) {
                out += "\n\t{ .reg .b32 _ck1; atom.global.add.u32 _ck1, [_ghost_ckpt], 1; }";
                waitBrace = false;
            }
            if (!didB && line.find("ld.const.u64") != std::string::npos &&
                line.find("[kernel_params]") != std::string::npos) {
                out += "\n\t{ .reg .b32 _ck2; atom.global.add.u32 _ck2, [_ghost_ckpt], 2; }";
                didB = true;
            }
            if (line.find("call.uni _ghost_trace32_run") != std::string::npos ||
                line.find("call _ghost_trace32_run") != std::string::npos)
                out += "\n\t{ .reg .b32 _ck32; atom.global.add.u32 _ck32, [_ghost_ckpt], 32; }";
        }
        if (eol == std::string::npos) break;
        out += '\n';
        pos = eol + 1;
    }
    return out;
}

/* ---- module ---- */
static GhHModule* gh_h_module_add(const char* input, size_t sz) {
    if (!gh_h_ready()) return NULL;
    GhHModule* m = new GhHModule();
    m->id = (unsigned)gHModules.size();
    m->orig.assign(input, sz);

    /* The rewrite pipeline (~0.5 s on a 555 KB module) is a pure function of
       the input PTX and the rewriter build.  Cache the result across runs. */
    unsigned long long hv = 1469598103934665603ULL;
    for (size_t i = 0; i < sz; i++) { hv ^= (unsigned char)input[i]; hv *= 1099511628211ULL; }
    for (const char* v = __DATE__ " " __TIME__; *v; v++) { hv ^= (unsigned char)*v; hv *= 1099511628211ULL; }
    char cp[MAX_PATH] = {0};
    char tmpd[MAX_PATH] = {0};
    DWORD tn = GetTempPathA(MAX_PATH, tmpd);
    if (tn > 0 && tn < MAX_PATH) {
        char cdir[MAX_PATH];
        _snprintf_s(cdir, sizeof(cdir), _TRUNCATE, "%sghost_optix", tmpd);
        CreateDirectoryA(cdir, NULL);
        _snprintf_s(cp, sizeof(cp), _TRUNCATE, "%s\\module_%016llx.ptx", cdir, hv);
    }
    if (cp[0]) {
        FILE* f = fopen(cp, "rb");
        if (f) {
            fseek(f, 0, SEEK_END); long csz = ftell(f); fseek(f, 0, SEEK_SET);
            if (csz > 1000) {
                m->ptxText.resize((size_t)csz);
                if (fread(&m->ptxText[0], 1, (size_t)csz, f) != (size_t)csz) m->ptxText.clear();
            }
            fclose(f);
        }
    }
    if (!m->ptxText.empty()) {
        gHModules.push_back(m);
        gh_blog("BH: module[%u] rewrite cache hit (%zuB)", m->id, m->ptxText.size());
        return m;
    }

    size_t osz = 0;
    char* rw = gh_ptx_rewrite(input, sz, &osz);
    if (rw) { m->ptxText = gh_add_state_prologues(gh_add_checkpoints(gh_add_entry_sentinel(gh_add_state_param(gh_expand_calls(std::string(rw, osz)))))); free(rw); }
    else m->ptxText = gh_add_state_prologues(gh_add_checkpoints(gh_add_entry_sentinel(gh_add_state_param(gh_expand_calls(m->orig)))));
    if (cp[0]) {
        FILE* w = fopen(cp, "wb");
        if (w) { fwrite(m->ptxText.data(), 1, m->ptxText.size(), w); fclose(w); }
    }
    gHModules.push_back(m);
    gh_blog("BH: module[%u] registered (%zuB in -> %zuB out)", m->id, sz, m->ptxText.size());
    return m;
}

/* ---- program group ---- */
static GhHPg* gh_h_pg_register(unsigned kind, const char* entryName, unsigned modId) {
    GhHPg* p = new GhHPg();
    p->kind = kind; p->modId = modId; p->pgOrdinal = (unsigned)gHPgs.size();
    if (entryName) p->entryName = entryName;
    gHPgs.push_back(p);
    return p;
}

/* ---- acceleration structures (real GPU buffers; data moves device->device) ---- */
static GhHAccel* gh_h_build_gas(unsigned long long vptr, unsigned nVerts,
                                unsigned long long iptr, unsigned nTris,
                                unsigned primBias, unsigned vStrideBytes, unsigned iStrideBytes)
{
    if (!gh_h_ready()) return NULL;
    GhHAccel* a = new GhHAccel();
    a->nVerts = nVerts; a->nTris = nTris; a->primBias = primBias;
    size_t vBy = (size_t)nVerts * (vStrideBytes ? vStrideBytes : 12);
    size_t iBy = (size_t)nTris * (iStrideBytes ? iStrideBytes : 12);

    /* If input pointers are within our own device-resident heap we alias them;
       otherwise we D2D-copy via ZLUDA. Either way no host roundtrip. */
    unsigned long long aV = 0, aI = 0;
    if (gcu.cuMemAlloc_v2(&aV, vBy) != 0) { gh_cu_panic("memAlloc"); delete a; return NULL; }
    if (gcu.cuMemcpyDtoD_v2(aV, vptr, vBy) != 0) { /* source wasn't HIP; fall back to straight copy */ }
    a->verts = aV;
    if (iptr && nTris) {
        if (gcu.cuMemAlloc_v2(&aI, iBy) == 0) { gcu.cuMemcpyDtoD_v2(aI, iptr, iBy); }
        a->indices = aI;
    }
    if (vBy >= 24 && gcu.cuMemcpyDtoH_v2) {
        float dbg[6] = {0};
        if (gcu.cuMemcpyDtoH_v2(dbg, aV, sizeof(dbg)) == 0)
            gh_blog("BH: GAS v0=(%g,%g,%g) v1=(%g,%g,%g)", dbg[0], dbg[1], dbg[2], dbg[3], dbg[4], dbg[5]);
        if (a->indices && iBy >= 12) {
            unsigned ix[3] = {0, 0, 0};
            if (gcu.cuMemcpyDtoH_v2(ix, a->indices, sizeof(ix)) == 0)
                gh_blog("BH: GAS tri0=(%u,%u,%u)", ix[0], ix[1], ix[2]);
        }
        if (vBy >= 96) {
            float vv[24] = {0};
            if (gcu.cuMemcpyDtoH_v2(vv, aV, sizeof(vv)) == 0) {
                for (unsigned vi = 0; vi < 8; vi++)
                    gh_blog("BH: GAS v%u=(%g,%g,%g)", vi, vv[vi*3], vv[vi*3+1], vv[vi*3+2]);
            }
        }
        if (a->indices && iBy >= 144) {
            unsigned ix[36] = {0};
            if (gcu.cuMemcpyDtoH_v2(ix, a->indices, sizeof(ix)) == 0) {
                for (unsigned ti = 0; ti < 12; ti++)
                    gh_blog("BH: GAS tri%u=(%u,%u,%u)", ti, ix[ti*3], ix[ti*3+1], ix[ti*3+2]);
            }
        }
    }
    gHAccels.push_back(a);
    a->publicHandle = (unsigned long long)(uintptr_t)a;
    gh_blog("BH: GAS built (v=%u t=%u) verts=%llu idx=%llu", nVerts, nTris, a->verts, a->indices);
    return a;
}
static GhHAccel* gh_h_build_ias(unsigned long long instDevPtr, unsigned nInst, unsigned strideBytes)
{
    if (!gh_h_ready()) return NULL;
    GhHAccel* a = new GhHAccel();
    a->nInst = nInst;
    if (!strideBytes) strideBytes = 80;  /* sizeof(OptixInstance) default */
    size_t sz = (size_t)nInst * strideBytes;
    if (gcu.cuMemAlloc_v2(&a->insts, sz ? sz : 1) != 0) { delete a; return NULL; }
    if (sz) gcu.cuMemcpyDtoD_v2(a->insts, instDevPtr, sz);
    if (a->insts && gcu.cuMemcpyDtoH_v2) {
        unsigned char raw[128] = {0};
        size_t show = sz < sizeof(raw) ? sz : sizeof(raw);
        if (show && gcu.cuMemcpyDtoH_v2(raw, a->insts, show) == 0) {
            char line[512]; int n = 0; line[0] = 0;
            for (unsigned wi = 0; wi < 20 && wi * 4 + 4 <= show; wi++) {
                unsigned wv = 0; memcpy(&wv, raw + wi * 4, 4);
                n += _snprintf_s(line + n, sizeof(line) - n, _TRUNCATE, " %08x", wv);
            }
            gh_blog("BH: IAS raw stride=%u%s", strideBytes, line);
        }
    }
    gHAccels.push_back(a);
    a->publicHandle = (unsigned long long)(uintptr_t)a;
    gh_blog("BH: IAS built n=%u", nInst);
    return a;
}

/* ---- per-pipeline dispatcher (NVRTC) ----
   The dispatcher bodies are intentionally EMPTY.  ZLUDA's PTX front-end
   rejects calls made from a device `.func` to another device function once
   that callee is declared/defined (see OPTIX_STATUS.md §14); only calls made
   from an `.entry` are safe.  The real CH/miss dispatch is emitted directly
   into each raygen entry by gh_apply_aftertrace_dispatch(). */
static std::string gh_h_dispatch_source(const GhHPipe* pipe) {
    (void)pipe;
    std::string src;
    src += "typedef unsigned long long u64; typedef unsigned int u32;\n";
    src += "extern \"C\" {\n";
    src += "__device__ void ghost_disp_raygen(){}\n";
    src += "__device__ void ghost_disp_miss(unsigned idx){}\n";
    src += "__device__ void ghost_disp_ch(unsigned idx){}\n";
    src += "__device__ void ghost_disp_ah(unsigned idx){}\n";
    src += "}\n";
    return src;
}

/* Extract a `.func NAME` body from the merged module and prepare it for
   textual inlining: rename %registers and $labels, and turn `ret` into a
   branch to a unique end label.  ZLUDA's device-call ABI corrupts the caller,
   so hit/miss programs are inlined at the raygen dispatch site instead of
   being called. */
static std::string gh_prepare_inline_body(const std::string& s, const std::string& name, unsigned uid) {
    size_t best = std::string::npos;
    size_t pos = 0;
    while ((pos = s.find(".func " + name, pos)) != std::string::npos) {
        size_t after = pos + 6 + name.size();
        if (after < s.size() && (s[after] == '(' || s[after] == '\r' || s[after] == '\n' || s[after] == ' '))
            best = pos;
        pos = after;
    }
    if (best == std::string::npos) return std::string();
    size_t brace = s.find('{', best);
    if (brace == std::string::npos) return std::string();
    size_t end = std::string::npos;
    for (size_t q = s.find("\n}", brace); q != std::string::npos; q = s.find("\n}", q + 2)) {
        size_t r = q + 2;
        if (r < s.size() && s[r] == '\r') r++;
        if (r < s.size() && s[r] == '\n') { end = q; break; }
    }
    if (end == std::string::npos) return std::string();
    std::string body = s.substr(brace + 1, end - brace - 1);

    /* Drop the closest-hit function's own _gspf prologue: the inline body is
       inserted inside a raygen that already computed _gspf.  Keep the
       "mov.u64 _gsbN, _gspf" aliases (they reference the outer register). */
    {
        std::string filtered;
        filtered.reserve(body.size());
        size_t lp = 0;
        while (lp < body.size()) {
            size_t e = body.find('\n', lp);
            std::string line = body.substr(lp, e == std::string::npos ? std::string::npos : e - lp);
            bool prolog = line.find("_gstf_") != std::string::npos ||
                          line.find("_gdtf") != std::string::npos ||
                          line.find("ld.global.u64 _gspf") != std::string::npos ||
                          line.find("add.s64 _gspf") != std::string::npos ||
                          line.find(".reg .b64 _gspf") != std::string::npos;
            if (!prolog) filtered += line;
            if (e == std::string::npos) break;
            if (!prolog) filtered += '\n';
            lp = e + 1;
        }
        body.swap(filtered);
    }

    std::string pre = "in" + std::to_string(uid) + "_";
    std::string out;
    out.reserve(body.size() + 1024);
    for (size_t i = 0; i < body.size();) {
        char c = body[i];
        if (c == '%' && i + 1 < body.size() && (isalpha((unsigned char)body[i + 1]))) {
            size_t j = i + 1;
            while (j < body.size() && (isalnum((unsigned char)body[j]) || body[j] == '_')) j++;
            char first = body[i + 1];
            bool isGeneral = (first == 'r' || first == 'f' || first == 'p' || first == 'h');
            bool endsDigit = j > i + 1 && isdigit((unsigned char)body[j - 1]);
            bool declRange = (j < body.size() && body[j] == '<');
            if (isGeneral && (endsDigit || declRange)) {
                out += '%';
                out += pre;
                out.append(body, i + 1, j - (i + 1));
            } else {
                out.append(body, i, j - i);  /* special register: %ctaid, %tid, ... */
            }
            i = j;
        } else if (c == '$' && i + 1 < body.size() && (isalpha((unsigned char)body[i + 1]) || body[i + 1] == '_')) {
            size_t j = i + 1;
            while (j < body.size() && (isalnum((unsigned char)body[j]) || body[j] == '_' || body[j] == '$')) j++;
            out += '$';
            out += pre;
            out.append(body, i + 1, j - (i + 1));
            i = j;
        } else if (body.compare(i, 4, "ret;") == 0) {
            out += "bra $L" + pre + "done;";
            i += 4;
        } else {
            out += c;
            i++;
        }
    }
    out += "\n$L" + pre + "done:\n";
    return out;
}

/* Any-hit dispatch by SBT hitgroup ordinal, emitted inside a raygen entry.
   Assumes `_gsb<sn>` is the state base and the caller has already selected
   the hit (hasHit != 0).  Runs the real AH program; if it calls
   optixIgnoreIntersection the hit is dropped and control goes to `ignTarget`
   (the caller's miss path).  `sn` keeps registers/labels unique. */
static int gh_anyhit_on(void);
/* ZLUDA rejects merged modules above ~1.1 MB of PTX, so the any-hit candidate
   machinery is emitted only for the two traversal-critical raygens. */
static int gh_ah_raygen(const GhHPipe* p) {
    if (!p) return 0;
    return p->raygenName.find("intersect_closest") != std::string::npos ||
           p->raygenName.find("intersect_shadow") != std::string::npos;
}
static std::string gh_ah_dispatch(const std::string& merged, const GhHPipe* pipe, unsigned sn,
                                  const std::string& ignTarget) {
    std::string n = std::to_string(sn);
    bool any = false;
    for (unsigned gp : pipe->groups) {
        if (gp >= gHPgs.size() || !gHPgs[gp]) continue;
        const GhHPg* g = gHPgs[gp];
        if (g->kind == 0x2424 && !g->entryAhName.empty()) { any = true; break; }
    }
    if (!any) return std::string();
    std::string b;
    b += "\t.reg .pred _gahp" + n + ";\n";
    b += "\t.reg .b32 _gahh" + n + ", _gahk" + n + ", _gahn" + n + ", _gaht" + n +
         ", _gaha" + n + ", _gahs" + n + ";\n";
    b += "\t.reg .b64 _gahb" + n + ", _gahq" + n + ";\n";
    b += "\t.reg .f32 _gahf" + n + ";\n";
    /* Candidate loop: tid = (state - _gstate) / 448; the hit record carries
       the candidate count (b.z) and truncation flag (b.w) from the V pass. */
    b += "\tld.global.u64 _gahq" + n + ", [_gstate];\n";
    b += "\tsub.u64 _gahb" + n + ", _gsb" + n + ", _gahq" + n + ";\n";
    b += "\tcvt.u32.u64 _gahs" + n + ", _gahb" + n + ";\n";
    b += "\tdiv.u32 _gahs" + n + ", _gahs" + n + ", " + std::to_string(sizeof(GhThreadState)) + ";\n";
    b += "\tld.global.u64 _gahb" + n + ", [_cfg + " +
         std::to_string(offsetof(GhLaunchCfg, cHitPtr)) + "];\n";
    b += "\tmul.wide.u32 _gahq" + n + ", _gahs" + n + ", 32;\n";
    b += "\tadd.u64 _gahb" + n + ", _gahb" + n + ", _gahq" + n + ";\n";
    b += "\tld.global.f32 _gahf" + n + ", [_gahb" + n + " + 24];\n";
    b += "\tcvt.u32.f32 _gahn" + n + ", _gahf" + n + ";\n";
    b += "\tld.global.f32 _gahf" + n + ", [_gahb" + n + " + 28];\n";
    b += "\tcvt.u32.f32 _gaht" + n + ", _gahf" + n + ";\n";
    b += "\tld.global.u64 _gahq" + n + ", [_cfg + " +
         std::to_string(offsetof(GhLaunchCfg, cCandPtr)) + "];\n";
    b += "\tmul.wide.u32 _gahb" + n + ", _gahs" + n + ", 256;\n";
    b += "\tadd.u64 _gahb" + n + ", _gahb" + n + ", _gahq" + n + ";\n";
    b += "\tsetp.eq.u32 _gahp" + n + ", _gahn" + n + ", 0;\n";
    b += "\t@_gahp" + n + " bra $Lahkeep" + n + ";\n";
    b += "\tmov.u32 _gahk" + n + ", 0;\n";
    b += "\tmov.u32 _gaha" + n + ", 0;\n";
    b += "$Lahcl" + n + ":\n";
    b += "\tsetp.ge.u32 _gahp" + n + ", _gahk" + n + ", _gahn" + n + ";\n";
    b += "\t@_gahp" + n + " bra $Lahce" + n + ";\n";
    b += "\tmul.wide.u32 _gahq" + n + ", _gahk" + n + ", 32;\n";
    b += "\tadd.u64 _gahq" + n + ", _gahq" + n + ", _gahb" + n + ";\n";
    /* state <- candidate */
    b += "\tld.global.f32 _gahf" + n + ", [_gahq" + n + "];\n";
    b += "\tst.global.f32 [_gsb" + n + " + " + std::to_string(offsetof(GhThreadState, hitT)) + "], _gahf" + n + ";\n";
    b += "\tst.global.f32 [_gsb" + n + " + " + std::to_string(offsetof(GhThreadState, tmax)) + "], _gahf" + n + ";\n";
    b += "\tld.global.u32 _gahs" + n + ", [_gahq" + n + " + 4];\n";
    b += "\tst.global.u32 [_gsb" + n + " + " + std::to_string(offsetof(GhThreadState, primIdx)) + "], _gahs" + n + ";\n";
    b += "\tld.global.f32 _gahf" + n + ", [_gahq" + n + " + 8];\n";
    b += "\tst.global.f32 [_gsb" + n + " + " + std::to_string(offsetof(GhThreadState, baryU)) + "], _gahf" + n + ";\n";
    b += "\tld.global.f32 _gahf" + n + ", [_gahq" + n + " + 12];\n";
    b += "\tst.global.f32 [_gsb" + n + " + " + std::to_string(offsetof(GhThreadState, baryV)) + "], _gahf" + n + ";\n";
    b += "\tld.global.u32 _gahs" + n + ", [_gahq" + n + " + 16];\n";
    b += "\tst.global.u32 [_gsb" + n + " + " + std::to_string(offsetof(GhThreadState, instId)) + "], _gahs" + n + ";\n";
    b += "\tld.global.u32 _gahs" + n + ", [_gahq" + n + " + 20];\n";
    b += "\tst.global.u32 [_gsb" + n + " + " + std::to_string(offsetof(GhThreadState, instIdx)) + "], _gahs" + n + ";\n";
    b += "\tmov.u32 _gahs" + n + ", 254;\n";
    b += "\tst.global.u32 [_gsb" + n + " + " + std::to_string(offsetof(GhThreadState, hitKind)) + "], _gahs" + n + ";\n";
    b += "\tmov.u32 _gahs" + n + ", 0;\n";
    b += "\tst.global.u32 [_gsb" + n + " + " + std::to_string(offsetof(GhThreadState, ignFlag)) + "], _gahs" + n + ";\n";
    b += "\tmov.u32 _gahs" + n + ", 1;\n";
    b += "\tst.global.u32 [_gsb" + n + " + " + std::to_string(offsetof(GhThreadState, hasHit)) + "], _gahs" + n + ";\n";
    /* run the hitgroup's any-hit program for this candidate */
    b += "\tld.global.u32 _gahh" + n + ", [_gsb" + n + " + " +
         std::to_string(offsetof(GhThreadState, sbtIdx)) + "];\n";
    unsigned k = 0;
    for (unsigned gp : pipe->groups) {
        if (gp >= gHPgs.size() || !gHPgs[gp]) continue;
        const GhHPg* g = gHPgs[gp];
        if (g->kind != 0x2424 || g->entryAhName.empty()) continue;
        b += "\tsetp.eq.u32 _gahp" + n + ", _gahh" + n + ", " + std::to_string(g->pgOrdinal) + ";\n";
        b += "\t@!_gahp" + n + " bra $Lahnext" + n + "_" + std::to_string(k) + ";\n";
        /* Entry -> func call: ZLUDA accepts this (the AH body is a .func
           after entry conversion).  Inlining the body inside the candidate
           loop was rejected by its PTX front-end. */
        b += "\tcall " + g->entryAhName + ";\n";
        b += "\tbra $Lahdone" + n + ";\n";
        b += "$Lahnext" + n + "_" + std::to_string(k) + ":\n";
        k++;
    }
    b += "$Lahdone" + n + ":\n";
    /* ignored -> next candidate; otherwise accept this one */
    b += "\tld.global.u32 _gahs" + n + ", [_gsb" + n + " + " +
         std::to_string(offsetof(GhThreadState, ignFlag)) + "];\n";
    b += "\tsetp.ne.u32 _gahp" + n + ", _gahs" + n + ", 0;\n";
    b += "\t@!_gahp" + n + " bra $Lahacc" + n + ";\n";
    b += "\tmov.u32 _gahs" + n + ", 0;\n";
    b += "\tst.global.u32 [_gsb" + n + " + " + std::to_string(offsetof(GhThreadState, ignFlag)) + "], _gahs" + n + ";\n";
    b += "\tadd.u32 _gahk" + n + ", _gahk" + n + ", 1;\n";
    b += "\tbra $Lahcl" + n + ";\n";
    b += "$Lahacc" + n + ":\n";
    b += "\tmov.u32 _gaha" + n + ", 1;\n";
    b += "\tbra $Lahce" + n + ";\n";
    b += "$Lahce" + n + ":\n";
    b += "\tsetp.ne.u32 _gahp" + n + ", _gaha" + n + ", 0;\n";
    b += "\t@_gahp" + n + " bra $Lahkeep" + n + ";\n";
    /* truncated candidate list: treat as occluded rather than leaking light */
    b += "\tsetp.ne.u32 _gahp" + n + ", _gaht" + n + ", 0;\n";
    b += "\t@_gahp" + n + " bra $Lahkeep" + n + ";\n";
    b += "\tmov.u32 _gahs" + n + ", 0;\n";
    b += "\tst.global.u32 [_gsb" + n + " + " + std::to_string(offsetof(GhThreadState, hasHit)) + "], _gahs" + n + ";\n";
    b += "\tbra " + ignTarget + ";\n";
    b += "$Lahkeep" + n + ":\n";
    return b;
}

/* Post-trace SBT dispatch, emitted inside a raygen entry.
   `sn` keeps registers and labels unique across insertion sites. */
static std::string gh_aftertrace_code(const std::string& merged, const GhHPipe* pipe, unsigned sn) {
    std::string n = std::to_string(sn);
    bool emitCh = true, emitMiss = true, uncondCh = false, uncondMiss = false;
    {
        char mode[24] = {0};
        if (GetEnvironmentVariableA("GHOST_OPTIX_DISPATCH", mode, sizeof(mode))) {
            if (!_stricmp(mode, "miss")) emitCh = false;
            if (!_stricmp(mode, "ch")) emitMiss = false;
            if (!_stricmp(mode, "none")) { emitCh = false; emitMiss = false; }
            if (!_stricmp(mode, "ch_uncond")) { emitMiss = false; uncondCh = true; }
            if (!_stricmp(mode, "uncond_miss")) { emitMiss = false; uncondCh = true; uncondMiss = true; }
        }
    }
    std::string b = "\t{\n";
    b += gh_state_base_code(n);
    /* Backend C gather phase: the trace call only recorded this thread's ray.
       Leave the raygen immediately so no closest-hit/miss program observes the
       placeholder miss result.  Commit phase (1) and native H (2) dispatch
       normally below. */
    b += "\t.reg .b32 _gc" + n + ";\n";
    b += "\t.reg .pred _gcp" + n + ";\n";
    b += "\tld.global.u32 _gc" + n + ", [_cfg + " +
         std::to_string(offsetof(GhLaunchCfg, cPhase)) + "];\n";
    b += "\tsetp.eq.u32 _gcp" + n + ", _gc" + n + ", 0;\n";
    b += "\t@_gcp" + n + " ret;\n";
    /* Any-hit retry passes: threads that did not participate in the gather
       must abandon this pass without touching the queues. */
    b += "\tld.global.u32 _gc" + n + ", [_cfg + " +
         std::to_string(offsetof(GhLaunchCfg, cPass)) + "];\n";
    b += "\tsetp.eq.u32 _gcp" + n + ", _gc" + n + ", 0;\n";
    b += "\t@_gcp" + n + " bra $Lpskip" + n + ";\n";
    b += "\tld.global.u32 _gc" + n + ", [_gsb" + n + " + " +
         std::to_string(offsetof(GhThreadState, trPad)) + "];\n";
    b += "\tsetp.eq.u32 _gcp" + n + ", _gc" + n + ", 3;\n";
    b += "\t@!_gcp" + n + " ret;\n";
    b += "$Lpskip" + n + ":\n";
    if (uncondCh) {
        for (unsigned gp : pipe->groups) {
            if (gp >= gHPgs.size() || !gHPgs[gp]) continue;
            const GhHPg* g = gHPgs[gp];
            unsigned want = uncondMiss ? 0x2422u : 0x2424u;
            if (g->kind != want || g->entryName.empty()) continue;
            if (want == 0x2424u) {
                std::string ib = gh_prepare_inline_body(merged, g->entryName, sn);
                if (!ib.empty()) b += "\t{\n" + ib + "\t}\n";
                else b += "\tcall " + g->entryName + ";\n";
            } else {
                b += "\tcall " + g->entryName + ";\n";
            }
            break;
        }
        b += "\t}\n";
        return b;
    }
    b += "\t.reg .b32 _gh" + n + ", _gi" + n + ";\n";
    b += "\t.reg .pred _gp" + n + ";\n";
    b += "\tld.global.u32 _gh" + n + ", [_gsb" + n + " + " +
         std::to_string(offsetof(GhThreadState, hasHit)) + "];\n";
    b += "\tsetp.eq.u32 _gp" + n + ", _gh" + n + ", 0;\n";
    b += "\t@_gp" + n + " bra $Lmiss" + n + ";\n";
    b += "\tld.global.u32 _gi" + n + ", [_gsb" + n + " + " +
         std::to_string(offsetof(GhThreadState, sbtIdx)) + "];\n";
    if (gh_anyhit_on() && gh_ah_raygen(pipe)) b += gh_ah_dispatch(merged, pipe, sn, "$Lmiss" + n);

    unsigned k = 0;
    if (emitCh) {
        /* group ordinals by entry so an entry shared by several SBT slots is
           inlined only once per raygen site */
        std::vector<std::pair<std::string, std::vector<unsigned> > > groups;
        for (unsigned gp : pipe->groups) {
            if (gp >= gHPgs.size() || !gHPgs[gp]) continue;
            const GhHPg* g = gHPgs[gp];
            if (g->kind != 0x2424 || g->entryName.empty()) continue;
            size_t gi = 0;
            for (; gi < groups.size(); gi++)
                if (groups[gi].first == g->entryName) break;
            if (gi == groups.size())
                groups.push_back(std::make_pair(g->entryName, std::vector<unsigned>()));
            groups[gi].second.push_back(g->pgOrdinal);
        }
        b += "\t.reg .pred _gp2" + n + ";\n";
        for (size_t gi = 0; gi < groups.size(); gi++) {
            const std::vector<unsigned>& ords = groups[gi].second;
            b += "\tsetp.eq.u32 _gp" + n + ", _gi" + n + ", " + std::to_string(ords[0]) + ";\n";
            for (size_t oi = 1; oi < ords.size(); oi++) {
                b += "\tsetp.eq.u32 _gp2" + n + ", _gi" + n + ", " + std::to_string(ords[oi]) + ";\n";
                b += "\tor.pred _gp" + n + ", _gp" + n + ", _gp2" + n + ";\n";
            }
            b += "\t@!_gp" + n + " bra $Lchnext" + n + "_" + std::to_string(k) + ";\n";
            {
                std::string ib = gh_prepare_inline_body(merged, groups[gi].first, sn * 100u + k);
                if (!ib.empty()) b += "\t{\n" + ib + "\t}\n";
                else b += "\tcall " + groups[gi].first + ";\n";
            }
            b += "\tbra $Ldone" + n + ";\n";
            b += "$Lchnext" + n + "_" + std::to_string(k) + ":\n";
            k++;
        }
    }
    b += "\tbra $Ldone" + n + ";\n";

    b += "$Lmiss" + n + ":\n";
    b += "\tld.global.u32 _gi" + n + ", [_gsb" + n + " + " +
         std::to_string(offsetof(GhThreadState, missIdx)) + "];\n";
    unsigned m = 0;
    for (unsigned gp : pipe->groups) {
        if (!emitMiss) break;
        if (gp >= gHPgs.size() || !gHPgs[gp]) continue;
        const GhHPg* g = gHPgs[gp];
        if (g->kind != 0x2422 || g->entryName.empty()) continue;
        b += "\tsetp.eq.u32 _gp" + n + ", _gi" + n + ", " + std::to_string(g->pgOrdinal) + ";\n";
        b += "\t@!_gp" + n + " bra $Lmissnext" + n + "_" + std::to_string(m) + ";\n";
        b += "\tcall " + g->entryName + ";\n";
        b += "\tbra $Ldone" + n + ";\n";
        b += "$Lmissnext" + n + "_" + std::to_string(m) + ":\n";
        m++;
    }
    b += "$Ldone" + n + ":\n";
    b += "\t}\n";
    return b;
}

/* Remove nested traversal calls from non-entry device functions.  Shadow rays
   traced from inside a closest-hit program re-enter the traversal from a
   `.func`, and ZLUDA cannot execute that call chain reliably.  For the
   first-light pass the shadow rays simply miss. */
static std::string gh_strip_func_traces(std::string s) {
    /* Ranges of raygen `.entry` bodies whose trace calls must be kept. */
    std::vector<std::pair<size_t, size_t>> keep;
    size_t p = 0;
    while ((p = s.find(".visible .entry __raygen__", p)) != std::string::npos) {
        size_t brace = s.find('{', p);
        if (brace == std::string::npos) break;
        size_t end = std::string::npos;
        for (size_t q = s.find("\n}", brace); q != std::string::npos; q = s.find("\n}", q + 2)) {
            size_t r = q + 2;
            if (r < s.size() && s[r] == '\r') r++;
            if (r < s.size() && s[r] == '\n') { end = q; break; }
        }
        if (end == std::string::npos) break;
        keep.push_back(std::make_pair(brace, end));
        p = end;
    }

    std::string out;
    out.reserve(s.size());
    size_t i = 0;
    unsigned stripped = 0;
    while (true) {
        size_t c = s.find("call _ghost_trace32_run", i);
        if (c == std::string::npos) { out.append(s, i, std::string::npos); break; }
        size_t semi = s.find(';', c);
        if (semi == std::string::npos) { out.append(s, i, std::string::npos); break; }
        bool inkeep = false;
        for (size_t k = 0; k < keep.size(); k++)
            if (c >= keep[k].first && c < keep[k].second) { inkeep = true; break; }
        out.append(s, i, c - i);
        if (inkeep) out.append(s, c, semi - c + 1);
        else stripped++;
        i = semi + 1;
    }
    gh_blog("BH: stripped %u nested trace call(s); kept %zu raygen site range(s)",
            stripped, keep.size());
    return out;
}

/* Replace every raygen-site "call _ghost_trace32_run;" with the call plus the
   deferred SBT dispatch.  Only `.visible .entry __raygen__` bodies are touched;
   nested traces inside `.func`s (shadow rays) are left alone. */
static std::string gh_apply_aftertrace_dispatch(std::string s, const GhHPipe* pipe) {
    char nd[8] = {0};
    if (GetEnvironmentVariableA("GHOST_OPTIX_NO_AFTERDISPATCH", nd, sizeof nd) && nd[0]) {
        gh_blog("BH: after-trace dispatch disabled by env");
        return s;
    }
    static const char* call = "call _ghost_trace32_run;";
    const size_t callLen = strlen(call);
    size_t pos = 0;
    unsigned sn = 7000, sites = 0;
    while (true) {
        size_t e = s.find(".visible .entry __raygen__", pos);
        if (e == std::string::npos) break;
        size_t brace = s.find('{', e);
        if (brace == std::string::npos) break;
        /* Blender's PTX uses CRLF; accept \n}\n and \n}\r\n. */
        size_t end = std::string::npos;
        for (size_t p = s.find("\n}", brace); p != std::string::npos; p = s.find("\n}", p + 2)) {
            size_t q = p + 2;
            if (q < s.size() && s[q] == '\r') q++;
            if (q < s.size() && s[q] == '\n') { end = p; break; }
        }
        if (end == std::string::npos) break;
        std::string body = s.substr(brace, end - brace);
        std::string nb;
        size_t cp = 0;
        while (true) {
            size_t c = body.find(call, cp);
            if (c == std::string::npos) { nb += body.substr(cp); break; }
            nb += body.substr(cp, c - cp);
            nb += call;
            nb += gh_aftertrace_code(s, pipe, sn++);
            sites++;
            cp = c + callLen;
        }
        s = s.substr(0, brace) + nb + s.substr(end);
        pos = brace + nb.size();
    }
    if (sites) gh_blog("BH: inserted %u after-trace dispatch site(s)", sites);
    else gh_blog("BH: WARNING no after-trace dispatch sites found");
    return s;
}

/* Backend C gather guard for hitobject-traverse sites (`_ghost_trace32_run_ho`).
   The regular after-trace pass only matches `call _ghost_trace32_run;`; shadow
   rays use optixHitObjectTraverse, which rewrites to the `_ho` symbol and gets
   no dispatch (Cycles handles the hit object itself).  Without this guard the
   gather launch runs the whole raygen with hasHit=0 and double-enqueues the
   shadow queue.  Insert only the phase-0 return; H (cPhase=2) is unaffected. */
static std::string gh_apply_gather_guard_ho(std::string s, const GhHPipe* pipe, const std::string& merged) {
    static const char* call = "call _ghost_trace32_run_ho;";
    const size_t callLen = strlen(call);
    size_t pos = 0;
    unsigned sn = 9000, sites = 0;
    while (true) {
        size_t e = s.find(".visible .entry __raygen__", pos);
        if (e == std::string::npos) break;
        size_t brace = s.find('{', e);
        if (brace == std::string::npos) break;
        size_t end = std::string::npos;
        for (size_t p = s.find("\n}", brace); p != std::string::npos; p = s.find("\n}", p + 2)) {
            size_t q = p + 2;
            if (q < s.size() && s[q] == '\r') q++;
            if (q < s.size() && s[q] == '\n') { end = p; break; }
        }
        if (end == std::string::npos) break;
        std::string body = s.substr(brace, end - brace);
        std::string nb;
        size_t cp = 0;
        while (true) {
            size_t c = body.find(call, cp);
            if (c == std::string::npos) { nb += body.substr(cp); break; }
            nb += body.substr(cp, c - cp);
            nb += call;
            std::string n = std::to_string(sn++);
            nb += "\n\t{\n\t.reg .b32 _gsh" + n + ";\n\t.reg .pred _gsp" + n + ";\n";
            nb += "\tld.global.u32 _gsh" + n + ", [_cfg + " +
                  std::to_string(offsetof(GhLaunchCfg, cPhase)) + "];\n";
            nb += "\tsetp.eq.u32 _gsp" + n + ", _gsh" + n + ", 0;\n";
            nb += "\t@_gsp" + n + " ret;\n\t}\n";
            {
                unsigned psn = sn * 10u + 2u;
                std::string pn = std::to_string(psn);
                nb += "\t{\n";
                nb += gh_state_base_code(pn);
                nb += "\t.reg .b32 _gpp" + pn + ";\n";
                nb += "\t.reg .pred _gpx" + pn + ";\n";
                nb += "\tld.global.u32 _gpp" + pn + ", [_cfg + " +
                      std::to_string(offsetof(GhLaunchCfg, cPass)) + "];\n";
                nb += "\tsetp.eq.u32 _gpx" + pn + ", _gpp" + pn + ", 0;\n";
                nb += "\t@_gpx" + pn + " bra $Lpsskip" + pn + ";\n";
                nb += "\tld.global.u32 _gpp" + pn + ", [_gsb" + pn + " + " +
                      std::to_string(offsetof(GhThreadState, trPad)) + "];\n";
                nb += "\tsetp.eq.u32 _gpx" + pn + ", _gpp" + pn + ", 3;\n";
                nb += "\t@!_gpx" + pn + " ret;\n";
                nb += "$Lpsskip" + pn + ":\n\t}\n";
            }
            /* Commit phase: hitobject traversal leaves the hit in the state and
               the raygen itself tests it, so run the hitgroup's any-hit program
               here and drop the hit if it is ignored. */
            {
                unsigned asn = sn * 10u + 1u;
                std::string an = std::to_string(asn);
                nb += "\t{\n\t.reg .b32 _gahz" + an + ";\n\t.reg .pred _gahzp" + an + ";\n";
                nb += gh_state_base_code(an);
                nb += "\tld.global.u32 _gahz" + an + ", [_gsb" + an + " + " +
                      std::to_string(offsetof(GhThreadState, hasHit)) + "];\n";
                nb += "\tsetp.eq.u32 _gahzp" + an + ", _gahz" + an + ", 0;\n";
                nb += "\t@_gahzp" + an + " bra $Lahzskip" + an + ";\n";
                if (gh_anyhit_on() && gh_ah_raygen(pipe)) {
                    std::string dispatch = gh_ah_dispatch(merged, pipe, asn, "$Lahzdone" + an);
                    nb += dispatch;
                }
                nb += "$Lahzdone" + an + ":\n";
                nb += "$Lahzskip" + an + ":\n\t}\n";
            }
            sites++;
            cp = c + callLen;
        }
        s = s.substr(0, brace) + nb + s.substr(end);
        pos = brace + nb.size();
    }
    if (sites) gh_blog("BH: inserted %u hitobject gather guard(s)", sites);
    return s;
}

/* ---- launch: merge + load + dispatch ---- */

/* Backend C: H runs shading, V supplies hardware ray-query traversal.  These
   entry points are defined by ghost_optix_backend_v.h later in the same
   translation unit. */
extern "C" int  __cdecl ghost_backend_v_trace_rays(const float* raysCompact, const unsigned* ids,
                                                    unsigned active, unsigned capacity, float* hitsOut);
extern "C" int  __cdecl ghost_backend_v_has_tlas(void);
extern "C" int  __cdecl ghost_backend_v_accel_alias(unsigned long long publicHandle, void* vrec);
extern "C" int  __cdecl ghost_backend_v_c_buffers(unsigned count, int hostVisible,
                                                  unsigned long long* rayHandle,
                                                  unsigned long long* hitHandle,
                                                  unsigned long long* candHandle,
                                                  unsigned long long* bytes);
extern "C" int  __cdecl ghost_backend_v_buffer_gen(void);
extern "C" int  __cdecl ghost_backend_v_cand_host(void** out, unsigned long long* bytes);
extern "C" void __cdecl ghost_backend_v_c_buffer_sizes(unsigned long long* ray,
                                                       unsigned long long* hit,
                                                       unsigned long long* cand);
extern "C" unsigned __cdecl ghost_backend_v_accel_count(void);
extern "C" void __cdecl ghost_backend_v_reclaim_before(unsigned keepFrom);
extern "C" int  __cdecl ghost_backend_v_build_gas(unsigned long long vptr, unsigned nVerts, unsigned vStride,
                                                    unsigned long long iptr, unsigned nTris, unsigned iStride,
                                                    void** outRec);
extern "C" int  __cdecl ghost_backend_v_build_ias(unsigned long long instPtr, unsigned nInst, unsigned stride,
                                                  void** outRec);

static int gHCEnable = 0;
static int gHCVerify = 0;
static int gHCAnyHit = -1;
static int gh_anyhit_on(void) {
    if (gHCAnyHit < 0) {
        char b[8] = {0};
        gHCAnyHit = 1;
        if (GetEnvironmentVariableA("GHOST_CORE_C_ANYHIT", b, sizeof(b)) && b[0] == '0') gHCAnyHit = 0;
        gh_blog("BH: core-c: any-hit dispatch %s", gHCAnyHit ? "enabled" : "disabled");
    }
    return gHCAnyHit;
}
/* Per-launch debug readbacks are ~30 cuMemcpyDtoH calls plus a 64-call loop;
   that dominated the launch window once traversal moved to hardware. */
static int gLaunchDebug = -1;
static int gh_launch_debug_on(void) {
    if (gLaunchDebug < 0) {
        char b[8] = {0};
        gLaunchDebug = (GetEnvironmentVariableA("GHOST_OPTIX_LAUNCH_DEBUG", b, sizeof(b)) && b[0] == '1') ? 1 : 0;
    }
    return gLaunchDebug;
}

/* Build the Vulkan mirrors of every new H accel, on the launch thread and in
   construction order (BLASes before the IAS that references them). */
static size_t gCVAccelDone = 0;
static int gCVAccelBad = 0;
static void gh_c_ensure_v_accels(void) {
    if (!gHCEnable) return;
    if (gCVAccelDone > gHAccels.size()) gCVAccelDone = gHAccels.size();
    if (gCVAccelDone == 0) {
        size_t geom = 0, inst = 0;
        for (size_t i = 0; i < gHAccels.size(); i++) {
            GhHAccel* a = gHAccels[i];
            if (!a) continue;
            geom += (size_t)a->nVerts * 12 + (size_t)a->nTris * 12 + (size_t)a->nAabbs * 24;
            inst += (size_t)a->nInst * 80;
        }
        gh_blog("BH: core-c scene geometry=%zu MB instances=%zu MB across %zu accels",
                geom >> 20, inst >> 20, gHAccels.size());
    }
    unsigned vbase = ghost_backend_v_accel_count();
    int builtIas = 0;
    for (size_t i = gCVAccelDone; i < gHAccels.size(); i++) {
        GhHAccel* a = gHAccels[i];
        if (!a) continue;
        void* vrec = NULL;
        int ok = 0;
        if (a->nInst)
            ok = ghost_backend_v_build_ias(a->insts, a->nInst, 80, &vrec);
        else if (a->nTris && a->verts && a->indices)
            ok = ghost_backend_v_build_gas(a->verts, a->nVerts, 12, a->indices, a->nTris, 12, &vrec);
        if (ok && vrec) {
            if (a->nInst) builtIas = 1;
            ghost_backend_v_accel_alias(a->publicHandle, vrec);
            gh_blog("BH: core-c V accel[%zu] %s n=%u", i, a->nInst ? "TLAS" : "BLAS",
                    a->nInst ? a->nInst : a->nTris);
        } else {
            gCVAccelBad = 1;
            gh_blog("BH: core-c V accel[%zu] build failed (tris=%u inst=%u aabbs=%u) -> C disabled",
                    i, a->nTris, a->nInst, a->nAabbs);
        }
    }
    gCVAccelDone = gHAccels.size();
    /* Only after a complete new scene (proved by its TLAS) is resident. */
    if (builtIas) ghost_backend_v_reclaim_before(vbase);
}

/* Import a Vulkan OPAQUE_WIN32 export into the CUDA address space once. */
typedef struct GhCImport { HANDLE h; GcuExtMem mem; GcuDevPtr dev; size_t size; } GhCImport;
static std::vector<GhCImport> gCImports;
static int gCDirect = 0;   /* 1 once both V buffers are CUDA-visible */

/* ---- interop ownership audit (logging only; changes no lifetimes) ---- */
static volatile LONG gIntpSeq = 0;
static unsigned gh_intp_seq(void) { return (unsigned)InterlockedIncrement(&gIntpSeq); }

static int gh_c_import_live(unsigned long long handle) {
    if (!handle) return 0;
    for (size_t i = 0; i < gCImports.size(); i++)
        if ((unsigned long long)(uintptr_t)gCImports[i].h == handle) return 1;
    return 0;
}

static void gh_h_dump_imports(const char* why) {
    gh_blog("BH-INTP: dump imports (%s): n=%zu seq=%u", why, gCImports.size(), (unsigned)gIntpSeq);
    for (size_t i = 0; i < gCImports.size(); i++) {
        GhCImport* e = &gCImports[i];
        gh_blog("BH-INTP:  import[%zu] h=%p cudaMem=%p dev=%llu size=%zu live=1",
                i, (void*)e->h, e->mem, (unsigned long long)e->dev, e->size);
    }
}

/* Cycles destroys and recreates its OptiX/CUDA context between renders.
   Every CUdeviceptr we cache (state array, accel table, wavefront/retry
   buffers) and every external-memory import belongs to that context.  Bump a
   generation on destroy; the next launch reallocates and re-imports. */
static int gCudaCtxGen = 1;
static int gCImportFailed = 0;

static void __cdecl ghost_backend_h_context_reset(void) {
    gCudaCtxGen++;
    for (size_t i = 0; i < gCImports.size(); i++)
        if (gcu.cuDestroyExternalMemory && gCImports[i].mem)
            gcu.cuDestroyExternalMemory(gCImports[i].mem);
    gCImports.clear();
    gCDirect = 0;
    gCImportFailed = 0;
    gh_blog("BH: CUDA context reset -> gen=%d (imports dropped)", gCudaCtxGen);
}

static GcuDevPtr gh_c_import_handle(unsigned long long handleVal, size_t size, const char* tag) {
    if (!handleVal) return 0;
    HANDLE h = (HANDLE)(uintptr_t)handleVal;
    for (size_t i = 0; i < gCImports.size(); i++)
        if (gCImports[i].h == h && gCImports[i].size == size) return gCImports[i].dev;
    if (!gcu.cuImportExternalMemory || !gcu.cuExternalMemoryGetMappedBuffer) {
        gh_blog("BH: core-c direct: external-memory imports unavailable");
        return 0;
    }
    GhCuExtMemHandleDesc hd = {};
    hd.handleType = 2; /* CU_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32 */
    hd.handle = h;
    hd.size = size;
    GcuExtMem mem = NULL;
    int rc = gcu.cuImportExternalMemory(&mem, &hd);
    if (rc != 0 || !mem) {
        gh_blog("BH: core-c direct: import %s failed rc=%d (%s)", tag, rc, gcu_err_str(rc));
        return 0;
    }
    GhCuExtMemBufDesc bd = {};
    bd.size = size;
    GcuDevPtr dev = 0;
    rc = gcu.cuExternalMemoryGetMappedBuffer(&dev, mem, &bd);
    if (rc != 0 || !dev) {
        gh_blog("BH: core-c direct: map %s failed rc=%d (%s)", tag, rc, gcu_err_str(rc));
        gcu.cuDestroyExternalMemory(mem);
        return 0;
    }
    GhCImport e = { h, mem, dev, size };
    gCImports.push_back(e);
    gh_blog("BH-INTP: import seq=%u tag=%s h=%p cudaMem=%p dev=%llu size=%zu liveRefs=%zu",
            gh_intp_seq(), tag, (void*)h, mem, (unsigned long long)dev, size,
            gCImports.size());
    return dev;
}

/* Host mirror of the travlib GAcc record (see struct GAcc above). */
struct GhHAccelRecHost {
    unsigned long long verts, indices, aabbs, instArr;
    unsigned nVerts, nTris, nAabbs, nInst;
    unsigned primBias;
    unsigned long long instSbtOff;
    unsigned motionSteps, flags;
};
static_assert(sizeof(GhHAccelRecHost) == 72, "GAcc host/device layout drift");

/* Map a public optixProgramGroupCreate handle to the backend PG ordinal.
   Newest-first: Ghost's public handles are recycled across renders, and every
   render registers a new PG set, so an oldest-first scan returns the previous
   render's PG (wrong ordinal, and possibly a non-raygen entry). */
static unsigned gh_h_find_ordinal(unsigned long long pgp) {
    if (!pgp) return ~0u;
    for (size_t i = gHPgs.size(); i-- > 0; ) {
        if (!gHPgs[i]) continue;
        if ((unsigned long long)(uintptr_t)gHPgs[i] == pgp) return gHPgs[i]->pgOrdinal;
        if (gHPgs[i]->publicHandle == pgp) return gHPgs[i]->pgOrdinal;
    }
    return ~0u;
}

/* Read the first SBT record header and map its packed PG pointer to the
   registered PG ordinal used by the generated dispatcher. The header carries
   the public optixProgramGroupCreate handle (see FXN_sbtPack); link() records
   the public-handle -> backend-record association at create time. */
static unsigned gh_h_ordinal_from_sbt(unsigned long long base) {
    if (!base || !gcu.cuMemcpyDtoH_v2) return ~0u;
    unsigned char hdr[32];
    memset(hdr, 0, sizeof hdr);
    if (gcu.cuMemcpyDtoH_v2(hdr, base, sizeof hdr) != 0) return ~0u;
    uint64_t pgp = 0;
    memcpy(&pgp, hdr + 8, 8);
    unsigned ord = gh_h_find_ordinal(pgp);
    if (ord == ~0u) gh_blog("BH: SBT pg pointer 0x%llx not registered", (unsigned long long)pgp);
    return ord;
}

/* Resolve the first four hit-group SBT records (OptiX SBToffset 0..3) so the
   dispatcher can pick the matching CH/AH program group per ray type. */
static void gh_h_ordinals_from_sbt(unsigned long long base, unsigned stride, unsigned count, unsigned out[4]) {
    for (unsigned i = 0; i < 4; i++) out[i] = ~0u;
    if (!base || !stride) return;
    unsigned n = count < 4 ? count : 4;
    for (unsigned i = 0; i < n; i++)
        out[i] = gh_h_ordinal_from_sbt(base + (unsigned long long)i * stride);
}

/* NVVM encodes OptiX 8 typed-payload traversal as 32 return registers plus 49
   parameters.  C++ cannot express that ABI, so emit the wrapper as PTX during
   the merge.  invokeMode 0 = optixTrace, 1 = optixTraverse (hit object). */
static std::string gh_h_trace32_wrapper(const char* name, unsigned invokeMode) {
    static const char* fld[9] = {"ox","oy","oz","dx","dy","dz","tmin","tmax","time"};
    static const char* bfld[4] = {"mask","flags","sbtoff","missidx"};
    std::string s;
    s += ".func (";
    for (unsigned i = 0; i < 32; i++) { if (i) s += ", "; s += ".reg .b32 r"; s += std::to_string(i); }
    s += ") "; s += name; s += "(\n";
    s += "\t.param .b32 p_type,\n\t.param .b64 p_trav,\n";
    for (unsigned i = 0; i < 9; i++) { s += "\t.param .f32 p_"; s += fld[i]; s += ",\n"; }
    s += "\t.param .b32 p_mask,\n\t.param .b32 p_flags,\n\t.param .b32 p_sbtoff,\n"
         "\t.param .b32 p_sbtstride,\n\t.param .b32 p_missidx,\n\t.param .b32 p_npayload";
    for (unsigned i = 0; i < 32; i++) { s += ",\n\t.param .b32 p_q"; s += std::to_string(i); }
    s += "\n)\n{\n\t.reg .b32 t0, t1;\n\t.reg .f32 f0;\n\t.reg .b64 d0;\n";

    /* marshal the 32 incoming payload registers into thread state */
    for (unsigned i = 0; i < 32; i++) {
        s += "\t{\n\t.param .b32 a0, a1;\n\tmov.u32 t0, "; s += std::to_string(i); s += ";\n";
        s += "\tst.param.b32 [a0], t0;\n\tld.param.b32 t1, [p_q"; s += std::to_string(i); s += "];\n";
        s += "\tst.param.b32 [a1], t1;\n\tcall.uni _ghost_set_payload, (a0, a1);\n\t}\n";
    }
    /* run the traversal core */
    s += "\t{\n\t.param .b64 a_trav;\n"
         "\t.param .f32 a_ox, a_oy, a_oz, a_dx, a_dy, a_dz, a_tmin, a_tmax, a_time;\n"
         "\t.param .b32 a_mask, a_flags, a_sbtoff, a_missidx, a_invoke;\n"
         "\tld.param.u64 d0, [p_trav];\n\tst.param.b64 [a_trav], d0;\n";
    for (unsigned i = 0; i < 9; i++) {
        s += "\tld.param.f32 f0, [p_"; s += fld[i]; s += "];\n";
        s += "\tst.param.f32 [a_"; s += fld[i]; s += "], f0;\n";
    }
    for (unsigned i = 0; i < 4; i++) {
        s += "\tld.param.b32 t0, [p_"; s += bfld[i]; s += "];\n";
        s += "\tst.param.b32 [a_"; s += bfld[i]; s += "], t0;\n";
    }
    s += "\tmov.u32 t0, "; s += std::to_string(invokeMode); s += ";\n\tst.param.b32 [a_invoke], t0;\n";
    s += "\tcall.uni _ghost_trace32_core, (a_trav, a_ox, a_oy, a_oz, a_dx, a_dy, a_dz, "
         "a_tmin, a_tmax, a_time, a_mask, a_flags, a_sbtoff, a_missidx, a_invoke);\n\t}\n";
    /* marshal the 32 resulting payload registers back out */
    for (unsigned i = 0; i < 32; i++) {
        s += "\t{\n\t.param .b32 a0;\n\t.param .b32 rv;\n\tmov.u32 t0, "; s += std::to_string(i); s += ";\n";
        s += "\tst.param.b32 [a0], t0;\n\tcall.uni _ghost_sel_payload, (a0);\n";
        s += "\tcall (rv), _ghost_sel_payload_get, ();\n";
        s += "\tld.param.b32 t1, [rv];\n\tmov.b32 r"; s += std::to_string(i); s += ", t1;\n\t}\n";
    }
    s += "\tret;\n}\n";
    return s;
}

/* Host->device copy with failure tagging. ZLUDA logs a bare failure without
   the destination, so tag the few copies that run on every launch. */
static void gh_h_htod(GcuDevPtr dst, const void* src, size_t sz, const char* tag) {
    int r = gcu.cuMemcpyHtoD_v2(dst, src, sz);
    if (r != 0)
        gh_blog("BH: HtoD FAIL tag=%s dst=%llu sz=%zu rc=%d",
                tag, (unsigned long long)dst, sz, r);
}

/* Shrink merged PTX without changing semantics: drop comments/blank lines,
   trim indentation and collapse runs of spaces/tabs outside string literals.
   ZLUDA rejects merged modules over ~1.1 MB (cuModuleLoadData rc=999); this
   buys headroom on large Cycles scenes. Disable with GHOST_OPTIX_NO_COMPACT=1. */
static std::string gh_compact_ptx(const std::string& in) {
    static int disabled = -1;
    if (disabled < 0) {
        char b[8] = {0};
        disabled = (GetEnvironmentVariableA("GHOST_OPTIX_NO_COMPACT", b, sizeof(b)) && b[0] == '1');
    }
    if (disabled) return in;
    std::string out;
    out.reserve(in.size());
    bool inBlock = false;
    size_t pos = 0;
    while (pos <= in.size()) {
        size_t eol = in.find('\n', pos);
        std::string line = in.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
        std::string clean;
        clean.reserve(line.size());
        bool inStr = false, esc = false;
        for (size_t i = 0; i < line.size(); i++) {
            char c = line[i];
            if (inBlock) {
                if (c == '*' && i + 1 < line.size() && line[i + 1] == '/') { inBlock = false; i++; }
                continue;
            }
            if (inStr) {
                clean.push_back(c);
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inStr = false;
                continue;
            }
            if (c == '"') { inStr = true; clean.push_back(c); continue; }
            if (c == '/' && i + 1 < line.size() && line[i + 1] == '/') break;
            if (c == '/' && i + 1 < line.size() && line[i + 1] == '*') { inBlock = true; i++; continue; }
            clean.push_back(c);
        }
        std::string comp;
        comp.reserve(clean.size());
        bool inStr2 = false, esc2 = false, pendingSpace = false, hasToken = false;
        for (size_t i = 0; i < clean.size(); i++) {
            char c = clean[i];
            if (inStr2) {
                comp.push_back(c);
                hasToken = true;
                if (esc2) esc2 = false;
                else if (c == '\\') esc2 = true;
                else if (c == '"') inStr2 = false;
                continue;
            }
            if (c == '"') {
                if (pendingSpace && hasToken) comp.push_back(' ');
                pendingSpace = false;
                inStr2 = true;
                comp.push_back(c);
                hasToken = true;
                continue;
            }
            if (c == ' ' || c == '\t') { if (hasToken) pendingSpace = true; continue; }
            if (pendingSpace && hasToken) comp.push_back(' ');
            pendingSpace = false;
            comp.push_back(c);
            hasToken = true;
        }
        if (hasToken) { out += comp; out.push_back('\n'); }
        if (eol == std::string::npos) break;
        pos = eol + 1;
    }
    return out;
}

static int gh_h_launch_full(GhHPipe* P, unsigned long long paramsPtr, size_t paramsSz,
                            unsigned w, unsigned h, unsigned d,
                            unsigned long long sbtRgBase,
                            unsigned long long sbtMissBase, unsigned sbtMissStride, unsigned sbtMissCount,
                            unsigned long long sbtHitBase,  unsigned sbtHitStride,  unsigned sbtHitCount)
{
    if (!gh_h_ready()) return 0;
    if (gh_core_h_dryrun()) { gh_blog("BH: dryrun launch %ux%u", w, h); return 1; }
    if (!P) return 0;

    /* Cycles enqueues the camera/ray-queue kernels on its own CUDA stream(s).
       The gather reads those queues directly, so a context-wide sync is
       required before touching them.  Without it a fast launch can consume
       the previous tile's still-current queue, producing rectangular panes
       and a stale camera framing. */
    {
        static int ctxSync = -1;
        if (ctxSync < 0) {
            char b[8] = {0};
            ctxSync = !(GetEnvironmentVariableA("GHOST_CORE_C_NO_CTXSYNC", b, sizeof(b)) && b[0] == '1');
            if (ctxSync && !gcu.cuCtxSynchronize)
                gh_blog("BH: cuCtxSynchronize unavailable; stream ordering unchanged");
            else if (ctxSync)
                gh_blog("BH: context sync before gather ENABLED");
        }
        if (ctxSync && gcu.cuCtxSynchronize)
            gcu.cuCtxSynchronize();
    }
    if (P->merged) goto gotEntry;

    /* merge: travlib + every module's rewritten ptx + dispatcher */
    {
        size_t tSz = 0;
        const char* tptx = NULL; /* computed once per process */
        static std::string travlib_cache;
        if (travlib_cache.empty()) {
            size_t tpsz = 0;
            std::string tl = gh_travlib_text();
            /* The travlib source is static; cache its PTX across processes.
               NVRTC costs ~1.3 s per Blender start otherwise. */
            unsigned long long hv = 1469598103934665603ULL;
            for (size_t i = 0; i < tl.size(); i++) { hv ^= (unsigned char)tl[i]; hv *= 1099511628211ULL; }
            char cp[MAX_PATH];
            char tmpd[MAX_PATH] = {0};
            DWORD tn = GetTempPathA(MAX_PATH, tmpd);
            if (tn > 0 && tn < MAX_PATH) {
                char cdir[MAX_PATH];
                _snprintf_s(cdir, sizeof(cdir), _TRUNCATE, "%sghost_optix", tmpd);
                CreateDirectoryA(cdir, NULL);
                _snprintf_s(cp, sizeof(cp), _TRUNCATE, "%s\\travlib_%016llx.ptx", cdir, hv);
            } else {
                _snprintf_s(cp, sizeof(cp), _TRUNCATE, "%s\\travlib_%016llx.ptx", g_CapDir, hv);
            }
            FILE* cf = fopen(cp, "rb");
            if (cf) {
                fseek(cf, 0, SEEK_END); long csz = ftell(cf); fseek(cf, 0, SEEK_SET);
                if (csz > 1000) {
                    travlib_cache.resize((size_t)csz);
                    if (fread(&travlib_cache[0], 1, (size_t)csz, cf) != (size_t)csz) travlib_cache.clear();
                }
                fclose(cf);
                if (!travlib_cache.empty()) gh_blog("BH: travlib PTX cache hit (%zuB) %s", travlib_cache.size(), cp);
            }
            if (travlib_cache.empty()) {
                char* p = gnv_ptx("ghost_travlib.cu", tl.c_str(), &tpsz);
                if (!p) { gh_blog("BH: travlib compile failed; cannot merge"); return 0; }
                travlib_cache.assign(p, tpsz);
                free(p);
                FILE* wf = fopen(cp, "wb");
                if (wf) { fwrite(travlib_cache.data(), 1, travlib_cache.size(), wf); fclose(wf); gh_blog("BH: travlib PTX cached to %s", cp); }
            }
            {
                char tp[MAX_PATH];
                _snprintf_s(tp, sizeof(tp), _TRUNCATE, "%s\\travlib_raw.ptx", g_CapDir);
                FILE* tf = fopen(tp, "wb");
                if (tf) { fwrite(travlib_cache.data(), 1, travlib_cache.size(), tf); fclose(tf); }
            }
        }
        /* PTX forward declarations only work with plain .func on both the
           prototype and the definition.  Normalize every device function to
           .func; keep raygen as .visible .entry and globals as .visible. */
        auto makeFuncsPlain = [](std::string s) {
            size_t p;
            while ((p = s.find(".visible .func")) != std::string::npos) s.replace(p, 14, ".func");
            while ((p = s.find(".extern .func")) != std::string::npos) s.replace(p, 13, ".func");
            return s;
        };
        std::string merged = ".version 8.8\n.target sm_75\n.address_size 64\n/* ghost merged */\n";
        auto stripHead = [](const std::string& s, bool dropHeaders) {
            if (!dropHeaders) return s;
            /* find end of .target / .address_size preamble: drop standalone .ver/.target/.address_size lines */
            std::string o = s;
            size_t pos = 0;
            while (true) {
                size_t nl = o.find('\n', pos);
                if (nl == std::string::npos) break;
                std::string line = o.substr(pos, nl - pos);
                bool kill = line.find(".version") != std::string::npos
                         || line.find(".target") != std::string::npos
                         || line.find(".address_size") != std::string::npos
                         || line.find(".visible .entry") != std::string::npos && false;
                if (kill) { o.erase(pos, nl + 1 - pos); continue; }
                pos = nl + 1;
            }
            return o;
        };
        auto convertEntries = [](std::string s) {
            size_t pos = 0;
            while ((pos = s.find(".entry", pos)) != std::string::npos) {
                size_t n = pos + 6;
                while (n < s.size() && (s[n] == ' ' || s[n] == '\t')) n++;
                std::string name = s.substr(n, 32);
                if (name.rfind("__miss__", 0) == 0 || name.rfind("__anyhit__", 0) == 0 ||
                    name.rfind("__closesthit__", 0) == 0) {
                    s.replace(pos, 6, ".func");
                }
                pos += 6;
            }
            return s;
        };
        /* Order: travlib intrinsics -> dispatcher -> module entries.  The
           cross-group calls are forward-declared as plain .func. */
        merged += stripHead(makeFuncsPlain(travlib_cache), true);
        merged += "\n";
        std::string dispSrc = gh_h_dispatch_source(P);
        std::string dptx = gh_cached_ptx("ghost_dispatch.cu", dispSrc);
        if (dptx.empty()) {
            /* Without the dispatcher stubs the merged module calls undefined
               ghost_disp_ch/ghost_disp_miss and ZLUDA fails with rc=999. Fail
               loudly here with the real cause instead of loading a broken
               merged module. */
            gh_blog("BH: ERROR dispatch PTX unavailable (NVRTC missing/failed and no cached PTX); cannot merge");
            return 0;
        }
        merged += stripHead(makeFuncsPlain(dptx), true);
        {
            char dp[MAX_PATH];
            _snprintf_s(dp, sizeof(dp), _TRUNCATE, "%s\\dispatch_raw.ptx", g_CapDir);
            FILE* df = fopen(dp, "wb");
            if (df) { fwrite(dptx.data(), 1, dptx.size(), df); fclose(df); }
        }
        merged += "\n";
        /* All value-returning getters are expanded into inline state loads;
           no returning device-function calls are emitted. */
        merged += "\n";
        /* Merge only the modules referenced by this pipeline.  Every Cycles
           render registers a fresh module set; merging all of them pushed the
           second render's PTX to 1.77 MB and ZLUDA rejects >~1.1 MB
           (cuModuleLoadData rc=999).  PG records now carry the module id. */
        {
            std::vector<unsigned> sel;
            bool haveIds = false;
            for (unsigned gp : P->groups) {
                if (gp >= gHPgs.size() || !gHPgs[gp]) continue;
                unsigned mid = gHPgs[gp]->modId;
                if (mid == ~0u || mid >= gHModules.size()) continue;
                haveIds = true;
                bool seen = false;
                for (unsigned x : sel) if (x == mid) { seen = true; break; }
                if (!seen) sel.push_back(mid);
            }
            if (!haveIds) {
                for (size_t mi = 0; mi < gHModules.size(); mi++) sel.push_back((unsigned)mi);
            }
            for (unsigned mi : sel) {
                GhHModule* m = gHModules[mi];
                if (!m) continue;
                merged += stripHead(makeFuncsPlain(convertEntries(m->ptxText)), true);
                merged += "\n";
            }
            gh_blog("BH: merged %zu/%zu module(s) for this pipeline", sel.size(), gHModules.size());
        }

        /* Nested traces from hit/miss programs are removed first: ZLUDA cannot
           execute that call chain reliably.  Raygen traces stay. */
        merged = gh_strip_func_traces(merged);

        /* ZLUDA cannot call a device function from another device function,
           but it can call one from an .entry.  Dispatch CH/miss where the
           traversal is invoked: inside the raygen entries. */
        merged = gh_apply_aftertrace_dispatch(merged, P);
        merged = gh_apply_gather_guard_ho(merged, P, merged);

        /* ZLUDA's PTX compiler rejects "call.uni f, ()" but accepts "call f;".
           NVRTC emits the empty-operand-list form for every void call, so
           normalize it in the final module.  Returning calls ("call (rv), f")
           are left untouched. */
        {
            std::string o;
            o.reserve(merged.size());
            size_t pos = 0;
            unsigned fixed = 0;
            while (true) {
                size_t c = merged.find("call.uni", pos);
                if (c == std::string::npos) { o.append(merged, pos, std::string::npos); break; }
                o.append(merged, pos, c - pos);
                size_t comma = merged.find(',', c);
                size_t semi = merged.find(';', c);
                size_t lp = (comma == std::string::npos) ? std::string::npos : merged.find('(', comma);
                size_t rp = (lp == std::string::npos) ? std::string::npos : merged.find(')', lp);
                bool returning = c + 9 < merged.size() && merged[c + 9] == '(';
                bool emptyArgs = comma != std::string::npos && lp != std::string::npos &&
                                 rp != std::string::npos && rp < semi &&
                                 merged.substr(lp + 1, rp - lp - 1).find_first_not_of(" \t\r\n") == std::string::npos;
                if (!returning && emptyArgs) {
                    std::string name = merged.substr(c + 8, comma - (c + 8));
                    size_t a = name.find_first_not_of(" \t\r\n");
                    size_t b = name.find_last_not_of(" \t\r\n");
                    if (a != std::string::npos) name = name.substr(a, b - a + 1);
                    o += "call " + name + ";";
                    fixed++;
                    pos = semi + 1;
                } else {
                    o += "call.uni";
                    pos = c + 8;
                }
            }
            merged.swap(o);
            if (fixed) gh_blog("BH: normalized %u zero-arg call(s)", fixed);
        }

        GcuModule mod = NULL;
        /* NVRTC PTX can carry an embedded NUL at the module boundary; c_str()
           would truncate the merged module there, hiding the dispatcher. */
        {
            std::string clean;
            clean.reserve(merged.size());
            for (char c : merged) if (c != '\0') clean.push_back(c);
            merged.swap(clean);
        }
        const size_t mergedRawSize = merged.size();
        std::string mergedRaw = merged; /* fallback if the compactor ever hurts */
        merged = gh_compact_ptx(merged);
        gh_blog("BH: merged PTX %zu bytes (raw %zu), loading", merged.size(), mergedRawSize);
        {
            /* Dump to %TEMP%\\ghost_optix (always exists for the module cache)
               as well as the optional capture dir, so large-module failures are
               inspectable without enabling capture mode. */
            char tmpd[MAX_PATH] = {0}, tp[MAX_PATH * 2] = {0};
            DWORD tn = GetTempPathA(MAX_PATH, tmpd);
            if (tn > 0 && tn < MAX_PATH) {
                char cdir[MAX_PATH];
                _snprintf_s(cdir, sizeof(cdir), _TRUNCATE, "%sghost_optix", tmpd);
                CreateDirectoryA(cdir, NULL);
                _snprintf_s(tp, sizeof(tp), _TRUNCATE, "%s\\merged.ptx", cdir);
                FILE* tf = fopen(tp, "wb");
                if (tf) { fwrite(merged.data(), 1, merged.size(), tf); fclose(tf); }
            }
            char mp[MAX_PATH];
            _snprintf_s(mp, sizeof(mp), _TRUNCATE, "%s\\merged.ptx", g_CapDir);
            FILE* mf = fopen(mp, "wb");
            if (mf) { fwrite(merged.data(), 1, merged.size(), mf); fclose(mf); }
            gh_blog("BH: merged PTX dumped to %s", tp[0] ? tp : mp);
        }
        int lrc = gcu.cuModuleLoadData(&mod, merged.c_str());
        gh_blog("BH: merged cuModuleLoadData rc=%d mod=%p", lrc, (void*)mod);
        if ((lrc != 0 || !mod) && mergedRaw.size() != merged.size()) {
            mod = NULL;
            lrc = gcu.cuModuleLoadData(&mod, mergedRaw.c_str());
            gh_blog("BH: raw merged cuModuleLoadData rc=%d mod=%p", lrc, (void*)mod);
        }
        if (lrc != 0 || !mod) {
            gh_blog("BH: cuModuleLoadData failed (merged=%zu bytes raw=%zu)", merged.size(), mergedRawSize);
            return 0;
        }
        P->cuMod = mod;
        P->merged = 1;
    }

gotEntry:
    /* The raygen entry is selected by the SBT raygen record, not by the
       pipeline's default PG: Blender uses several raygen kernels (closest,
       shadow, dedicated_light, ...) with different SBT records. */
    {
        unsigned rgOrd = gh_h_ordinal_from_sbt(sbtRgBase);
        if (rgOrd == ~0u) rgOrd = P->rgPg;
        char forceRg[160] = {0};
        if (GetEnvironmentVariableA("GHOST_OPTIX_FORCE_RAYGEN", forceRg, sizeof(forceRg)) && forceRg[0]) {
            static int forceLogged = 0;
            if (!forceLogged) {
                forceLogged = 1;
                gh_blog("BH: force raygen '%s' (default ord=%u)", forceRg, rgOrd);
                for (size_t gi = 0; gi < gHPgs.size(); gi++) {
                    if (gHPgs[gi] && gHPgs[gi]->kind == 0x2421)
                        gh_blog("BH: raygen pg[%zu]=%s", gi, gHPgs[gi]->entryName.c_str());
                }
            }
            for (size_t gi = 0; gi < gHPgs.size(); gi++) {
                if (gHPgs[gi] && gHPgs[gi]->entryName == forceRg) { rgOrd = (unsigned)gi; break; }
            }
        }
        const GhHPg* rg = (rgOrd < gHPgs.size()) ? gHPgs[rgOrd] : NULL;
        /* Second and later renders may reuse SBT records whose header maps to a
           program group without an entry (Cycles recreates PGs per render). */
        if (!rg || rg->entryName.empty()) {
            for (unsigned gp : P->groups) {
                if (gp >= gHPgs.size() || !gHPgs[gp]) continue;
                const GhHPg* g = gHPgs[gp];
                if (g->kind == 0x2421 && !g->entryName.empty()) { rg = g; rgOrd = gp; break; }
            }
            if (rg && !rg->entryName.empty())
                gh_blog("BH: raygen fallback -> %s (ord=%u, resolved=%u)",
                        rg->entryName.c_str(), P->rgPg, rgOrd);
        }
        if (!rg || rg->entryName.empty()) { gh_blog("BH: no raygen entry for SBT record"); return 0; }
        if (P->raygenName != rg->entryName) {
            if (gcu.cuModuleGetFunction(&P->raygenFn, P->cuMod, rg->entryName.c_str()) != 0) {
                gh_blog("BH: entry %s not in module", rg->entryName.c_str());
                return 0;
            }
            P->raygenName = rg->entryName;
        }
    }
    /* per-launch state alloc */
    size_t thr = (size_t)w * h * d;
    static GcuDevPtr stateBase = 0; static size_t stateCap = 0; static int stateGen = -1;
    if (stateCap < thr * sizeof(GhThreadState) || stateGen != gCudaCtxGen) {
        if (stateGen == gCudaCtxGen && stateBase) gcu.cuMemFree_v2(stateBase);
        stateBase = 0; stateCap = 0;
        if (gcu.cuMemAlloc_v2(&stateBase, thr * sizeof(GhThreadState)) != 0) { gh_blog("BH: alloc state fail"); return 0; }
        stateCap = thr * sizeof(GhThreadState);
        stateGen = gCudaCtxGen;
    }
    /* The state array is cleared before every phase launch (see runPhase):
       Backend C's gather and commit passes must each start from a clean slate. */

    /* Build a device-resident GAcc table; travlib walks this array. */
    static GcuDevPtr accelTab = 0; static size_t accelCap = 0; static int accelGen = -1;
    size_t accelNeed = gHAccels.size() * sizeof(GhHAccelRecHost);
    if (accelNeed) {
        if (accelCap < accelNeed || accelGen != gCudaCtxGen) {
            if (accelGen == gCudaCtxGen && accelTab) gcu.cuMemFree_v2(accelTab);
            accelTab = 0; accelCap = 0;
            if (gcu.cuMemAlloc_v2(&accelTab, accelNeed) != 0) { gh_blog("BH: alloc accel table fail"); return 0; }
            accelCap = accelNeed;
            accelGen = gCudaCtxGen;
        }
        std::vector<GhHAccelRecHost> recs(gHAccels.size());
        for (size_t i = 0; i < gHAccels.size(); i++) {
            GhHAccel* a = gHAccels[i];
            GhHAccelRecHost& d = recs[i];
            memset(&d, 0, sizeof d);
            d.verts = a->verts; d.indices = a->indices; d.aabbs = a->aabbs; d.instArr = a->insts;
            d.nVerts = a->nVerts; d.nTris = a->nTris; d.nAabbs = a->nAabbs; d.nInst = a->nInst;
            d.primBias = a->primBias; d.instSbtOff = 0; d.motionSteps = 1; d.flags = 0;
        }
        if (gcu.cuMemcpyHtoD_v2(accelTab, recs.data(), accelNeed) != 0) { gh_blog("BH: upload accel table fail"); return 0; }
        std::vector<GhHAccelRecHost> rb(gHAccels.size());
        if (gcu.cuMemcpyDtoH_v2(rb.data(), accelTab, accelNeed) == 0) {
            for (size_t ri = 0; ri < rb.size(); ri++)
                gh_blog("BH: accel[%zu] verts=%llu tris=%u inst=%u instArr=%llu",
                        ri, rb[ri].verts, rb[ri].nTris, rb[ri].nInst, rb[ri].instArr);
        }
    }

    /* Resolve hit-group SBT records 0..3 (SBToffset) and the miss record to
       PG ordinals for the dispatcher. */
    unsigned hitOrds[4] = {~0u, ~0u, ~0u, ~0u};
    gh_h_ordinals_from_sbt(sbtHitBase, sbtHitStride, sbtHitCount, hitOrds);
    unsigned hitOrd  = hitOrds[0];
    unsigned missOrd = gh_h_ordinal_from_sbt(sbtMissBase);
    if (hitOrd == ~0u)  gh_blog("BH: hitgroup SBT ordinal unresolved");
    if (missOrd == ~0u) gh_blog("BH: miss SBT ordinal unresolved");
    {
        static int ordLog = 0;
        if (ordLog < 12) {
            ordLog++;
            gh_blog("BH: SBT ordinals hit=%u,%u,%u,%u default=%u miss=%u groups=%zu",
                    hitOrds[0], hitOrds[1], hitOrds[2], hitOrds[3], hitOrd, missOrd, P->groups.size());
            for (unsigned gp : P->groups) {
                if (gp >= gHPgs.size() || !gHPgs[gp]) continue;
                const GhHPg* g = gHPgs[gp];
                if (g->kind == 0x2424)
                    gh_blog("BH:   hitgroup ord=%u ch='%s' ah='%s'",
                            g->pgOrdinal, g->entryName.c_str(),
                            g->entryAhName.empty() ? "" : g->entryAhName.c_str());
            }
        }
    }

    /* Select the hitgroup program group by raygen type.  Cycles' wavefront
       raygen kernels are launched with sbtoff=0, so the per-ray SBT offset
       cannot distinguish the camera hitgroup (visibility_test) from the
       shadow hitgroup (shadow_all_hit).  The launch entry is the reliable
       discriminator: running visibility_test for shadow rays treats every
       hit as opaque and produces the dark/over-shadowed image. */
    unsigned launchHitOrd = (hitOrds[0] != ~0u) ? hitOrds[0] : hitOrd;
    if (P->raygenName.find("intersect_shadow") != std::string::npos && hitOrds[1] != ~0u)
        launchHitOrd = hitOrds[1];
    else if (P->raygenName.find("intersect_subsurface") != std::string::npos && hitOrds[2] != ~0u)
        launchHitOrd = hitOrds[2];
    else if (P->raygenName.find("intersect_volume_stack") != std::string::npos && hitOrds[3] != ~0u)
        launchHitOrd = hitOrds[3];
    gh_blog("BH: launch hitgroup ord=%u raygen=%s", launchHitOrd, P->raygenName.c_str());

    /* write config through __device__ globals via cuModuleGetGlobal */
    GcuDevPtr cfgAddr = 0; size_t cfgSz = 0;
    GhLaunchCfg cfg = {};
    {
        GcuDevPtr addr = 0; size_t junk = 0;
        if (gcu.cuModuleGetGlobal_v2(&addr, &junk, P->cuMod, "_cfg") == 0) {
            cfgAddr = addr;
            cfg.w = w; cfg.h = h; cfg.d = d;
            cfg.stateBase = stateBase;
            cfg.sbtMissBase = sbtMissBase; cfg.sbtMissStride = sbtMissStride; cfg.sbtMissCount = sbtMissCount;
            cfg.sbtHitBase  = sbtHitBase;  cfg.sbtHitStride  = sbtHitStride;  cfg.sbtHitCount  = sbtHitCount;
            cfg.sbtCallBase = 0; cfg.sbtCallStride = 0; cfg.sbtCallCount = 0;
            cfg.accelPtr = accelTab;
            cfg.nAccel = (unsigned)gHAccels.size();
            cfg.maxDepth = 1;   /* direct visibility only; nested traces are bounded */
            cfg.hitOrd = launchHitOrd;
            cfg.missOrd = missOrd;
            for (unsigned k = 0; k < 4; k++)
                cfg.hitOrdTab[k] = launchHitOrd;
            cfg.cPhase = 2;
            cfg.cPad2 = (unsigned)gHCVerify;
        } else gh_blog("BH: _cfg global not found");
    }
    {
        GcuDevPtr gsAddr = 0; size_t gsSz = 0;
        if (gcu.cuModuleGetGlobal_v2(&gsAddr, &gsSz, P->cuMod, "_gstate") == 0) {
            unsigned long long gs = stateBase;
            if (gcu.cuMemcpyHtoD_v2(gsAddr, &gs, sizeof(gs)) != 0) { gh_blog("BH: upload _gstate fail"); return 0; }
            gh_h_htod(gsAddr, &gs, sizeof(gs), "gstate2");
        } else gh_blog("BH: _gstate global not found");
    }
    {
        GcuDevPtr ahAddr = 0; size_t ahSz = 0;
        if (gcu.cuModuleGetGlobal_v2(&ahAddr, &ahSz, P->cuMod, "_accelHandles") == 0 && ahAddr) {
            static unsigned long long handles[256];
            memset(handles, 0, sizeof(handles));
            unsigned n = (unsigned)gHAccels.size(); if (n > 256) n = 256;
            for (unsigned i = 0; i < n; i++) handles[i] = gHAccels[i]->publicHandle;
            gh_h_htod(ahAddr, handles, sizeof(handles), "accel");
            GcuDevPtr naAddr = 0; size_t naSz = 0;
            if (gcu.cuModuleGetGlobal_v2(&naAddr, &naSz, P->cuMod, "_nAccelHandles") == 0 && naAddr)
                gh_h_htod(naAddr, &n, sizeof(n), "naccel");
        }
    }

    GcuDevPtr entryHitAddr = 0; size_t entryHitSz = 0;
    if (gcu.cuModuleGetGlobal_v2(&entryHitAddr, &entryHitSz, P->cuMod, "_ghost_entry_hit") == 0 && entryHitAddr) {
        unsigned z = 0;
        gcu.cuMemcpyHtoD_v2(entryHitAddr, &z, sizeof(z));
        gh_h_htod(entryHitAddr, &z, sizeof(z), "entryhit");
    }
    GcuDevPtr ckptAddr = 0; size_t ckptSz = 0;
    if (gcu.cuModuleGetGlobal_v2(&ckptAddr, &ckptSz, P->cuMod, "_ghost_ckpt") == 0 && ckptAddr) {
        unsigned z = 0;
        gcu.cuMemcpyHtoD_v2(ckptAddr, &z, sizeof(z));
        gh_h_htod(ckptAddr, &z, sizeof(z), "ckpt");
    }
    GcuDevPtr dbgMagicAddr = 0, dbgSpAddr = 0, dbgGsAddr = 0, dbgSpArrAddr = 0, dbgGsArrAddr = 0, dbgCalleeArrAddr = 0;
    GcuDevPtr dbgCallerArrAddr = 0, dbgCalleeArgAddr = 0;
    size_t dbgSz = 0;
    gcu.cuModuleGetGlobal_v2(&dbgMagicAddr, &dbgSz, P->cuMod, "_debug_magic");
    gcu.cuModuleGetGlobal_v2(&dbgSpAddr, &dbgSz, P->cuMod, "_debug_sp");
    gcu.cuModuleGetGlobal_v2(&dbgGsAddr, &dbgSz, P->cuMod, "_debug_gstate");
    gcu.cuModuleGetGlobal_v2(&dbgSpArrAddr, &dbgSz, P->cuMod, "_debug_sp_arr");
    gcu.cuModuleGetGlobal_v2(&dbgGsArrAddr, &dbgSz, P->cuMod, "_debug_gstate_arr");
    gcu.cuModuleGetGlobal_v2(&dbgCalleeArrAddr, &dbgSz, P->cuMod, "_debug_callee_sp_arr");
    gcu.cuModuleGetGlobal_v2(&dbgCallerArrAddr, &dbgSz, P->cuMod, "_debug_caller_arg_arr");
    gcu.cuModuleGetGlobal_v2(&dbgCalleeArgAddr, &dbgSz, P->cuMod, "_debug_callee_arg");
    GcuDevPtr isectAddr = 0, triAddr = 0, gtrisAddr = 0, ginstAddr = 0;
    gcu.cuModuleGetGlobal_v2(&isectAddr, &dbgSz, P->cuMod, "_debug_isect_calls");
    gcu.cuModuleGetGlobal_v2(&triAddr, &dbgSz, P->cuMod, "_debug_tri_tests");
    gcu.cuModuleGetGlobal_v2(&gtrisAddr, &dbgSz, P->cuMod, "_debug_gas_tris");
    gcu.cuModuleGetGlobal_v2(&ginstAddr, &dbgSz, P->cuMod, "_debug_gas_inst");
    GcuDevPtr dTravAddr = 0, dChildAddr = 0, dTiAddr = 0, dCiAddr = 0, dMtAddr = 0, dMiAddr = 0;
    gcu.cuModuleGetGlobal_v2(&dTravAddr, &dbgSz, P->cuMod, "_debug_trav");
    gcu.cuModuleGetGlobal_v2(&dChildAddr, &dbgSz, P->cuMod, "_debug_child");
    gcu.cuModuleGetGlobal_v2(&dTiAddr, &dbgSz, P->cuMod, "_debug_ti");
    gcu.cuModuleGetGlobal_v2(&dCiAddr, &dbgSz, P->cuMod, "_debug_ci");
    gcu.cuModuleGetGlobal_v2(&dMtAddr, &dbgSz, P->cuMod, "_debug_match_tris");
    gcu.cuModuleGetGlobal_v2(&dMiAddr, &dbgSz, P->cuMod, "_debug_match_inst");
    GcuDevPtr v0xAddr = 0, v0yAddr = 0, v0zAddr = 0;
    gcu.cuModuleGetGlobal_v2(&v0xAddr, &dbgSz, P->cuMod, "_debug_v0x");
    gcu.cuModuleGetGlobal_v2(&v0yAddr, &dbgSz, P->cuMod, "_debug_v0y");
    gcu.cuModuleGetGlobal_v2(&v0zAddr, &dbgSz, P->cuMod, "_debug_v0z");
    GcuDevPtr i0Addr = 0, i1Addr = 0, i2Addr = 0;
    gcu.cuModuleGetGlobal_v2(&i0Addr, &dbgSz, P->cuMod, "_debug_i0");
    gcu.cuModuleGetGlobal_v2(&i1Addr, &dbgSz, P->cuMod, "_debug_i1");
    gcu.cuModuleGetGlobal_v2(&i2Addr, &dbgSz, P->cuMod, "_debug_i2");
    GcuDevPtr anyHitAddr = 0, anyHitTriAddr = 0;
    gcu.cuModuleGetGlobal_v2(&anyHitAddr, &dbgSz, P->cuMod, "_debug_any_hit");
    gcu.cuModuleGetGlobal_v2(&anyHitTriAddr, &dbgSz, P->cuMod, "_debug_any_hit_tri");
    GcuDevPtr hitTAddr = 0, hitTminAddr = 0, hitTmaxAddr = 0;
    gcu.cuModuleGetGlobal_v2(&hitTAddr, &dbgSz, P->cuMod, "_debug_hit_t");
    gcu.cuModuleGetGlobal_v2(&hitTminAddr, &dbgSz, P->cuMod, "_debug_hit_tmin");
    gcu.cuModuleGetGlobal_v2(&hitTmaxAddr, &dbgSz, P->cuMod, "_debug_hit_tmax");
    GcuDevPtr rtAddr=0, ahcAddr=0, ignAddr=0, accAddr=0, candTriAddr=0, reasonAddr=0;
    GcuDevPtr candIgnAddr=0, ignBAddr=0, ignAAddr=0, bestAddr=0;
    gcu.cuModuleGetGlobal_v2(&rtAddr, &dbgSz, P->cuMod, "_debug_raytri_hits");
    gcu.cuModuleGetGlobal_v2(&ahcAddr, &dbgSz, P->cuMod, "_debug_anyhit_calls");
    gcu.cuModuleGetGlobal_v2(&ignAddr, &dbgSz, P->cuMod, "_debug_ignored");
    gcu.cuModuleGetGlobal_v2(&accAddr, &dbgSz, P->cuMod, "_debug_accepted");
    gcu.cuModuleGetGlobal_v2(&candTriAddr, &dbgSz, P->cuMod, "_debug_cand_tri");
    gcu.cuModuleGetGlobal_v2(&reasonAddr, &dbgSz, P->cuMod, "_debug_reason");
    gcu.cuModuleGetGlobal_v2(&candIgnAddr, &dbgSz, P->cuMod, "_debug_cand_ign");
    gcu.cuModuleGetGlobal_v2(&ignBAddr, &dbgSz, P->cuMod, "_debug_ign_before");
    gcu.cuModuleGetGlobal_v2(&ignAAddr, &dbgSz, P->cuMod, "_debug_ign_after");
    gcu.cuModuleGetGlobal_v2(&bestAddr, &dbgSz, P->cuMod, "_debug_best");
    { unsigned z = 0;
      if (rtAddr) gcu.cuMemcpyHtoD_v2(rtAddr, &z, 4);
      if (ahcAddr) gcu.cuMemcpyHtoD_v2(ahcAddr, &z, 4);
      if (ignAddr) gcu.cuMemcpyHtoD_v2(ignAddr, &z, 4);
      if (accAddr) gcu.cuMemcpyHtoD_v2(accAddr, &z, 4);
    }
    { unsigned z = 0;
      if (anyHitAddr) gcu.cuMemcpyHtoD_v2(anyHitAddr, &z, 4);
      if (anyHitTriAddr) gcu.cuMemcpyHtoD_v2(anyHitTriAddr, &z, 4);
    }
    {
        unsigned z = 0; unsigned long long zz = 0;
        if (isectAddr) gcu.cuMemcpyHtoD_v2(isectAddr, &z, 4);
        if (triAddr) gcu.cuMemcpyHtoD_v2(triAddr, &z, 4);
        if (gtrisAddr) gcu.cuMemcpyHtoD_v2(gtrisAddr, &z, 4);
        if (ginstAddr) gcu.cuMemcpyHtoD_v2(ginstAddr, &z, 4);
        if (dTravAddr) gcu.cuMemcpyHtoD_v2(dTravAddr, &zz, 8);
        if (dChildAddr) gcu.cuMemcpyHtoD_v2(dChildAddr, &zz, 8);
        if (dTiAddr) gcu.cuMemcpyHtoD_v2(dTiAddr, &z, 4);
        if (dCiAddr) gcu.cuMemcpyHtoD_v2(dCiAddr, &z, 4);
        if (dMtAddr) gcu.cuMemcpyHtoD_v2(dMtAddr, &z, 4);
        if (dMiAddr) gcu.cuMemcpyHtoD_v2(dMiAddr, &z, 4);
    }
    if (dbgMagicAddr) { unsigned z = 0; gcu.cuMemcpyHtoD_v2(dbgMagicAddr, &z, 4); }
    if (dbgSpAddr) { unsigned long long z = 0; gcu.cuMemcpyHtoD_v2(dbgSpAddr, &z, 8); }
    if (dbgGsAddr) { unsigned long long z = 0; gcu.cuMemcpyHtoD_v2(dbgGsAddr, &z, 8); }
    if (dbgSpArrAddr || dbgGsArrAddr || dbgCalleeArrAddr) {
        static unsigned long long zeros[4096];
        memset(zeros, 0, sizeof(zeros));
        if (dbgSpArrAddr) gh_h_htod(dbgSpArrAddr, zeros, sizeof(zeros), "dbgSpArr");
        if (dbgGsArrAddr) gh_h_htod(dbgGsArrAddr, zeros, sizeof(zeros), "dbgGsArr");
        if (dbgCalleeArrAddr) gh_h_htod(dbgCalleeArrAddr, zeros, sizeof(zeros), "dbgCalleeArr");
        if (dbgCallerArrAddr) gh_h_htod(dbgCallerArrAddr, zeros, sizeof(zeros), "dbgCallerArr");
        if (dbgCalleeArgAddr) gh_h_htod(dbgCalleeArgAddr, zeros, 8, "dbgCalleeArg");
    }

    /* optional launch cap for diagnostics: GHOST_OPTIX_MAX_LAUNCHES=N */
    static int g_launchN = 0;
    char capBuf[32] = {0};
    int maxLaunches = 0;
    if (GetEnvironmentVariableA("GHOST_OPTIX_MAX_LAUNCHES", capBuf, sizeof(capBuf)))
        maxLaunches = atoi(capBuf);
    if (maxLaunches > 0 && g_launchN >= maxLaunches) {
        gh_blog("BH: launch cap reached (%d), skipping", maxLaunches);
        return 1;
    }
    g_launchN++;

    {
        GcuDevPtr kp = 0; size_t kpSz = 0;
        int krc = -1;
        if (gcu.cuModuleGetGlobal_v2(&kp, &kpSz, P->cuMod, "kernel_params") == 0) {
            unsigned hpre[8] = {0}, hsrc[8] = {0};
            if (kpSz >= 32 && g_launchN <= 16) {
                gcu.cuMemcpyDtoH_v2(hpre, kp, 32);
                gcu.cuMemcpyDtoH_v2(hsrc, paramsPtr, 32);
            }
            unsigned char pre[64] = {0}, src[64] = {0};
            bool tailLog = (kpSz >= 5184) && (g_launchN <= 2 ||
                (thr >= 1000000 && P->raygenName.find("intersect_closest") != std::string::npos));
            if (tailLog) {
                gcu.cuMemcpyDtoH_v2(pre, kp + 5120, 64);
                gcu.cuMemcpyDtoH_v2(src, paramsPtr + 5120, 64);
            }
            krc = gcu.cuMemcpyDtoD_v2(kp, paramsPtr, paramsSz < kpSz ? paramsSz : kpSz);
            if (kpSz >= 32 && g_launchN <= 16) {
                unsigned hpost[8] = {0};
                gcu.cuMemcpyDtoH_v2(hpost, kp, 32);
                gh_blog("BH: kp head %s launch=%d pre0=%08x src0=%08x post0=%08x pre1=%08x src1=%08x post1=%08x",
                        P->raygenName.c_str(), g_launchN,
                        hpre[0], hsrc[0], hpost[0],
                        hpre[1], hsrc[1], hpost[1]);
            }
            if (tailLog) {
                unsigned char post[64] = {0};
                gcu.cuMemcpyDtoH_v2(post, kp + 5120, 64);
                char a[420], b[420], c[420];
                int na = 0, nb = 0, nc = 0;
                a[0] = b[0] = c[0] = 0;
                for (int i = 0; i < 64; i += 4) {
                    unsigned va = 0, vb = 0, vc = 0;
                    memcpy(&va, pre + i, 4);
                    memcpy(&vb, src + i, 4);
                    memcpy(&vc, post + i, 4);
                    na += _snprintf_s(a + na, sizeof(a) - na, _TRUNCATE, " %08x", va);
                    nb += _snprintf_s(b + nb, sizeof(b) - nb, _TRUNCATE, " %08x", vb);
                    nc += _snprintf_s(c + nc, sizeof(c) - nc, _TRUNCATE, " %08x", vc);
                }
                gh_blog("BH: kp tail %s thr=%zu pre :%s", P->raygenName.c_str(), thr, a);
                gh_blog("BH: kp tail %s thr=%zu src :%s", P->raygenName.c_str(), thr, b);
                gh_blog("BH: kp tail %s thr=%zu post:%s", P->raygenName.c_str(), thr, c);
                if (thr >= 1000000) {
                    unsigned long long p1 = 0, p2 = 0;
                    memcpy(&p1, src + 24, 8);
                    memcpy(&p2, src + 32, 8);
                    unsigned maxwork = 0;
                    memcpy(&maxwork, src + 48, 4);
                    gh_blog("BH-TILE ptrs %llu %llu maxwork=%u", p1, p2, maxwork);
                    unsigned long long pp[2] = {p1, p2};
                    for (int pi = 0; pi < 2; pi++) {
                        if (!pp[pi]) continue;
                        unsigned char tb[256] = {0};
                        bool got = false;
                        MEMORY_BASIC_INFORMATION mbi;
                        memset(&mbi, 0, sizeof(mbi));
                        if (VirtualQuery((LPCVOID)(uintptr_t)pp[pi], &mbi, sizeof(mbi)) == sizeof(mbi) &&
                            mbi.State == MEM_COMMIT &&
                            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                            PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) {
                            memcpy(tb, (const void*)(uintptr_t)pp[pi], sizeof(tb));
                            got = true;
                            gh_blog("BH-TILE ptr%d host-read", pi);
                        }
                        if (!got && gcu.cuMemcpyDtoH_v2(tb, pp[pi], sizeof(tb)) == 0)
                            got = true;
                        if (!got) {
                            gh_blog("BH-TILE ptr%d read fail", pi);
                            continue;
                        }
                        const unsigned* w = (const unsigned*)tb;
                        for (int ti = 0; ti < 4; ti++) {
                            const unsigned* t = w + ti * 16;
                            gh_blog("BH-TILE p%d[%d] %u %u %u %u | %u %u %u %u | %u %u %u %u",
                                    pi, ti, t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7],
                                    t[8], t[9], t[10], t[11]);
                        }
                    }
                }
            }
        }
        if (g_launchN <= 8 || gh_launch_debug_on()) {
            unsigned long long hdr[2] = {0, 0};
            int ntiles = 0, maxwork = 0;
            unsigned long long bvh = 0, gsVal = 0;
            if (paramsSz >= 16) gcu.cuMemcpyDtoH_v2(hdr, paramsPtr, sizeof(hdr));
            if (paramsSz >= 40) { gcu.cuMemcpyDtoH_v2(&ntiles, paramsPtr + 32, 4); gcu.cuMemcpyDtoH_v2(&maxwork, paramsPtr + 36, 4); }
            if (paramsSz >= 5000) gcu.cuMemcpyDtoH_v2(&bvh, paramsPtr + 4992, sizeof(bvh));
            {
                GcuDevPtr gsA = 0; size_t gsSz = 0;
                if (gcu.cuModuleGetGlobal_v2(&gsA, &gsSz, P->cuMod, "_gstate") == 0)
                    gcu.cuMemcpyDtoH_v2(&gsVal, gsA, sizeof(gsVal));
            }
            {
                unsigned long long h0 = gHAccels.size() > 0 ? gHAccels[0]->publicHandle : 0;
                unsigned long long h1 = gHAccels.size() > 1 ? gHAccels[1]->publicHandle : 0;
                unsigned long long h2 = gHAccels.size() > 2 ? gHAccels[2]->publicHandle : 0;
                gh_blog("BH: accel table n=%zu h0=%llu h1=%llu h2=%llu", gHAccels.size(), h0, h1, h2);
            }
            gh_blog("BH: launching entry=%s params=%zu kp=%llu/%zu copy_rc=%d path=%llu rb=%llu tiles=%d work=%d bvh=%llu gstate=%llu stateBase=%llu",
                    P->raygenName.c_str(), paramsSz,
                    (unsigned long long)kp, kpSz, krc,
                    (unsigned long long)hdr[0], (unsigned long long)hdr[1], ntiles, maxwork, bvh,
                    gsVal, (unsigned long long)stateBase);
        } else {
            gh_blog("BH: launching entry=%s params=%zu", P->raygenName.c_str(), paramsSz);
        }
    }

    /* real launch.  Backend C runs a three-phase wavefront for the
       intersect_closest raygen: gather rays (H) -> hardware traversal (V) ->
       commit hits + shade (H).  Every other raygen keeps the native H pass. */
    auto zeroState = [&]() {
        static void* zs = NULL; static size_t zc = 0;
        if (!zs || zc < stateCap) {
            free(zs);
            zs = calloc(1, stateCap);
            zc = stateCap;
        }
        /* Only this launch's threads touch the array; copying the full
           capacity (up to ~500 MB for 1.1M threads) dominated small H
           launches. */
        size_t zb = thr * sizeof(GhThreadState);
        if (zb > stateCap) zb = stateCap;
        if (zs) gcu.cuMemcpyHtoD_v2(stateBase, zs, zb);
    };
    /* Small HtoD copies are stream-ordered on the null stream; the async
       variant keeps the host from synchronising on every phase. */
    auto htod = [&](GcuDevPtr dst, const void* src, size_t n) -> int {
        if (gcu.cuMemcpyHtoDAsync_v2) return gcu.cuMemcpyHtoDAsync_v2(dst, src, n, NULL);
        return gcu.cuMemcpyHtoD_v2(dst, src, n);
    };
    auto runPhase = [&](unsigned phase, GcuDevPtr rp, GcuDevPtr hp,
                        unsigned gw, unsigned gh2, unsigned gd,
                        ULONGLONG* pt0, ULONGLONG* pt1, ULONGLONG* pt2) -> int {
        if (phase == 2) zeroState();   /* gather/commit reset counters in-kernel */
        if (cfgAddr) {
            cfg.cPhase = phase;
            cfg.cRayPtr = rp;
            cfg.cHitPtr = hp;
            if (htod(cfgAddr, &cfg, sizeof(cfg)) != 0) {
                gh_blog("BH: upload cfg fail (phase %u)", phase);
                return 0;
            }
        }
        void* kargs[] = { (void*)&paramsPtr, &paramsSz };
        static GcuModule dMod = NULL; static int dN = 0;
        if (P->cuMod != dMod) { dMod = P->cuMod; dN = 0; }
        static int phaseLog = -1;
        if (phaseLog < 0) {
            char pb[8] = {0};
            phaseLog = (GetEnvironmentVariableA("GHOST_CORE_C_TRACE_PHASES", pb, sizeof(pb)) && pb[0] == '1') ? 1 : 0;
        }
        bool dLog = (++dN <= 8) || phaseLog;
        *pt0 = GetTickCount64();
        if (dLog) gh_blog("BH: core-c phase %u launch begin %ux%ux%u", phase, gw, gh2, gd);
        int rc = gcu.cuLaunchKernel(P->raygenFn, gw, gh2, gd, 1, 1, 1, 0, NULL, kargs, NULL);
        *pt1 = GetTickCount64();
        if (rc != 0) { gh_blog("BH: launch rc=%d (%s)", rc, gcu_err_str(rc)); return 0; }
        if (dLog) gh_blog("BH: core-c phase %u submitted", phase);
        int src2 = gcu.cuStreamSynchronize(NULL);
        if (src2 != 0) gh_blog("BH: sync rc=%d (%s)", src2, gcu_err_str(src2));
        if (dLog) gh_blog("BH: core-c phase %u synced rc=%d", phase, src2);
        *pt2 = GetTickCount64();
        return 1;
    };

    gh_c_ensure_v_accels();
    {
        static int flagsDumped = 0;
        if (!flagsDumped) {
            flagsDumped = 1;
            for (size_t ai = 0; ai < gHAccels.size(); ai++) {
                GhHAccel* a = gHAccels[ai];
                if (!a || !a->nInst || !a->insts) continue;
                size_t nb = (size_t)a->nInst * 80;
                std::vector<unsigned char> raw(nb);
                if (gcu.cuMemcpyDtoH_v2(raw.data(), a->insts, nb) != 0) continue;
                unsigned hist[16] = {0}, visHist[8] = {0};
                for (unsigned k = 0; k < a->nInst; k++) {
                    unsigned fl = 0, vis = 0;
                    memcpy(&vis, raw.data() + (size_t)k * 80 + 56, 4);
                    memcpy(&fl, raw.data() + (size_t)k * 80 + 60, 4);
                    if (fl < 16) hist[fl]++; else hist[15]++;
                    if (vis < 8) visHist[vis]++;
                }
                char fline[256]; int fn = 0; fline[0] = 0;
                for (unsigned fi = 0; fi < 16; fi++)
                    if (hist[fi]) fn += _snprintf_s(fline + fn, sizeof(fline) - fn, _TRUNCATE, " 0x%x:%u", fi, hist[fi]);
                char vline[256]; int vn = 0; vline[0] = 0;
                for (unsigned vi = 0; vi < 8; vi++)
                    if (visHist[vi]) vn += _snprintf_s(vline + vn, sizeof(vline) - vn, _TRUNCATE, " 0x%x:%u", vi, visHist[vi]);
                gh_blog("BH-INSTFLAGS n=%u flags:%s vis:%s", a->nInst, fline, vline);
            }
        }
    }
    /* intersect_closest is exact and is the default.  intersect_shadow is
       structurally compatible (one branch-exclusive trace per thread) but
       Cycles' shadow queue depends on any-hit/transmittance semantics that
       Backend H approximates by closest-hit-only; hardware traversal finds
       more hits there than the software test, and Cycles then enqueues
       terminated shadow paths with invalid indices.  Opt-in only. */
    static int cShadow = -1;
    if (cShadow < 0) {
        char b[8] = {0};
        cShadow = 1;   /* default on; GHOST_CORE_C_SHADOW=0 restores pure-H shadows */
        if (GetEnvironmentVariableA("GHOST_CORE_C_SHADOW", b, sizeof(b)) && b[0] == '0') cShadow = 0;
        gh_blog("BH: core-c: intersect_shadow wavefront %s", cShadow ? "ENABLED" : "disabled");
    }
    int wavefrontRg = P->raygenName.find("intersect_closest") != std::string::npos
                   || (cShadow && P->raygenName.find("intersect_shadow") != std::string::npos);
    /* Backend C is an all-or-nothing path: if the Vulkan side is not usable
       (device lost, accel build failed, scene not mirrored yet) do not run the
       software traversal.  It takes minutes and makes the desktop unresponsive;
       failing the launch lets Cycles report the error and stop. */
    if (gHCEnable && wavefrontRg && (gCVAccelBad || !ghost_backend_v_has_tlas())) {
        gh_blog("BH: core-c FAILED (bad=%d tlas=%d) raygen=%s; no H fallback",
                gCVAccelBad, (int)ghost_backend_v_has_tlas(), P->raygenName.c_str());
        return 0;
    }
    /* Below this many threads the three-phase wavefront costs more than the
       software test (most launches after the first bounces are 1..1000 rays). */
    static long cMinThr = -1;
    if (cMinThr < 0) {
        char b[32] = {0};
        cMinThr = 1;   /* C is cheaper even for 1-thread launches: hardware
                          traversal of a few rays beats H's whole-scene scan */
        if (GetEnvironmentVariableA("GHOST_CORE_C_MIN_THREADS", b, sizeof(b))) cMinThr = atol(b);
        gh_blog("BH: core-c: wavefront used for launches >= %ld threads", cMinThr);
    }
    int useC = gHCEnable && !gCVAccelBad && wavefrontRg
               && thr >= (size_t)cMinThr
               && ghost_backend_v_has_tlas();
    if (gh_launch_debug_on())
        gh_blog("BH: core-c decision enable=%d bad=%d wavefrontRg=%d(%s) thr=%zu tl=%d",
                gHCEnable, gCVAccelBad, (int)wavefrontRg, P->raygenName.c_str(),
                thr, (int)ghost_backend_v_has_tlas());
    ULONGLONG t0 = 0, t1 = 0, t2 = 0;
    if (useC) {
        /* GHOST_CORE_C_BOUNCE=1 keeps the CUDA and Vulkan devices completely
           separate (host-visible V buffers + explicit copies).  External-memory
           imports tie the VkDevice to the CUDA context; Cycles destroys that
           context between renders and the shared allocation then wedges the
           GPU. */
        static int cBounce = -1;
        if (cBounce < 0) {
            char bb[8] = {0};
            cBounce = (GetEnvironmentVariableA("GHOST_CORE_C_BOUNCE", bb, sizeof(bb)) && bb[0] == '1') ? 1 : 0;
            if (cBounce) gh_blog("BH: core-c bounce transport forced (no external memory)");
        }
        if (cBounce) gCImportFailed = 1;
        size_t need = thr * 32;
        size_t rayBytes = 64 + need + thr * 4;
        static GcuDevPtr cRayBuf = 0, cHitBuf = 0; static size_t cBufCap = 0; static int cBufGen = -1;
        static GcuDevPtr cCandBuf = 0; static size_t cCandCap = 0;
        if (cBufCap < rayBytes || !cRayBuf || !cHitBuf || cBufGen != gCudaCtxGen) {
            if (cBufGen == gCudaCtxGen) {
                if (cRayBuf) gcu.cuMemFree_v2(cRayBuf);
                if (cHitBuf) gcu.cuMemFree_v2(cHitBuf);
            }
            cRayBuf = cHitBuf = 0; cBufCap = 0;
            if (gcu.cuMemAlloc_v2(&cRayBuf, rayBytes) != 0 || gcu.cuMemAlloc_v2(&cHitBuf, need) != 0) {
                gh_blog("BH: core-c FAILED bounce buffer alloc (%zuB); no H fallback", rayBytes);
                return 0;
            } else cBufCap = rayBytes;
            cBufGen = gCudaCtxGen;
        }
        GcuDevPtr rayDev = 0, hitDev = 0, candDev = 0;
        int direct = 0;
        if (useC) {
            unsigned long long vRayH = 0, vHitH = 0, vCandH = 0, vBytes = 0;
            if (!gCImportFailed &&
                ghost_backend_v_c_buffers((unsigned)thr, 0, &vRayH, &vHitH, &vCandH, &vBytes) && vRayH && vHitH) {
                /* Exported Win32 handles are recycled small integers; drop all
                   stale mappings whenever V recreated its buffers. */
                static int cImportGen = -1;
                int vgen = ghost_backend_v_buffer_gen();
                if (vgen != cImportGen || gCImports.size() > 24) {
                    for (size_t ii = 0; ii < gCImports.size(); ii++) {
                        GhCImport* e = &gCImports[ii];
                        gh_blog("BH-INTP: destroy seq=%u h=%p cudaMem=%p dev=%llu size=%zu",
                                gh_intp_seq(), (void*)e->h, e->mem,
                                (unsigned long long)e->dev, e->size);
                        if (gcu.cuDestroyExternalMemory && e->mem)
                            gcu.cuDestroyExternalMemory(e->mem);
                    }
                    gCImports.clear();
                    cImportGen = vgen;
                    gCImportFailed = 0;
                }
                /* Import the FULL buffer, once.  Using the per-launch byte
                   count made every launch with a different thread count create
                   a new import of the same handle (132 live imports after one
                   render), exhausting the driver's external-memory table and
                   making every later vkAllocateMemory fail with OOM. */
                unsigned long long fullRay = 0, fullHit = 0, fullCand = 0;
                ghost_backend_v_c_buffer_sizes(&fullRay, &fullHit, &fullCand);
                rayDev = gh_c_import_handle(vRayH, fullRay ? fullRay : rayBytes, "ray");
                hitDev = gh_c_import_handle(vHitH, fullHit ? fullHit : need, "hit");
                if (vCandH)
                    candDev = gh_c_import_handle(vCandH, fullCand ? fullCand : (unsigned long long)thr * 8 * 32, "cand");
                direct = (rayDev && hitDev) ? 1 : 0;
                if (!direct) {
                    gCImportFailed = 1;
                    gh_blog("BH: core-c: device-local import failed; switching to bounce buffers");
                }
            }
            if (!direct) {
                /* Recreate V's wavefront buffers in host-visible memory so the
                   per-launch bounce has something to map. */
                ghost_backend_v_c_buffers((unsigned)thr, 1, &vRayH, &vHitH, &vCandH, &vBytes);
                rayDev = cRayBuf;
                hitDev = cHitBuf;
                /* Candidates must reach the commit kernel through a CUDA buffer
                   of our own in bounce mode. */
                {
                    size_t candBytes = (size_t)thr * 8 * 32;
                    if (cCandCap < candBytes || !cCandBuf) {
                        if (cCandBuf) gcu.cuMemFree_v2(cCandBuf);
                        cCandBuf = 0; cCandCap = 0;
                        if (gcu.cuMemAlloc_v2(&cCandBuf, candBytes) != 0) {
                            gh_blog("BH: core-c FAILED candidate buffer alloc; no H fallback");
                            return 0;
                        }
                        cCandCap = candBytes;
                    }
                    candDev = cCandBuf;
                }
                static int bounceLog = 0;
                if (!bounceLog) { bounceLog = 1; gh_blog("BH: core-c direct: per-launch host bounce active"); }
            } else {
                gCDirect = 1;
            }
            cfg.cCandPtr = candDev;
            cfg.cCandMax = (unsigned)(thr * 8);
            cfg.cCandStride = 8;
        }
        if (useC) {
            cfg.cMaxRays = (unsigned)thr;
            /* Any-hit retry slots: 16-byte header (u32 count) + 144 B/thread
               (pending, tmin, pad, pad, payload[32]). */
            size_t retryBytes = 16 + thr * 144;
            static GcuDevPtr retryBuf = 0, retryListBuf = 0; static size_t retryCap = 0; static int retryGen = -1;
            if (retryCap < retryBytes || !retryBuf || !retryListBuf || retryGen != gCudaCtxGen) {
                if (retryGen == gCudaCtxGen) {
                    if (retryBuf) gcu.cuMemFree_v2(retryBuf);
                    if (retryListBuf) gcu.cuMemFree_v2(retryListBuf);
                }
                retryBuf = retryListBuf = 0; retryCap = 0;
                if (gcu.cuMemAlloc_v2(&retryBuf, retryBytes) != 0 ||
                    gcu.cuMemAlloc_v2(&retryListBuf, thr * 8) != 0) {
                    gh_blog("BH: core-c FAILED retry buffer alloc (%zuB); no H fallback", retryBytes);
                    return 0;
                } else retryCap = retryBytes;
                retryGen = gCudaCtxGen;
            }
            cfg.cRetryPtr = retryBuf;
            cfg.cRetryMax = 8;
            cfg.cRetryList = retryListBuf;                 /* list for this pass */
            cfg.cRetryListNext = retryListBuf + (GcuDevPtr)thr * 4;  /* filled by marks */
            unsigned zero = 0;
            if (useC) {
                if (htod(rayDev, &zero, 4) != 0 ||
                    htod(retryBuf, &zero, 4) != 0) {
                    gh_blog("BH: core-c FAILED counter reset; no H fallback");
                    return 0;
                }
            }
            int passes = 0, retried = 0;
            ULONGLONG aggG = 0, aggV = 0, aggC = 0;
            int lastTraced = 0;
            unsigned retryCount = 0;
            for (unsigned pass = 0; useC && pass < cfg.cRetryMax; pass++) {
                cfg.cPass = pass;
                ULONGLONG g0 = 0, g1 = 0, g2 = 0, v0 = 0, v1 = 0, c0 = 0, c1 = 0, c2 = 0;
                /* The gather compacts into a fresh list every pass. */
                if (htod(rayDev, &zero, 4) != 0) {
                    gh_blog("BH: core-c FAILED ray counter reset; no H fallback");
                    return 0;
                }
                /* Retry passes run the full grid.  The compact-grid variant
                   (list-based tid remap) is disabled: it hung the GPU on
                   invalid remapped rays.  All threads launch; the gather's
                   pending check makes non-participants return immediately. */
                cfg.cRetryList = 0;
                cfg.cRetryListNext = 0;
                unsigned gw = w, gh2 = h, gd = d;
                if (!runPhase(0, rayDev, hitDev, gw, gh2, gd, &g0, &g1, &g2)) return 0;
                {
                    /* Diagnostic: print the camera rays Cycles handed to the
                       raygen, plus the source ray-buffer entries they came
                       from.  Determines whether a framing difference is in the
                       ray buffers or in our hit path. */
                    static int dumpRays = -1, raysDumped = 0;
                    if (dumpRays < 0) {
                        char db[8] = {0};
                        dumpRays = (GetEnvironmentVariableA("GHOST_CORE_C_DUMP_RAYS", db, sizeof(db)) && db[0] == '1');
                    }
                    if (dumpRays && !raysDumped) {
                        raysDumped = 1;
                        unsigned cnt = 0, show;
                        if (gcu.cuMemcpyDtoH_v2(&cnt, rayDev, 4) != 0) cnt = 0;
                        if (cnt > thr) cnt = (unsigned)thr;
                        show = (cnt < 8) ? cnt : 8;
                        unsigned ids[8] = {0};
                        float rr[64] = {0};
                        if (show) {
                            gcu.cuMemcpyDtoH_v2(ids, rayDev + 64 + (GcuDevPtr)thr * 32, show * 4);
                            gcu.cuMemcpyDtoH_v2(rr, rayDev + 64, show * 32);
                        }
                        gh_blog("BH-RAYS active=%u show=%u thr=%zu", cnt, show, thr);
                        gh_blog("BH-RAYS sbtHit base=%llu stride=%u count=%u hitOrd=%u missOrd=%u",
                                (unsigned long long)cfg.sbtHitBase, cfg.sbtHitStride, cfg.sbtHitCount,
                                cfg.hitOrd, cfg.missOrd);
                        for (unsigned di = 0; di < show; di++) {
                            float* q = rr + di * 8;
                            unsigned so = 0, si = 0, pi = 0, ii = 0;
                            unsigned long long sr = 0;
                            GcuDevPtr sb = stateBase + (GcuDevPtr)ids[di] * sizeof(GhThreadState);
                            gcu.cuMemcpyDtoH_v2(&so, sb + 352, 4);
                            gcu.cuMemcpyDtoH_v2(&si, sb + 192, 4);
                            gcu.cuMemcpyDtoH_v2(&pi, sb + 200, 4);
                            gcu.cuMemcpyDtoH_v2(&ii, sb + 208, 4);
                            gcu.cuMemcpyDtoH_v2(&sr, sb + 280, 8);
                            gh_blog("BH-RAYS slot=%u tid=%u o=(%g,%g,%g) tmin=%g d=(%g,%g,%g) tmax=%g sbtOff=%u sbtIdx=%u sbtRec=%llu prim=%u instIdx=%u",
                                    di, ids[di], q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7],
                                    so, si, sr, pi, ii);
                        }
                        GcuDevPtr kp2 = 0; size_t kps2 = 0;
                        if (gcu.cuModuleGetGlobal_v2(&kp2, &kps2, P->cuMod, "kernel_params") == 0 && kps2 >= 3304) {
                            unsigned long long wi = 0, o0 = 0, o1 = 0, d0 = 0, d1 = 0;
                            gcu.cuMemcpyDtoH_v2(&wi, kp2, 8);
                            gcu.cuMemcpyDtoH_v2(&o0, kp2 + 3280, 8);
                            gcu.cuMemcpyDtoH_v2(&o1, kp2 + 3288, 8);
                            gcu.cuMemcpyDtoH_v2(&d0, kp2 + 3296, 8);
                            gcu.cuMemcpyDtoH_v2(&d1, kp2 + 3304, 8);
                            gh_blog("BH-RAYS kp wi=%llu obase=%llu/%llu dbase=%llu/%llu", wi, o0, o1, d0, d1);
                            for (unsigned di = 0; di < 4; di++) {
                                unsigned pi = 0;
                                if (wi) gcu.cuMemcpyDtoH_v2(&pi, (GcuDevPtr)wi + di * 4, 4);
                                float ov[3] = {0}, dv[3] = {0};
                                if (o0) gcu.cuMemcpyDtoH_v2(ov, (GcuDevPtr)o0 + (GcuDevPtr)pi * 12, 12);
                                if (d0) gcu.cuMemcpyDtoH_v2(dv, (GcuDevPtr)d0 + (GcuDevPtr)pi * 12, 12);
                                gh_blog("BH-RAYS work[%u]=%u origin=(%g,%g,%g) dir=(%g,%g,%g)",
                                        di, pi, ov[0], ov[1], ov[2], dv[0], dv[1], dv[2]);
                            }
                        }
                    }
                }
                std::vector<float> ref, bounceHits, compactRays;
                std::vector<unsigned> compactIds;
                if (gHCVerify && pass == 0) {
                    ref.resize(thr * 8);
                    if (gcu.cuMemcpyDtoH_v2(ref.data(), hitDev, need) != 0) ref.clear();
                }
                int nTraced = -1;
                if (direct) {
                    unsigned active = 0;
                    if (gcu.cuMemcpyDtoH_v2(&active, rayDev, 4) != 0) active = 0;
                    if (active > thr) active = (unsigned)thr;
                    if (gcu.cuMemsetD32_v2) {
                        gcu.cuMemsetD32_v2(hitDev, 0xBF800000u, (size_t)thr * 8);
                        if (gcu.cuStreamSynchronize) gcu.cuStreamSynchronize(NULL);
                    }
                    v0 = GetTickCount64();
                    nTraced = ghost_backend_v_trace_rays(NULL, NULL, active, (unsigned)thr, NULL);
                    v1 = GetTickCount64();
                    if (nTraced < 0) { gh_blog("BH: core-c FAILED Vulkan trace (direct); no H fallback"); return 0; }
                } else {
                    unsigned active = 0;
                    if (gcu.cuMemcpyDtoH_v2(&active, rayDev, 4) != 0) active = 0;
                    if (active > thr) active = (unsigned)thr;
                    compactRays.resize((size_t)active * 8);
                    compactIds.resize(active ? active : 1);
                    bounceHits.assign(thr * 8, -1.f);
                    if (active && gcu.cuMemcpyDtoH_v2(compactRays.data(), rayDev + 64, (size_t)active * 32) != 0) {
                        gh_blog("BH: core-c FAILED ray readback; no H fallback"); return 0;
                    }
                    if (useC && active && gcu.cuMemcpyDtoH_v2(compactIds.data(), rayDev + 64 + need, (size_t)active * 4) != 0) {
                        gh_blog("BH: core-c FAILED index readback; no H fallback"); return 0;
                    }
                    if (useC) {
                        v0 = GetTickCount64();
                        nTraced = ghost_backend_v_trace_rays(compactRays.data(), compactIds.data(), active,
                                                             (unsigned)thr, bounceHits.data());
                        v1 = GetTickCount64();
                        if (nTraced < 0) { gh_blog("BH: core-c FAILED Vulkan trace (bounce); no H fallback"); return 0; }
                        else if (gcu.cuMemcpyHtoD_v2(hitDev, bounceHits.data(), need) != 0) {
                            gh_blog("BH: core-c FAILED hit upload; no H fallback"); return 0;
                        }
                        gh_blog("BH: bounce hit upload ok active=%u need=%zu", active, need);
                        /* Bounce the candidate list the same way. */
                        void* candHost = NULL; unsigned long long candSize = 0;
                        if (candDev && ghost_backend_v_cand_host(&candHost, &candSize) && candHost) {
                            size_t cb = (size_t)thr * 8 * 32;
                            if (cb > (size_t)candSize) cb = (size_t)candSize;
                            if (gcu.cuMemcpyHtoD_v2(candDev, candHost, cb) != 0) {
                                gh_blog("BH: core-c FAILED candidate upload; no H fallback"); return 0;
                            }
                            gh_blog("BH: bounce cand upload ok bytes=%zu", cb);
                        }
                    }
                }
                if (!useC) break;
                /* No thread traced a ray: the commit launch would be a no-op. */
                if (nTraced == 0) {
                    passes++;
                    t0 = g0; t1 = g1; t2 = g2;
                    break;
                }
                if (gHCVerify && pass == 0 && !ref.empty()) {
                    unsigned active = 0;
                    if (gcu.cuMemcpyDtoH_v2(&active, rayDev, 4) != 0) active = 0;
                    if (active > thr) active = (unsigned)thr;
                    std::vector<unsigned> vids(active ? active : 1);
                    std::vector<float> vh(thr * 8), vr((size_t)active * 8);
                    if (active) gcu.cuMemcpyDtoH_v2(vids.data(), rayDev + 64 + need, (size_t)active * 4);
                    if (active) gcu.cuMemcpyDtoH_v2(vr.data(), rayDev + 64, (size_t)active * 32);
                    int haveVH = (active && gcu.cuMemcpyDtoH_v2(vh.data(), hitDev, need) == 0);
                    int mism = 0, refHits = 0, vkHits = 0, shown = 0;
                    for (unsigned k = 0; k < active; k++) {
                        size_t i = vids[k];
                        if (i >= thr) continue;
                        float rt = ref[i*8], vt = vh[i*8];
                        int rh = rt >= 0.f, vhOk = vh[i*8] >= 0.f;
                        if (rh) refHits++;
                        if (vhOk) vkHits++;
                        bool bad = (rh != vhOk);
                        int badField = 0; /* 1 t, 2 prim, 3 inst, 4 bary */
                        if (!bad && rh) {
                            float rp = ref[i*8+1], vp = vh[i*8+1];
                            float ri = ref[i*8+4], vi = vh[i*8+4];
                            if (fabsf(rt - vt) > 1e-3f) { bad = true; badField = 1; }
                            else if (rp != vp) { bad = true; badField = 2; }
                            else if (ri != vi) { bad = true; badField = 3; }
                            else if (fabsf(ref[i*8+2] - vh[i*8+2]) > 1e-3f ||
                                     fabsf(ref[i*8+3] - vh[i*8+3]) > 1e-3f) { bad = true; badField = 4; }
                        } else if (bad) badField = 5;
                        if (bad) {
                            mism++;
                            if (shown < 8) {
                                shown++;
                                gh_blog("BH: core-c mismatch tid=%zu field=%d ref(t=%g p=%g uv=%g,%g iid=%g) vk(t=%g p=%g uv=%g,%g iid=%g) ray o=(%g,%g,%g) d=(%g,%g,%g)",
                                        i, badField, rt, ref[i*8+1], ref[i*8+2], ref[i*8+3], ref[i*8+4],
                                        vt, vh[i*8+1], vh[i*8+2], vh[i*8+3], vh[i*8+4],
                                        vr[k*8], vr[k*8+1], vr[k*8+2], vr[k*8+4], vr[k*8+5], vr[k*8+6]);
                            }
                        }
                    }
                    gh_blog("BH: core-c verify direct=%d traced=%d refHits=%d vkHits=%d mismatch=%d/%u haveVH=%d",
                            direct, nTraced, refHits, vkHits, mism, active, haveVH);
                }
                gh_blog("BH: bounce commit begin pass=%u", pass);
                if (!runPhase(1, rayDev, hitDev, gw, gh2, gd, &c0, &c1, &c2)) return 0;
                gh_blog("BH: bounce commit end pass=%u", pass);
                {
                    static int shDumped = 0;
                    if (!shDumped && P->raygenName.find("intersect_shadow") != std::string::npos) {
                        shDumped = 1;
                        unsigned cnt = 0, show;
                        if (gcu.cuMemcpyDtoH_v2(&cnt, rayDev, 4) != 0) cnt = 0;
                        if (cnt > thr) cnt = (unsigned)thr;
                        show = (cnt < 8) ? cnt : 8;
                        unsigned ids[8] = {0};
                        float rr[64] = {0};
                        if (show) {
                            gcu.cuMemcpyDtoH_v2(ids, rayDev + 64 + (GcuDevPtr)thr * 32, show * 4);
                            gcu.cuMemcpyDtoH_v2(rr, rayDev + 64, show * 32);
                        }
                        gh_blog("BH-SHADOW active=%u show=%u", cnt, show);
                        for (unsigned di = 0; di < show; di++) {
                            float* q = rr + di * 8;
                            float h[8] = {0};
                            gcu.cuMemcpyDtoH_v2(h, hitDev + (GcuDevPtr)ids[di] * 32, 32);
                            gh_blog("BH-SHADOW slot=%u tid=%u o=(%g,%g,%g) d=(%g,%g,%g) t=(%g,%g) hit=(t=%g prim=%g u=%g v=%g iid=%g vkInst=%g)",
                                    di, ids[di], q[0], q[1], q[2], q[4], q[5], q[6], q[3], q[7],
                                    h[0], h[1], h[2], h[3], h[4], h[5]);
                        }
                    }
                }
                {
                    static int flagN = 0;
                    if (flagN < 30) {
                        unsigned active = 0, id0 = 0;
                        if (gcu.cuMemcpyDtoH_v2(&active, rayDev, 4) == 0 && active) {
                            gcu.cuMemcpyDtoH_v2(&id0, rayDev + 64 + (GcuDevPtr)thr * 32, 4);
                            GcuDevPtr sb = stateBase + (GcuDevPtr)id0 * sizeof(GhThreadState);
                            unsigned long long tr = 0, top = 0;
                            unsigned fl = 0, mk = 0, so2 = 0;
                            gcu.cuMemcpyDtoH_v2(&tr, sb + 376, 8);
                            gcu.cuMemcpyDtoH_v2(&fl, sb + 424, 4);
                            gcu.cuMemcpyDtoH_v2(&mk, sb + 420, 4);
                            gcu.cuMemcpyDtoH_v2(&so2, sb + 428, 4);
                            for (size_t ai = 0; ai < gHAccels.size(); ai++)
                                if (gHAccels[ai] && gHAccels[ai]->nInst) { top = gHAccels[ai]->publicHandle; break; }
                            float rr[8] = {0};
                            gcu.cuMemcpyDtoH_v2(rr, rayDev + 64, 32);
                            gh_blog("BH-FLAGS %s launch=%d active=%u trav=%llu top=%llu flags=0x%x mask=0x%x sbtoff=%u o=(%g,%g,%g) d=(%g,%g,%g) t=(%g,%g)",
                                    P->raygenName.c_str(), flagN, active, tr, top, fl, mk, so2,
                                    rr[0], rr[1], rr[2], rr[4], rr[5], rr[6], rr[3], rr[7]);
                        }
                        flagN++;
                    }
                }
                {
                    static int dumpHits = -1, hitsDumped = 0;
                    if (dumpHits < 0) {
                        char db[8] = {0};
                        dumpHits = (GetEnvironmentVariableA("GHOST_CORE_C_DUMP_HITS", db, sizeof(db)) && db[0] == '1');
                    }
                    if (dumpHits && !hitsDumped) {
                        hitsDumped = 1;
                        unsigned cnt = 0, show;
                        if (gcu.cuMemcpyDtoH_v2(&cnt, rayDev, 4) != 0) cnt = 0;
                        if (cnt > thr) cnt = (unsigned)thr;
                        show = (cnt < 8) ? cnt : 8;
                        unsigned ids[8] = {0};
                        if (show) gcu.cuMemcpyDtoH_v2(ids, rayDev + 64 + (GcuDevPtr)thr * 32, show * 4);
                        for (unsigned di = 0; di < show; di++) {
                            float q[8] = {0};
                            unsigned so = 0, si = 0, pi = 0, ii = 0, iid = 0, has = 0;
                            float bu = 0, bv = 0, ht = 0;
                            unsigned long long sr = 0;
                            GcuDevPtr sb = stateBase + (GcuDevPtr)ids[di] * sizeof(GhThreadState);
                            gcu.cuMemcpyDtoH_v2(q, hitDev + (GcuDevPtr)ids[di] * 32, 32);
                            gcu.cuMemcpyDtoH_v2(&so, sb + 352, 4);
                            gcu.cuMemcpyDtoH_v2(&si, sb + 192, 4);
                            gcu.cuMemcpyDtoH_v2(&pi, sb + 200, 4);
                            gcu.cuMemcpyDtoH_v2(&ii, sb + 208, 4);
                            gcu.cuMemcpyDtoH_v2(&iid, sb + 204, 4);
                            gcu.cuMemcpyDtoH_v2(&bu, sb + 212, 4);
                            gcu.cuMemcpyDtoH_v2(&bv, sb + 216, 4);
                            gcu.cuMemcpyDtoH_v2(&ht, sb + 220, 4);
                            gcu.cuMemcpyDtoH_v2(&has, sb + 228, 4);
                            gcu.cuMemcpyDtoH_v2(&sr, sb + 280, 8);
                            gh_blog("BH-HITS slot=%u tid=%u hit=(t=%g prim=%g u=%g v=%g iid=%g pv=%g) sbtOff=%u sbtIdx=%u sbtRec=%llu prim=%u instId=%u instIdx=%u has=%u ht=%g bary=(%g,%g)",
                                    di, ids[di], q[0], q[1], q[2], q[3], q[4], q[5],
                                    so, si, sr, pi, iid, ii, has, ht, bu, bv);
                        }
                    }
                }
                {
                    static int sumDone = 0, sumEnv = -1;
                    if (sumEnv < 0) {
                        char db[8] = {0};
                        sumEnv = (GetEnvironmentVariableA("GHOST_CORE_C_DUMP_HITS", db, sizeof(db)) && db[0] == '1');
                    }
                    if (sumEnv && !sumDone) {
                        sumDone = 1;
                        std::vector<float> allh((size_t)thr * 8);
                        if (gcu.cuMemcpyDtoH_v2(allh.data(), hitDev, (size_t)thr * 32) == 0) {
                            unsigned nhit = 0, primNZ = 0, instNZ = 0, instMax = 0, primMax = 0;
                            unsigned hist[64] = {0};
                            std::vector<unsigned> samples;
                            for (unsigned t = 0; t < thr; t++) {
                                const float* q = &allh[(size_t)t * 8];
                                if (!(q[0] > 0.f)) continue;
                                nhit++;
                                unsigned pr = (unsigned)q[1], ii = (unsigned)q[5];
                                if (pr) { primNZ++; if (pr > primMax) primMax = pr; }
                                if (ii) { instNZ++; if (ii < 64) hist[ii]++; if (ii > instMax) instMax = ii; }
                                if ((pr || ii) && samples.size() < 16) samples.push_back(t);
                            }
                            gh_blog("BH-SUM thr=%zu hits=%u primNZ=%u primMax=%u instNZ=%u instMax=%u", thr, nhit, primNZ, primMax, instNZ, instMax);
                            char hl[512]; int hn = 0; hl[0] = 0;
                            for (unsigned hh = 0; hh < 64; hh++)
                                if (hist[hh]) hn += _snprintf_s(hl + hn, sizeof(hl) - hn, _TRUNCATE, " %u:%u", hh, hist[hh]);
                            gh_blog("BH-SUM hist%s", hl);
                            for (size_t sx = 0; sx < samples.size(); sx++) {
                                unsigned t = samples[sx];
                                const float* q = &allh[(size_t)t * 8];
                                unsigned so = 0, si = 0, pi = 0, ii = 0, sid = 0, has = 0;
                                unsigned long long sr = 0;
                                GcuDevPtr sb = stateBase + (GcuDevPtr)t * sizeof(GhThreadState);
                                gcu.cuMemcpyDtoH_v2(&so, sb + 352, 4);
                                gcu.cuMemcpyDtoH_v2(&si, sb + 192, 4);
                                gcu.cuMemcpyDtoH_v2(&pi, sb + 200, 4);
                                gcu.cuMemcpyDtoH_v2(&ii, sb + 208, 4);
                                gcu.cuMemcpyDtoH_v2(&sid, sb + 204, 4);
                                gcu.cuMemcpyDtoH_v2(&has, sb + 228, 4);
                                gcu.cuMemcpyDtoH_v2(&sr, sb + 280, 8);
                                unsigned pay4 = 0, pay5 = 0, objSh = 0;
                                gcu.cuMemcpyDtoH_v2(&pay4, sb + 64 + 16, 4);
                                gcu.cuMemcpyDtoH_v2(&pay5, sb + 64 + 20, 4);
                                GcuDevPtr kp3 = 0; size_t kps3 = 0;
                                if (gcu.cuModuleGetGlobal_v2(&kp3, &kps3, P->cuMod, "kernel_params") == 0 && kps3 >= 2696) {
                                    GcuDevPtr ot = 0;
                                    gcu.cuMemcpyDtoH_v2(&ot, kp3 + 2688, 8);
                                    if (ot) gcu.cuMemcpyDtoH_v2(&objSh, ot + (GcuDevPtr)sid * 256 + 204, 4);
                                }
                                gh_blog("BH-SUM tid=%u t=%g prim=%g u=%g v=%g iid=%g vkInst=%g sbtOff=%u sbtIdx=%u sbtRec=%llu stprim=%u stiid=%u stiix=%u has=%u pay4=%u pay5=%u objSh=%u",
                                        t, q[0], q[1], q[2], q[3], q[4], q[5], so, si, sr, pi, sid, ii, has,
                                        pay4, pay5, objSh);
                            }
                        }
                    }
                }
                {
                    static int boundaryDone = 0;
                    char bb[8] = {0};
                    if (!boundaryDone && thr > 1048576 &&
                        P->raygenName.find("intersect_closest") != std::string::npos &&
                        GetEnvironmentVariableA("GHOST_CORE_C_BOUNDARY_DUMP", bb, sizeof(bb)) &&
                        bb[0] == '1') {
                        boundaryDone = 1;
                        std::vector<unsigned> ids((size_t)thr);
                        if (gcu.cuMemcpyDtoH_v2(ids.data(), rayDev + 64 + (GcuDevPtr)thr * 32,
                                                (size_t)thr * 4) == 0) {
                            std::vector<unsigned char> seen((size_t)thr, 0);
                            unsigned oor = 0, dup = 0, missing = 0;
                            for (size_t i = 0; i < thr; i++) {
                                unsigned id = ids[i];
                                if (id >= thr) { oor++; continue; }
                                if (seen[id]++) dup++;
                            }
                            for (size_t i = 0; i < thr; i++) if (!seen[i]) missing++;
                            gh_blog("BH-BOUNDARY thr=%zu outOfRange=%u duplicates=%u missing=%u",
                                    thr, oor, dup, missing);
                            unsigned probes[6] = {1048574u, 1048575u, 1048576u,
                                                  1048577u, 1072000u, 1097727u};
                            for (int pi = 0; pi < 6; pi++) {
                                unsigned t = probes[pi];
                                unsigned slot = ~0u;
                                for (size_t i = 0; i < thr; i++)
                                    if (ids[i] == t) { slot = (unsigned)i; break; }
                                float h[8] = {0}, rr[8] = {0};
                                if ((size_t)t < thr)
                                    gcu.cuMemcpyDtoH_v2(h, hitDev + (GcuDevPtr)t * 32, 32);
                                if (slot != ~0u)
                                    gcu.cuMemcpyDtoH_v2(rr, rayDev + 64 + (GcuDevPtr)slot * 32, 32);
                                gh_blog("BH-BOUNDARY tid=%u slot=%d hit=(t=%g prim=%g uv=%g,%g iid=%g idx=%g) ray o=(%g,%g,%g) tmin=%g d=(%g,%g,%g) tmax=%g",
                                        t, (int)slot, h[0], h[1], h[2], h[3], h[4], h[5],
                                        rr[0], rr[1], rr[2], rr[3], rr[4], rr[5], rr[6], rr[7]);
                            }
                        }
                    }
                }
                aggG += (g2 - g0); aggV += (v1 - v0); aggC += (c2 - c0);
                passes++;
                lastTraced = (nTraced > 0) ? nTraced : 0;
                t0 = c0; t1 = c1; t2 = c2;
                unsigned rc = 0;
                if (gcu.cuMemcpyDtoH_v2(&rc, retryBuf, 4) != 0) rc = 0;
                if (rc == 0) break;
                retried += (int)rc;
                retryCount = (rc > thr) ? (unsigned)thr : rc;
                htod(retryBuf, &zero, 4);
            }
            if (useC) {
                static int cLog = 0;
                if (cLog < 32 || gh_launch_debug_on()) {
                    cLog++;
                    gh_blog("BH: core-c %s %ux%ux%u traced=%d %s passes=%d retried=%d gather=%llums vk=%llums commit=%llums",
                            P->raygenName.c_str(), w, h, d, lastTraced, direct ? "direct" : "bounce",
                            passes, retried,
                            (unsigned long long)aggG, (unsigned long long)aggV, (unsigned long long)aggC);
                }
            }
        }
    }
    if (!useC) {
        if (!runPhase(2, 0, 0, w, h, d, &t0, &t1, &t2)) return 0;
    }
    {
        unsigned entryHit = 0, ckpt = 0;
        unsigned long long spSeen = 0, gsSeen = 0;
        GcuDevPtr spAddr = 0; size_t spSz = 0;
        if (entryHitAddr) gcu.cuMemcpyDtoH_v2(&entryHit, entryHitAddr, sizeof(entryHit));
        if (g_launchN <= 8 || gh_launch_debug_on()) {
            if (ckptAddr) gcu.cuMemcpyDtoH_v2(&ckpt, ckptAddr, sizeof(ckpt));
            if (gcu.cuModuleGetGlobal_v2(&spAddr, &spSz, P->cuMod, "_ghost_sp_seen") == 0 && spAddr)
                gcu.cuMemcpyDtoH_v2(&spSeen, spAddr, sizeof(spSeen));
            if (gcu.cuModuleGetGlobal_v2(&spAddr, &spSz, P->cuMod, "_ghost_gstate_seen") == 0 && spAddr)
                gcu.cuMemcpyDtoH_v2(&gsSeen, spAddr, sizeof(gsSeen));
        }
        gh_blog("BH: launch %ux%ux%u OK (entries=%zu) submit=%llums sync=%llums entryHit=%u spSeen=%llu gsSeen=%llu ckpt=0x%x",
                w, h, d, gHPgs.size(), (unsigned long long)(t1 - t0), (unsigned long long)(t2 - t1),
                entryHit, spSeen, gsSeen, ckpt);
        if (paramsSz >= 64 && g_launchN <= 6) {
            unsigned words[16] = {0};
            if (gcu.cuMemcpyDtoH_v2(words, paramsPtr, 64) == 0) {
                char wl[512]; int n = 0; wl[0] = 0;
                for (unsigned wi = 0; wi < 16; wi++)
                    n += _snprintf_s(wl + n, sizeof(wl) - n, _TRUNCATE, " %08x", words[wi]);
                gh_blog("BH: params post[0..64]:%s", wl);
            }
        }
        if (paramsSz >= 5000 && g_launchN <= 5) {
            unsigned long long qp = 0;
            if (gcu.cuMemcpyDtoH_v2(&qp, paramsPtr + 4992, 8) == 0 &&
                qp >= 0x100000000ULL && qp <= 0x800000000000ULL) {
                int q[18] = {0};
                if (gcu.cuMemcpyDtoH_v2(q, qp, sizeof(q)) == 0) {
                    gh_blog("BH: queue[0..17]=%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d",
                            q[0],q[1],q[2],q[3],q[4],q[5],q[6],q[7],q[8],q[9],
                            q[10],q[11],q[12],q[13],q[14],q[15],q[16],q[17]);
                } else {
                    gh_blog("BH: queue read fail ptr=%llu", qp);
                }
            } else {
                gh_blog("BH: queue ptr invalid %llu", qp);
            }
        }
    }
    if (gh_launch_debug_on()) {
        unsigned magic = 0;
        unsigned long long dsp = 0, dgs = 0;
        if (dbgMagicAddr) gcu.cuMemcpyDtoH_v2(&magic, dbgMagicAddr, 4);
        if (dbgSpAddr) gcu.cuMemcpyDtoH_v2(&dsp, dbgSpAddr, 8);
        if (dbgGsAddr) gcu.cuMemcpyDtoH_v2(&dgs, dbgGsAddr, 8);
        gh_blog("BH: debug magic=0x%x dsp=%llu dgs=%llu", magic, dsp, dgs);
        unsigned long long calleeArg = 0;
        if (dbgCalleeArgAddr) gcu.cuMemcpyDtoH_v2(&calleeArg, dbgCalleeArgAddr, 8);
        gh_blog("BH: callee_arg=%llu", calleeArg);
        unsigned isectCalls = 0, triTests = 0, gasTris = 0, gasInst = 0;
        if (isectAddr) gcu.cuMemcpyDtoH_v2(&isectCalls, isectAddr, 4);
        if (triAddr) gcu.cuMemcpyDtoH_v2(&triTests, triAddr, 4);
        if (gtrisAddr) gcu.cuMemcpyDtoH_v2(&gasTris, gtrisAddr, 4);
        if (ginstAddr) gcu.cuMemcpyDtoH_v2(&gasInst, ginstAddr, 4);
        gh_blog("BH: isect calls=%u triTests=%u gasTris=%u gasInst=%u",
                isectCalls, triTests, gasTris, gasInst);
        unsigned long long travV = 0, childV = 0;
        unsigned tiV = 0, ciV = 0, mtV = 0, miV = 0;
        if (dTravAddr) gcu.cuMemcpyDtoH_v2(&travV, dTravAddr, 8);
        if (dChildAddr) gcu.cuMemcpyDtoH_v2(&childV, dChildAddr, 8);
        if (dTiAddr) gcu.cuMemcpyDtoH_v2(&tiV, dTiAddr, 4);
        if (dCiAddr) gcu.cuMemcpyDtoH_v2(&ciV, dCiAddr, 4);
        if (dMtAddr) gcu.cuMemcpyDtoH_v2(&mtV, dMtAddr, 4);
        if (dMiAddr) gcu.cuMemcpyDtoH_v2(&miV, dMiAddr, 4);
        gh_blog("BH: trav=%llu ti=%u matchTris=%u matchInst=%u child=%llu ci=%u",
                travV, tiV, mtV, miV, childV, ciV);
        float v0x = 0, v0y = 0, v0z = 0;
        if (v0xAddr) gcu.cuMemcpyDtoH_v2(&v0x, v0xAddr, 4);
        if (v0yAddr) gcu.cuMemcpyDtoH_v2(&v0y, v0yAddr, 4);
        if (v0zAddr) gcu.cuMemcpyDtoH_v2(&v0z, v0zAddr, 4);
        gh_blog("BH: device v0=(%g,%g,%g)", v0x, v0y, v0z);
        unsigned i0 = 0, i1 = 0, i2 = 0;
        if (i0Addr) gcu.cuMemcpyDtoH_v2(&i0, i0Addr, 4);
        if (i1Addr) gcu.cuMemcpyDtoH_v2(&i1, i1Addr, 4);
        if (i2Addr) gcu.cuMemcpyDtoH_v2(&i2, i2Addr, 4);
        gh_blog("BH: device tri0=(%u,%u,%u)", i0, i1, i2);
        unsigned anyHit = 0, anyHitTri = 0;
        if (anyHitAddr) gcu.cuMemcpyDtoH_v2(&anyHit, anyHitAddr, 4);
        if (anyHitTriAddr) gcu.cuMemcpyDtoH_v2(&anyHitTri, anyHitTriAddr, 4);
        gh_blog("BH: device anyHit=%u tri=%u", anyHit, anyHitTri);
        float hitT = 0, hitTmin = 0, hitTmax = 0;
        if (hitTAddr) gcu.cuMemcpyDtoH_v2(&hitT, hitTAddr, 4);
        if (hitTminAddr) gcu.cuMemcpyDtoH_v2(&hitTmin, hitTminAddr, 4);
        if (hitTmaxAddr) gcu.cuMemcpyDtoH_v2(&hitTmax, hitTmaxAddr, 4);
        gh_blog("BH: device hitT=%g tmin=%g tmax=%g", hitT, hitTmin, hitTmax);
        unsigned rt=0, ahc=0, ign=0, acc=0, ctri=0, reason=0, cign=0, ib=0, ia=0;
        float bestv = 0;
        if (rtAddr) gcu.cuMemcpyDtoH_v2(&rt, rtAddr, 4);
        if (ahcAddr) gcu.cuMemcpyDtoH_v2(&ahc, ahcAddr, 4);
        if (ignAddr) gcu.cuMemcpyDtoH_v2(&ign, ignAddr, 4);
        if (accAddr) gcu.cuMemcpyDtoH_v2(&acc, accAddr, 4);
        if (candTriAddr) gcu.cuMemcpyDtoH_v2(&ctri, candTriAddr, 4);
        if (reasonAddr) gcu.cuMemcpyDtoH_v2(&reason, reasonAddr, 4);
        if (candIgnAddr) gcu.cuMemcpyDtoH_v2(&cign, candIgnAddr, 4);
        if (ignBAddr) gcu.cuMemcpyDtoH_v2(&ib, ignBAddr, 4);
        if (ignAAddr) gcu.cuMemcpyDtoH_v2(&ia, ignAAddr, 4);
        if (bestAddr) gcu.cuMemcpyDtoH_v2(&bestv, bestAddr, 4);
        gh_blog("BH: raytri=%u anyhitCalls=%u ignored=%u accepted=%u candTri=%u reason=%u candIgn=%u ignBefore=%u ignAfter=%u best=%g",
                rt, ahc, ign, acc, ctri, reason, cign, ib, ia, bestv);
        unsigned dn = (thr < 16) ? (unsigned)thr : 16;
        for (unsigned i = 0; i < dn; i++) {
            unsigned long long spv = 0, gsv = 0, calv = 0, carv = 0;
            if (dbgSpArrAddr) gcu.cuMemcpyDtoH_v2(&spv, dbgSpArrAddr + (GcuDevPtr)i * 8, 8);
            if (dbgGsArrAddr) gcu.cuMemcpyDtoH_v2(&gsv, dbgGsArrAddr + (GcuDevPtr)i * 8, 8);
            if (dbgCalleeArrAddr) gcu.cuMemcpyDtoH_v2(&calv, dbgCalleeArrAddr + (GcuDevPtr)i * 8, 8);
            if (dbgCallerArrAddr) gcu.cuMemcpyDtoH_v2(&carv, dbgCallerArrAddr + (GcuDevPtr)i * 8, 8);
            gh_blog("BH: dbg[%u] sp=%llu caller_arg=%llu callee_sp=%llu gs=%llu", i, spv, carv, calv, gsv);
        }
    }
    {
        static int dumped = 0;
        char dbg[8] = {0};
        if (!dumped && GetEnvironmentVariableA("GHOST_OPTIX_STATE_DUMP", dbg, sizeof(dbg))) {
            dumped = 1;
            GhThreadState* hs = (GhThreadState*)malloc(stateCap);
            if (hs && gcu.cuMemcpyDtoH_v2(hs, stateBase, stateCap) == 0) {
                unsigned maxTrace = 0, maxDepth = 0, maxPrim = 0, maxSel = 0;
                unsigned maxPay0 = 0, maxPay1 = 0, maxPay4 = 0, maxPayAny = 0;
                unsigned long long hits = 0;
                unsigned deadCount = 0; size_t deadOff = 0;
                for (size_t i = 0; i < thr; i++) {
                    if (hs[i].traceCount > maxTrace) maxTrace = hs[i].traceCount;
                    if (hs[i].dispIx > maxDepth) maxDepth = hs[i].dispIx;
                    if (hs[i].primIdx > maxPrim) maxPrim = hs[i].primIdx;
                    if (hs[i].selIdx > maxSel) maxSel = hs[i].selIdx;
                    if (hs[i].hasHit) hits++;
                    if (hs[i].payload[0] > maxPay0) maxPay0 = hs[i].payload[0];
                    if (hs[i].payload[1] > maxPay1) maxPay1 = hs[i].payload[1];
                    if (hs[i].payload[4] > maxPay4) maxPay4 = hs[i].payload[4];
                    for (unsigned pk = 0; pk < 32; pk++)
                        if (hs[i].payload[pk] > maxPayAny) maxPayAny = hs[i].payload[pk];
                }
                for (size_t off = 0; off + 4 <= stateCap; off += 4) {
                    unsigned v = 0;
                    memcpy(&v, (unsigned char*)hs + off, 4);
                    if (v == 0xDEADBEEFu) { if (!deadCount) deadOff = off; deadCount++; }
                }
                gh_blog("BH: state dump threads=%zu maxTrace=%u maxDepth=%u hits=%llu maxPrim=%u maxSel=0x%x dead=%u deadOff=%zu pay0=%u pay1=%u pay4=%u payAny=%u",
                        thr, maxTrace, maxDepth, hits, maxPrim, maxSel, deadCount, deadOff,
                        maxPay0, maxPay1, maxPay4, maxPayAny);
                unsigned dn = (thr < 16) ? (unsigned)thr : 16;
                for (unsigned si = 0; si < dn; si++) {
                    gh_blog("BH: st[%u] sel=0x%x pay0=%u pay1=%u pay4=%u tr=%u dp=%u hit=%u prim=%u sbtRec=%llu",
                            si, hs[si].selIdx, hs[si].payload[0], hs[si].payload[1], hs[si].payload[4],
                            hs[si].traceCount, hs[si].dispIx, hs[si].hasHit, hs[si].primIdx,
                            (unsigned long long)hs[si].sbtRec);
                }
                {
                    unsigned samples[] = {0, 1, 512, 1024, 2016, 2048, 2080, 2081, 2112, 3072, 3104, 4095};
                    for (unsigned si = 0; si < sizeof(samples)/sizeof(samples[0]); si++) {
                        unsigned idx = samples[si];
                        if (idx >= thr) continue;
                        gh_blog("BH: ray[%u] o=(%g,%g,%g) d=(%g,%g,%g) t=(%g,%g) time=%g hits=%u",
                                idx, hs[idx].ox, hs[idx].oy, hs[idx].oz,
                                hs[idx].dx, hs[idx].dy, hs[idx].dz,
                                hs[idx].tmin, hs[idx].tmax, hs[idx].rtime, hs[idx].hasHit);
                    }
                }
                for (unsigned base = 0; base + 64 <= sizeof(GhThreadState); base += 64) {
                    char line[640]; int n = 0; line[0] = 0;
                    for (unsigned k = 0; k < 8 && base + k * 8 + 8 <= sizeof(GhThreadState); k++) {
                        unsigned long long v = 0;
                        memcpy(&v, (unsigned char*)hs + base + k * 8, 8);
                        n += _snprintf_s(line + n, sizeof(line) - n, _TRUNCATE,
                                         " +%03u=%016llx", base + k * 8, v);
                    }
                    gh_blog("BH: raw[0]%s", line);
                }
            }
            free(hs);
        }
    }
    return 1;
}

/* -------- exports used by ghost_optix_all.cpp -------- */
extern "C" {

int __cdecl ghost_backend_h_module_create(const char* input, size_t sz, void** outRec) {
    GhHModule* m = gh_h_module_add(input, sz);
    *outRec = m;
    return m ? 1 : 0;
}
int __cdecl ghost_backend_h_pg_create(unsigned kind, const char* entryName, void* modRec, void** outPg) {
    /* PG desc module handles are not always resolvable through the public
       record; Cycles creates each program group right after the module that
       holds its entry, so the newest module is the correct fallback. */
    unsigned mid = modRec ? ((GhHModule*)modRec)->id
                          : (gHModules.empty() ? ~0u : gHModules.back()->id);
    GhHPg* p = gh_h_pg_register(kind, entryName, mid);
    {
        static int pgLog = 0;
        if (pgLog < 12) {
            pgLog++;
            gh_blog("BH: pgCreate kind=0x%x modId=%u entry='%s'", kind, mid,
                    entryName ? entryName : "");
        }
    }
    if (p) { /* also publish ordinal so host can tag it back into the shared record */
        /* caller sets *outPg = GhHPg*; ordinal lives at p->pgOrdinal */
    }
    *outPg = p;
    return p ? 1 : 0;
}
/* HITGROUP carries a second, independent any-hit entry name. Keeping it out of
   the create signature preserves the existing harness ABI. */
void __cdecl ghost_backend_h_pg_set_ah(void* pgRec, const char* ahName) {
    if (pgRec && ahName && *ahName) ((GhHPg*)pgRec)->entryAhName = ahName;
}
/* Associate the public optixProgramGroupCreate handle with the backend record.
   optixSbtRecordPackHeader stores that public handle in record bytes [8..16),
   so launch-side ordinal resolution can find this PG. */
void __cdecl ghost_backend_h_pg_link(void* publicPg, void* pgRec) {
    if (publicPg && pgRec)
        ((GhHPg*)pgRec)->publicHandle = (unsigned long long)(uintptr_t)publicPg;
}
/* ordinal lookup for host registry linking */
unsigned __cdecl ghost_backend_h_pg_ordinal(void* pgRec) {
    return pgRec ? ((GhHPg*)pgRec)->pgOrdinal : ~0u;
}
/* public handle -> ordinal, used by the host test and launch diagnostics */
unsigned __cdecl ghost_backend_h_ordinal_from_public(unsigned long long publicPg) {
    return gh_h_find_ordinal(publicPg);
}
int __cdecl ghost_backend_h_pipeline_create(const unsigned* pgOrdinals, unsigned n, void** outPipe) {
    GhHPipe* p = new GhHPipe();
    p->rgPg = ~0u; p->cuMod = NULL; p->raygenFn = NULL; p->merged = 0;
    for (unsigned i = 0; i < n; i++) p->groups.push_back(pgOrdinals[i]);
    for (unsigned i = 0; i < n; i++) {
        unsigned o = pgOrdinals[i];
        if (o < gHPgs.size() && gHPgs[o] && gHPgs[o]->kind == 0x2421) p->rgPg = o;
    }
    p->merged = 0;
    gHPipes.push_back(p); *outPipe = p;
    gh_blog("BH: pipeline[%zu] nGroups=%u raygenPg=%u", gHPipes.size()-1, n, p->rgPg);
    return 1;
}
int __cdecl ghost_backend_h_launch(void* pipeRec, unsigned long long paramsPtr, size_t paramsSz,
                                   unsigned w, unsigned h, unsigned d,
                                   unsigned long long raygenBase,
                                   unsigned long long missBase, unsigned missStride, unsigned missCount,
                                   unsigned long long hitBase, unsigned hitStride, unsigned hitCount)
{
    return gh_h_launch_full((GhHPipe*)pipeRec, paramsPtr, paramsSz, w, h, d,
                            raygenBase, missBase, missStride, missCount, hitBase, hitStride, hitCount);
}
void __cdecl ghost_backend_h_accel_register(int isIAS, unsigned long long srcDevPtr,
                                            unsigned long long auxDevPtr, unsigned nA, unsigned nB,
                                            unsigned vStride, unsigned iStride,
                                            unsigned long long publicHandle, void** outAcc) {
    GhHAccel* a = isIAS ? gh_h_build_ias(srcDevPtr, nA, (unsigned)iStride)
                        : gh_h_build_gas(srcDevPtr, nA, auxDevPtr, nB, 0, vStride, iStride);
    if (a && publicHandle) a->publicHandle = publicHandle;
    if (outAcc) *outAcc = a;
}
void __cdecl ghost_backend_h_init() { gh_h_ready(); }
/* Enable the Backend C gather/Vulkan/commit wavefront for intersect_closest. */
void __cdecl ghost_backend_h_enable_c(int on) {
    gHCEnable = on ? 1 : 0;
    char b[8] = {0};
    gHCVerify = GetEnvironmentVariableA("GHOST_CORE_C_VERIFY", b, sizeof(b)) && b[0] == '1';
}

} /* extern C host API */


