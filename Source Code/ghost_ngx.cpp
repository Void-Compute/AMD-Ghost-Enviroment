// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

/*
 * ghost_ngx.cpp - Ghost NGX core proxy (nvngx.dll / _nvngx.dll)
 *
 * Kit's Vulkan plugin (carb.graphics-vulkan.plugin.dll) resolves the NGX core
 * by name and requires two entry points that OptiScaler does not export:
 *
 *   NVSDK_NGX_VULKAN_Init_Common
 *   NVSDK_NGX_VULKAN_RequiredExtensions
 *
 * This DLL owns the NGX name, implements those two, and forwards the rest of
 * the ABI to OptiScaler.dll (or the legacy nvngx_opti.dll). It is deployed as
 * nvngx.dll/_nvngx.dll; Kit's signature verification is redirected by
 * void_shim to an app-shipped signed NGX DLL (no bundled signed decoy).
 * OptiScaler is loaded lazily on the first forwarded call; if it is missing
 * every entry point fails with a normal NGX error so Isaac keeps its
 * OptiX/OIDN denoiser instead of crashing.
 *
 * The proxy never bundles or links OptiScaler code. It only resolves exported
 * symbols by name at runtime.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdarg.h>
#include <wchar.h>

/* NVSDK_NGX_Result values (nvsdk_ngx_defs.h). Success is 1, not 0. */
#define GHOST_NGX_OK                 0x1
#define GHOST_NGX_FAIL_NOT_SUPPORTED 0xBAD00001
#define GHOST_NGX_FAIL_PLATFORM      0xBAD00002
#define GHOST_NGX_FAIL_NOT_INIT      0xBAD00007

static HMODULE g_self = nullptr;
static WCHAR   g_self_dir[MAX_PATH] = {};
static INIT_ONCE g_opti_once = INIT_ONCE_STATIC_INIT;
static HMODULE g_opti = nullptr;
static volatile LONG g_eval_ok_logged = 0;
static volatile LONG g_eval_fail_logged = 0;

/* ------------------------------------------------------------------ */
/* Logging: lifecycle only, plus first EvaluateFeature / first errors. */
/* %TEMP%\ghost_ngx.log keeps this readable even when the host app     */
/* directory is read-only.                                             */
/* ------------------------------------------------------------------ */
static void ngx_log(const char* fmt, ...)
{
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    if (n == 0 || n >= MAX_PATH)
        return;

    WCHAR path[MAX_PATH + 32];
    swprintf_s(path, L"%sghost_ngx.log", tmp);

    FILE* f = _wfopen(path, L"a");
    if (!f)
        return;

    SYSTEMTIME st;
    GetLocalTime(&st);
    fprintf(f, "[%02u:%02u:%02u.%03u] ", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);

    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);

    fputc('\n', f);
    fclose(f);
}

static void path_dirname(WCHAR* path)
{
    WCHAR* slash = wcsrchr(path, L'\\');
    if (slash != nullptr)
        *slash = L'\0';
}

/* ------------------------------------------------------------------ */
/* Lazy OptiScaler loader.                                            */
/*                                                                    */
/* Search order:                                                      */
/*   0. an OptiScaler.dll already in memory (see below)               */
/*   1. host executable directory (carpet-bombed copy + its INI)      */
/*   2. this proxy's directory                                        */
/*   3. bare name (default loader search / PATH)                      */
/*                                                                    */
/* Host-dir first matters when the proxy is loaded from System32:     */
/* OptiScaler reads OptiScaler.ini from *its own* directory, so we    */
/* must prefer the application copy that has DLSSEnabled=false.       */
/*                                                                    */
/* Step 0 is what keeps Ghost to ONE OptiScaler instance.  The       */
/* implicit Vulkan layer loads OptiScaler.dll at vkCreateInstance,   */
/* before the game creates its device, because OpenRR can only hook  */
/* vkCreateDevice from there.  That early copy is loaded under the   */
/* name OptiScaler.dll (a name OptiScaler recognises as a working    */
/* mode and enters its full init).  Loading a second copy from a     */
/* different directory here would double-hook NGX and Vulkan, so we  */
/* always reuse the already-loaded module first.  The old           */
/* nvngx_opti.dll name stays as a fallback for deployments that do   */
/* not use the Vulkan layer yet.                                     */
/* ------------------------------------------------------------------ */
static HMODULE ngx_find_loaded(void)
{
    HMODULE m = GetModuleHandleW(L"OptiScaler.dll");
    if (m == nullptr)
        m = GetModuleHandleW(L"nvngx_opti.dll");
    return m;
}

static bool ngx_try_load(const WCHAR* path)
{
    g_opti = LoadLibraryExW(path, nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (g_opti == nullptr)
    {
        ngx_log("OptiScaler load failed (%lu): %ls", GetLastError(), path);
        return false;
    }
    return true;
}

static bool ngx_try_load_dir(const WCHAR* dir)
{
    if (dir == nullptr || dir[0] == L'\0')
        return false;

    WCHAR path[MAX_PATH + 32];
    swprintf_s(path, L"%s\\OptiScaler.dll", dir);
    if (ngx_try_load(path))
        return true;

    swprintf_s(path, L"%s\\nvngx_opti.dll", dir);
    return ngx_try_load(path);
}

static BOOL CALLBACK ngx_load_opti(PINIT_ONCE, PVOID, PVOID*)
{
    /* Reuse the early layer-loaded module, if any. */
    g_opti = ngx_find_loaded();

    WCHAR exe[MAX_PATH] = {};
    DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    if (g_opti == nullptr && n > 0 && n < MAX_PATH)
    {
        path_dirname(exe);
        ngx_try_load_dir(exe);
    }

    if (g_opti == nullptr)
        ngx_try_load_dir(g_self_dir);

    if (g_opti == nullptr)
    {
        g_opti = LoadLibraryW(L"OptiScaler.dll");
        if (g_opti == nullptr)
            g_opti = LoadLibraryW(L"nvngx_opti.dll");
        if (g_opti == nullptr)
            ngx_log("OptiScaler unavailable (%lu); NGX calls will fail gracefully", GetLastError());
    }

    if (g_opti != nullptr)
    {
        WCHAR loaded[MAX_PATH] = {};
        GetModuleFileNameW(g_opti, loaded, MAX_PATH);
        ngx_log("OptiScaler loaded: %ls", loaded);
    }

    return TRUE;
}

static FARPROC ngx_proc(const char* name)
{
    InitOnceExecuteOnce(&g_opti_once, ngx_load_opti, nullptr, nullptr);
    if (g_opti == nullptr)
        return nullptr;

    FARPROC p = GetProcAddress(g_opti, name);
    if (p == nullptr)
        ngx_log("OptiScaler missing export: %s", name);
    return p;
}

/* Resolve once per entry point so per-frame EvaluateFeature has no lookup cost. */
#define NGX_RESOLVE(fn_type, fn_var, export_name) \
    static fn_type fn_var = nullptr;              \
    if (fn_var == nullptr)                        \
        fn_var = reinterpret_cast<fn_type>(ngx_proc(export_name)); \
    if (fn_var == nullptr)                        \
        return GHOST_NGX_FAIL_PLATFORM

static void ngx_log_init(const char* which, unsigned long long app_id, const void* instance,
                         const void* phys_dev, const void* device, const void* gipa,
                         const void* gdpa, int version, int result)
{
    ngx_log("%s appId=0x%llx inst=%p pd=%p dev=%p gipa=%d gdpa=%d ver=0x%x -> 0x%08X",
            which, app_id, instance, phys_dev, device,
            gipa != nullptr ? 1 : 0, gdpa != nullptr ? 1 : 0,
            (unsigned)version, (unsigned)result);
}

/* ------------------------------------------------------------------ */
/* Ghost-owned entry points                                           */
/* ------------------------------------------------------------------ */

/*
 * Kit calls this instead of Init/Init_Ext/Init_Ext2. Its argument order is
 * (appId, path, instance, physDev, device, GIPA, GDPA, featureInfo, version),
 * confirmed at Kit's call site. OptiScaler's Ext2 puts version before
 * featureInfo, so the last two arguments are swapped below.
 *
 * The final two slots are declared as raw 64-bit values on purpose: the
 * native core's Init_Common and the public SDK's Init_Ext2 disagree about
 * their order, and an SDK version is always a small integer while a
 * FeatureCommonInfo pointer is always a high user-space address. Detect the
 * layout at runtime instead of trusting one ABI.
 */
/* A real NGX FeatureCommonInfo pointer is 8-byte aligned and lives in the
 * user address space. An SDK version is a small integer (0x15 for NGX 1.5);
 * its upper 32 bits can be stack garbage, so never classify by magnitude
 * alone. */
static bool ngx_looks_like_pointer(unsigned long long v)
{
    return v >= 0x10000ULL && v < 0x0000800000000000ULL && (v & 0x7ULL) == 0;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_Init_Common(
    unsigned long long InApplicationId,
    const wchar_t* InApplicationDataPath,
    void* InInstance,
    void* InPhysicalDevice,
    void* InDevice,
    void* InGIPA,
    void* InGDPA,
    unsigned long long InLastA,
    unsigned long long InLastB)
{
    typedef int (__cdecl *FN_EXT2)(unsigned long long, const wchar_t*, void*, void*, void*,
                                   void*, void*, int, void*);
    typedef int (__cdecl *FN_EXT)(unsigned long long, const wchar_t*, void*, void*, void*,
                                  int, void*);
    typedef int (__cdecl *FN_INIT)(unsigned long long, const wchar_t*, void*, void*, void*, int);

    const bool a_ptr = ngx_looks_like_pointer(InLastA);
    const bool b_ptr = ngx_looks_like_pointer(InLastB);
    const unsigned int a32 = (unsigned int)InLastA;
    const unsigned int b32 = (unsigned int)InLastB;
    const bool a_ver = a32 > 0 && a32 <= 0x10000;
    const bool b_ver = b32 > 0 && b32 <= 0x10000;

    unsigned long long version = 0;
    void* feature_info = nullptr;
    const char* shape = "info,version";
    if (a_ptr && !b_ptr)
    {
        /* Documented Init_Common layout: featureInfo then version. */
        feature_info = reinterpret_cast<void*>(InLastA);
        version = b32 != 0 ? b32 : InLastB;
    }
    else if (!a_ptr && b_ptr)
    {
        /* Init_Ext2 layout: version then featureInfo. */
        version = a32 != 0 ? a32 : InLastA;
        feature_info = reinterpret_cast<void*>(InLastB);
        shape = "version,info";
    }
    else if (a_ver && !b_ver)
    {
        version = a32;
        feature_info = reinterpret_cast<void*>(InLastB);
        shape = "version,info*";
    }
    else
    {
        /* Both look like pointers or both look like integers. Kit passes the
           FeatureCommonInfo pointer, so treat the pointer-looking slot as
           info and the other as version. */
        if (a_ptr)
        {
            feature_info = reinterpret_cast<void*>(InLastA);
            version = b32;
        }
        else if (b_ptr)
        {
            version = a32;
            feature_info = reinterpret_cast<void*>(InLastB);
            shape = "version,info*";
        }
        else
        {
            /* No pointer at all (featureInfo left null): the documented
               Init_Common order puts the version last. */
            feature_info = reinterpret_cast<void*>(InLastA);
            version = b32;
            shape = "info,version*";
        }
    }

    static FN_EXT2 fn_ext2 = reinterpret_cast<FN_EXT2>(ngx_proc("NVSDK_NGX_VULKAN_Init_Ext2"));
    if (fn_ext2 != nullptr)
    {
        int r = fn_ext2(InApplicationId, InApplicationDataPath, InInstance, InPhysicalDevice,
                        InDevice, InGIPA, InGDPA, (int)version, feature_info);
        ngx_log("VkInitCommon args: lastA=0x%llx lastB=0x%llx shape=%s", InLastA, InLastB, shape);
        ngx_log_init("VkInitCommon->Ext2", InApplicationId, InInstance, InPhysicalDevice,
                     InDevice, InGIPA, InGDPA, (int)version, r);
        return r;
    }

    static FN_EXT fn_ext = reinterpret_cast<FN_EXT>(ngx_proc("NVSDK_NGX_VULKAN_Init_Ext"));
    if (fn_ext != nullptr)
    {
        int r = fn_ext(InApplicationId, InApplicationDataPath, InInstance, InPhysicalDevice,
                       InDevice, (int)version, feature_info);
        ngx_log_init("VkInitCommon->Ext", InApplicationId, InInstance, InPhysicalDevice,
                     InDevice, InGIPA, InGDPA, (int)version, r);
        return r;
    }

    static FN_INIT fn_init = reinterpret_cast<FN_INIT>(ngx_proc("NVSDK_NGX_VULKAN_Init"));
    if (fn_init != nullptr)
    {
        int r = fn_init(InApplicationId, InApplicationDataPath, InInstance, InPhysicalDevice,
                        InDevice, (int)version);
        ngx_log_init("VkInitCommon->Init", InApplicationId, InInstance, InPhysicalDevice,
                     InDevice, InGIPA, InGDPA, (int)version, r);
        return r;
    }

    ngx_log("VkInitCommon: OptiScaler has no Vulkan init export -> 0xBAD00002");
    return GHOST_NGX_FAIL_PLATFORM;
}

/*
 * Deprecated NGX extension query. Kit asks for it before init. The native FSR
 * path needs no VK_NVX_* extensions, and OptiScaler's config has
 * VulkanExtensionSpoofing=false, so answer with an empty set deliberately.
 */
extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_RequiredExtensions(
    unsigned int* OutInstanceExtCount,
    const char*** OutInstanceExts,
    unsigned int* OutDeviceExtCount,
    const char*** OutDeviceExts)
{
    if (OutInstanceExtCount != nullptr)
        *OutInstanceExtCount = 0;
    if (OutInstanceExts != nullptr)
        *OutInstanceExts = nullptr;
    if (OutDeviceExtCount != nullptr)
        *OutDeviceExtCount = 0;
    if (OutDeviceExts != nullptr)
        *OutDeviceExts = nullptr;

    ngx_log("VkRequiredExtensions -> 0 / 0 (no VK_NVX requirements)");
    return GHOST_NGX_OK;
}

/* ------------------------------------------------------------------ */
/* Vulkan forwarding                                                  */
/* ------------------------------------------------------------------ */

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_Init(
    unsigned long long InApplicationId, const wchar_t* InApplicationDataPath,
    void* InInstance, void* InPhysicalDevice, void* InDevice, int InSDKVersion)
{
    typedef int (__cdecl *FN)(unsigned long long, const wchar_t*, void*, void*, void*, int);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_Init");
    int r = fn(InApplicationId, InApplicationDataPath, InInstance, InPhysicalDevice, InDevice, InSDKVersion);
    ngx_log_init("VkInit", InApplicationId, InInstance, InPhysicalDevice, InDevice, nullptr, nullptr, InSDKVersion, r);
    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_Init_Ext(
    unsigned long long InApplicationId, const wchar_t* InApplicationDataPath,
    void* InInstance, void* InPhysicalDevice, void* InDevice, int InSDKVersion,
    void* InFeatureInfo)
{
    typedef int (__cdecl *FN)(unsigned long long, const wchar_t*, void*, void*, void*, int, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_Init_Ext");
    int r = fn(InApplicationId, InApplicationDataPath, InInstance, InPhysicalDevice, InDevice,
               InSDKVersion, InFeatureInfo);
    ngx_log_init("VkInitExt", InApplicationId, InInstance, InPhysicalDevice, InDevice, nullptr, nullptr, InSDKVersion, r);
    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_Init_Ext2(
    unsigned long long InApplicationId, const wchar_t* InApplicationDataPath,
    void* InInstance, void* InPhysicalDevice, void* InDevice,
    void* InGIPA, void* InGDPA, int InSDKVersion, void* InFeatureInfo)
{
    typedef int (__cdecl *FN)(unsigned long long, const wchar_t*, void*, void*, void*, void*, void*, int, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_Init_Ext2");
    int r = fn(InApplicationId, InApplicationDataPath, InInstance, InPhysicalDevice, InDevice,
               InGIPA, InGDPA, InSDKVersion, InFeatureInfo);
    ngx_log_init("VkInitExt2", InApplicationId, InInstance, InPhysicalDevice, InDevice, InGIPA, InGDPA, InSDKVersion, r);
    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_Init_ProjectID(
    const char* InProjectId, int InEngineType, const char* InEngineVersion,
    const wchar_t* InApplicationDataPath, void* InInstance, void* InPhysicalDevice,
    void* InDevice, int InSDKVersion, void* InFeatureInfo)
{
    typedef int (__cdecl *FN)(const char*, int, const char*, const wchar_t*, void*, void*, void*, int, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_Init_ProjectID");
    int r = fn(InProjectId, InEngineType, InEngineVersion, InApplicationDataPath, InInstance,
               InPhysicalDevice, InDevice, InSDKVersion, InFeatureInfo);
    ngx_log("VkInitProjectID(%s) -> 0x%08X", InProjectId != nullptr ? InProjectId : "?", (unsigned)r);
    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_Init_ProjectID_Ext(
    const char* InProjectId, int InEngineType, const char* InEngineVersion,
    const wchar_t* InApplicationDataPath, void* InInstance, void* InPhysicalDevice,
    void* InDevice, void* InGIPA, void* InGDPA, int InSDKVersion, void* InFeatureInfo)
{
    typedef int (__cdecl *FN)(const char*, int, const char*, const wchar_t*, void*, void*, void*, void*, void*, int, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_Init_ProjectID_Ext");
    int r = fn(InProjectId, InEngineType, InEngineVersion, InApplicationDataPath, InInstance,
               InPhysicalDevice, InDevice, InGIPA, InGDPA, InSDKVersion, InFeatureInfo);
    ngx_log("VkInitProjectIDExt(%s) -> 0x%08X", InProjectId != nullptr ? InProjectId : "?", (unsigned)r);
    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_Shutdown()
{
    typedef int (__cdecl *FN)();
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_Shutdown");
    int r = fn();
    ngx_log("VkShutdown -> 0x%08X", (unsigned)r);
    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_Shutdown1(void* InDevice)
{
    typedef int (__cdecl *FN)(void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_Shutdown1");
    int r = fn(InDevice);
    ngx_log("VkShutdown1 -> 0x%08X", (unsigned)r);
    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_GetParameters(void** OutParameters)
{
    typedef int (__cdecl *FN)(void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_GetParameters");
    return fn(OutParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_AllocateParameters(void** OutParameters)
{
    typedef int (__cdecl *FN)(void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_AllocateParameters");
    return fn(OutParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_GetCapabilityParameters(void** OutParameters)
{
    typedef int (__cdecl *FN)(void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_GetCapabilityParameters");
    int r = fn(OutParameters);
    ngx_log("VkGetCapabilityParameters -> 0x%08X", (unsigned)r);
    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_DestroyParameters(void* InParameters)
{
    typedef int (__cdecl *FN)(void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_DestroyParameters");
    return fn(InParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_PopulateParameters_Impl(void* InParameters)
{
    typedef int (__cdecl *FN)(void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_PopulateParameters_Impl");
    return fn(InParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_GetScratchBufferSize(
    int InFeatureId, const void* InParameters, size_t* OutSizeInBytes)
{
    typedef int (__cdecl *FN)(int, const void*, size_t*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_GetScratchBufferSize");
    int r = fn(InFeatureId, InParameters, OutSizeInBytes);
    ngx_log("VkGetScratchBufferSize(feature=%d, size=%llu) -> 0x%08X",
            InFeatureId, OutSizeInBytes != nullptr ? (unsigned long long)*OutSizeInBytes : 0ULL,
            (unsigned)r);
    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_CreateFeature(
    void* InCmdBuffer, int InFeatureID, void* InParameters, void** OutHandle)
{
    typedef int (__cdecl *FN)(void*, int, void*, void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_CreateFeature");
    int r = fn(InCmdBuffer, InFeatureID, InParameters, OutHandle);
    ngx_log("VkCreateFeature(feature=%d, handle=%p) -> 0x%08X",
            InFeatureID, OutHandle != nullptr ? *OutHandle : nullptr, (unsigned)r);
    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_CreateFeature1(
    void* InDevice, void* InCmdList, int InFeatureID, void* InParameters, void** OutHandle)
{
    typedef int (__cdecl *FN)(void*, void*, int, void*, void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_CreateFeature1");
    int r = fn(InDevice, InCmdList, InFeatureID, InParameters, OutHandle);
    ngx_log("VkCreateFeature1(feature=%d, handle=%p) -> 0x%08X",
            InFeatureID, OutHandle != nullptr ? *OutHandle : nullptr, (unsigned)r);
    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_ReleaseFeature(void* InHandle)
{
    typedef int (__cdecl *FN)(void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_ReleaseFeature");
    int r = fn(InHandle);
    ngx_log("VkReleaseFeature(%p) -> 0x%08X", InHandle, (unsigned)r);
    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_EvaluateFeature(
    void* InCmdList, const void* InFeatureHandle, void* InParameters, void* InCallback)
{
    typedef int (__cdecl *FN)(void*, const void*, void*, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_EvaluateFeature");

    int r = fn(InCmdList, InFeatureHandle, InParameters, InCallback);

    if (r != GHOST_NGX_OK)
    {
        /* Log the first few failures only; a broken per-frame call must not
           turn into per-frame file I/O. */
        if (InterlockedIncrement(&g_eval_fail_logged) <= 4)
            ngx_log("VkEvaluateFeature failed -> 0x%08X (handle=%p)", (unsigned)r, InFeatureHandle);
    }
    else if (InterlockedCompareExchange(&g_eval_ok_logged, 1, 0) == 0)
    {
        ngx_log("VkEvaluateFeature first success (handle=%p)", InFeatureHandle);
    }

    return r;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_GetFeatureRequirements(
    void* Instance, void* PhysicalDevice, void* FeatureDiscoveryInfo, void* OutSupported)
{
    typedef int (__cdecl *FN)(void*, void*, void*, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_VULKAN_GetFeatureRequirements");
    int r = fn(Instance, PhysicalDevice, FeatureDiscoveryInfo, OutSupported);
    ngx_log("VkGetFeatureRequirements -> 0x%08X supported=%d", (unsigned)r,
            OutSupported != nullptr ? *(int*)OutSupported : -1);
    return r;
}

/*
 * Ghost-owned on purpose. OptiScaler's implementation falls back to the
 * "original NVNGX" whenever it has a module handle, even with DLSS disabled.
 * Since OptiScaler's DllMain discovers Ghost's proxy as `nvngx.dll`, forwarding
 * these two entry points would bounce Ghost -> OptiScaler -> Ghost until the
 * stack dies. The config pins VulkanExtensionSpoofing=false, so the correct
 * answer is always zero extensions; answer here and never forward.
 */
extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_GetFeatureInstanceExtensionRequirements(
    void* FeatureDiscoveryInfo, uint32_t* OutExtensionCount, void** OutExtensionProperties)
{
    (void)FeatureDiscoveryInfo;
    if (OutExtensionCount != nullptr)
        *OutExtensionCount = 0;
    if (OutExtensionProperties != nullptr)
        *OutExtensionProperties = nullptr;

    static volatile LONG logged = 0;
    if (InterlockedCompareExchange(&logged, 1, 0) == 0)
        ngx_log("VkGetFeatureInstanceExtensionRequirements -> 0 (Ghost-owned)");
    return GHOST_NGX_OK;
}

extern "C" __declspec(dllexport) int NVSDK_NGX_VULKAN_GetFeatureDeviceExtensionRequirements(
    void* Instance, void* PhysicalDevice, void* FeatureDiscoveryInfo,
    uint32_t* OutExtensionCount, void** OutExtensionProperties)
{
    (void)Instance;
    (void)PhysicalDevice;
    (void)FeatureDiscoveryInfo;
    if (OutExtensionCount != nullptr)
        *OutExtensionCount = 0;
    if (OutExtensionProperties != nullptr)
        *OutExtensionProperties = nullptr;

    static volatile LONG logged = 0;
    if (InterlockedCompareExchange(&logged, 1, 0) == 0)
        ngx_log("VkGetFeatureDeviceExtensionRequirements -> 0 (Ghost-owned)");
    return GHOST_NGX_OK;
}

/* ------------------------------------------------------------------ */
/* D3D11 / D3D12 forwarding (same OptiScaler ABI, kept for parity)    */
/* ------------------------------------------------------------------ */

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_Init(
    unsigned long long InApplicationId, const wchar_t* InApplicationDataPath,
    void* InDevice, int InSDKVersion)
{
    typedef int (__cdecl *FN)(unsigned long long, const wchar_t*, void*, int);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_Init");
    return fn(InApplicationId, InApplicationDataPath, InDevice, InSDKVersion);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_Init_Ext(
    unsigned long long InApplicationId, const wchar_t* InApplicationDataPath,
    void* InDevice, int InSDKVersion, void* InFeatureInfo)
{
    typedef int (__cdecl *FN)(unsigned long long, const wchar_t*, void*, int, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_Init_Ext");
    return fn(InApplicationId, InApplicationDataPath, InDevice, InSDKVersion, InFeatureInfo);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_Init_ProjectID(
    const char* InProjectId, int InEngineType, const char* InEngineVersion,
    const wchar_t* InApplicationDataPath, void* InDevice, int InSDKVersion, void* InFeatureInfo)
{
    typedef int (__cdecl *FN)(const char*, int, const char*, const wchar_t*, void*, int, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_Init_ProjectID");
    return fn(InProjectId, InEngineType, InEngineVersion, InApplicationDataPath, InDevice,
              InSDKVersion, InFeatureInfo);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_Init_with_ProjectID(
    const char* InProjectId, int InEngineType, const char* InEngineVersion,
    const wchar_t* InApplicationDataPath, void* InDevice, void* InFeatureInfo, int InSDKVersion)
{
    typedef int (__cdecl *FN)(const char*, int, const char*, const wchar_t*, void*, void*, int);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_Init_with_ProjectID");
    return fn(InProjectId, InEngineType, InEngineVersion, InApplicationDataPath, InDevice,
              InFeatureInfo, InSDKVersion);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_Shutdown()
{
    typedef int (__cdecl *FN)();
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_Shutdown");
    return fn();
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_Shutdown1(void* InDevice)
{
    typedef int (__cdecl *FN)(void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_Shutdown1");
    return fn(InDevice);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_GetParameters(void** OutParameters)
{
    typedef int (__cdecl *FN)(void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_GetParameters");
    return fn(OutParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_AllocateParameters(void** OutParameters)
{
    typedef int (__cdecl *FN)(void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_AllocateParameters");
    return fn(OutParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_GetCapabilityParameters(void** OutParameters)
{
    typedef int (__cdecl *FN)(void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_GetCapabilityParameters");
    return fn(OutParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_DestroyParameters(void* InParameters)
{
    typedef int (__cdecl *FN)(void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_DestroyParameters");
    return fn(InParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_PopulateParameters_Impl(void* InParameters)
{
    typedef int (__cdecl *FN)(void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_PopulateParameters_Impl");
    return fn(InParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_GetScratchBufferSize(
    int InFeatureId, const void* InParameters, size_t* OutSizeInBytes)
{
    typedef int (__cdecl *FN)(int, const void*, size_t*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_GetScratchBufferSize");
    return fn(InFeatureId, InParameters, OutSizeInBytes);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_CreateFeature(
    void* InDevCtx, int InFeatureID, void* InParameters, void** OutHandle)
{
    typedef int (__cdecl *FN)(void*, int, void*, void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_CreateFeature");
    return fn(InDevCtx, InFeatureID, InParameters, OutHandle);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_EvaluateFeature(
    void* InDevCtx, const void* InFeatureHandle, void* InParameters, void* InCallback)
{
    typedef int (__cdecl *FN)(void*, const void*, void*, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_EvaluateFeature");
    return fn(InDevCtx, InFeatureHandle, InParameters, InCallback);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_ReleaseFeature(void* InHandle)
{
    typedef int (__cdecl *FN)(void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_ReleaseFeature");
    return fn(InHandle);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D11_GetFeatureRequirements(
    void* Adapter, void* FeatureDiscoveryInfo, void* OutSupported)
{
    typedef int (__cdecl *FN)(void*, void*, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D11_GetFeatureRequirements");
    return fn(Adapter, FeatureDiscoveryInfo, OutSupported);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_Init(
    unsigned long long InApplicationId, const wchar_t* InApplicationDataPath,
    void* InDevice, int InSDKVersion)
{
    typedef int (__cdecl *FN)(unsigned long long, const wchar_t*, void*, int);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_Init");
    return fn(InApplicationId, InApplicationDataPath, InDevice, InSDKVersion);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_Init_Ext(
    unsigned long long InApplicationId, const wchar_t* InApplicationDataPath,
    void* InDevice, int InSDKVersion, void* InFeatureInfo)
{
    typedef int (__cdecl *FN)(unsigned long long, const wchar_t*, void*, int, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_Init_Ext");
    return fn(InApplicationId, InApplicationDataPath, InDevice, InSDKVersion, InFeatureInfo);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_Init_ProjectID(
    const char* InProjectId, int InEngineType, const char* InEngineVersion,
    const wchar_t* InApplicationDataPath, void* InDevice, int InSDKVersion, void* InFeatureInfo)
{
    typedef int (__cdecl *FN)(const char*, int, const char*, const wchar_t*, void*, int, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_Init_ProjectID");
    return fn(InProjectId, InEngineType, InEngineVersion, InApplicationDataPath, InDevice,
              InSDKVersion, InFeatureInfo);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_Init_with_ProjectID(
    const char* InProjectId, int InEngineType, const char* InEngineVersion,
    const wchar_t* InApplicationDataPath, void* InDevice, void* InFeatureInfo, int InSDKVersion)
{
    typedef int (__cdecl *FN)(const char*, int, const char*, const wchar_t*, void*, void*, int);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_Init_with_ProjectID");
    return fn(InProjectId, InEngineType, InEngineVersion, InApplicationDataPath, InDevice,
              InFeatureInfo, InSDKVersion);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_Shutdown()
{
    typedef int (__cdecl *FN)();
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_Shutdown");
    return fn();
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_Shutdown1(void* InDevice)
{
    typedef int (__cdecl *FN)(void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_Shutdown1");
    return fn(InDevice);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_GetParameters(void** OutParameters)
{
    typedef int (__cdecl *FN)(void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_GetParameters");
    return fn(OutParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_AllocateParameters(void** OutParameters)
{
    typedef int (__cdecl *FN)(void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_AllocateParameters");
    return fn(OutParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_GetCapabilityParameters(void** OutParameters)
{
    typedef int (__cdecl *FN)(void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_GetCapabilityParameters");
    return fn(OutParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_DestroyParameters(void* InParameters)
{
    typedef int (__cdecl *FN)(void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_DestroyParameters");
    return fn(InParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_PopulateParameters_Impl(void* InParameters)
{
    typedef int (__cdecl *FN)(void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_PopulateParameters_Impl");
    return fn(InParameters);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_GetScratchBufferSize(
    int InFeatureId, const void* InParameters, size_t* OutSizeInBytes)
{
    typedef int (__cdecl *FN)(int, const void*, size_t*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_GetScratchBufferSize");
    return fn(InFeatureId, InParameters, OutSizeInBytes);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_CreateFeature(
    void* InCmdList, int InFeatureID, void* InParameters, void** OutHandle)
{
    typedef int (__cdecl *FN)(void*, int, void*, void**);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_CreateFeature");
    return fn(InCmdList, InFeatureID, InParameters, OutHandle);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_EvaluateFeature(
    void* InCmdList, const void* InFeatureHandle, void* InParameters, void* InCallback)
{
    typedef int (__cdecl *FN)(void*, const void*, void*, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_EvaluateFeature");
    return fn(InCmdList, InFeatureHandle, InParameters, InCallback);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_ReleaseFeature(void* InHandle)
{
    typedef int (__cdecl *FN)(void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_ReleaseFeature");
    return fn(InHandle);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_D3D12_GetFeatureRequirements(
    void* Adapter, void* FeatureDiscoveryInfo, void* OutSupported)
{
    typedef int (__cdecl *FN)(void*, void*, void*);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_D3D12_GetFeatureRequirements");
    return fn(Adapter, FeatureDiscoveryInfo, OutSupported);
}

extern "C" __declspec(dllexport) int NVSDK_NGX_UpdateFeature(const void* ApplicationId, int FeatureID)
{
    typedef int (__cdecl *FN)(const void*, int);
    NGX_RESOLVE(FN, fn, "NVSDK_NGX_UpdateFeature");
    return fn(ApplicationId, FeatureID);
}

/* ------------------------------------------------------------------ */
/* DLL entry                                                          */
/* ------------------------------------------------------------------ */

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    (void)lpvReserved;

    if (fdwReason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hinstDLL);
        g_self = hinstDLL;

        DWORD n = GetModuleFileNameW(hinstDLL, g_self_dir, MAX_PATH);
        if (n > 0 && n < MAX_PATH)
            path_dirname(g_self_dir);
    }

    return TRUE;
}
