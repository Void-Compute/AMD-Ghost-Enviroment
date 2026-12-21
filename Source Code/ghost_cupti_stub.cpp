/*
   GHOST CUPTI Stub v1.0
   SPDX-License-Identifier: AGPL-3.0-or-later
   
   Drop-in replacement for cupti64_2025.1.0.dll.
   Exports all 189 functions as no-ops returning CUPTI_SUCCESS (0).
   Prevents Error 103 (cudaErrorSoftwareValidityNotEstablished) by
   never actually initializing CUPTI profiling.
*/
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

/* CUPTI result codes */
#define CUPTI_SUCCESS 0
#define CUPTI_ERROR_NOT_INITIALIZED 15

/* All exported functions return CUPTI_SUCCESS (0) by default.
   Functions that return version info return realistic values. */

/* Version / error string functions */
extern "C" __declspec(dllexport) int cuptiGetVersion(unsigned int* version) {
    if (version) *version = 24; /* CUPTI API version 24 for CUDA 12.8 */
    return CUPTI_SUCCESS;
}

extern "C" __declspec(dllexport) int cuptiGetResultString(int result, const char** str) {
    if (str) *str = "CUPTI_SUCCESS";
    return CUPTI_SUCCESS;
}

extern "C" __declspec(dllexport) int cuptiGetErrorMessage(int result, const char** str) {
    if (str) *str = "No error";
    return CUPTI_SUCCESS;
}

extern "C" __declspec(dllexport) int cuptiGetLastError(void) {
    return CUPTI_SUCCESS;
}

extern "C" __declspec(dllexport) int cuptiGetTimestamp(unsigned long long* timestamp) {
    if (timestamp) {
        LARGE_INTEGER li;
        QueryPerformanceCounter(&li);
        *timestamp = (unsigned long long)li.QuadPart;
    }
    return CUPTI_SUCCESS;
}

/* --- Activity API --- */
extern "C" __declspec(dllexport) int cuptiActivityConfigurePCSampling(void* a, void* b) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityConfigureUnifiedMemoryCounter(void* a, int b) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityDisable(int kind) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityDisableContext(void* ctx, int kind) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityEnable(int kind) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityEnableAllSyncRecords(int e) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityEnableAndDump(int kind) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityEnableBufferSummary(int e) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityEnableContext(void* ctx, int kind) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityEnableDeviceGraph(int e) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityEnableDriverApi(int e) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityEnableHWTrace(int e) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityEnableLatencyTimestamps(int e) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityEnableLaunchAttributes(int e) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityEnableRawTimestamps(int e) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityEnableRuntimeApi(int e) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityFlush(void* ctx, unsigned int streamId, unsigned int flag) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityFlushAll(unsigned int flag) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityFlushPeriod(unsigned long long period) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityGetAttribute(int attr, size_t* sz, void* val) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityGetNextRecord(void* buf, size_t sz, void** rec) { return CUPTI_ERROR_NOT_INITIALIZED; }
extern "C" __declspec(dllexport) int cuptiActivityGetNumDroppedRecords(void* ctx, unsigned int sid, size_t* dropped) { if (dropped) *dropped = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityPopExternalCorrelationId(int kind, unsigned long long* id) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityPushExternalCorrelationId(int kind, unsigned long long id) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityRegisterCallbacks(void* a, void* b) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivityRegisterTimestampCallback(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiActivitySetAttribute(int attr, size_t* sz, void* val) { return CUPTI_SUCCESS; }

/* --- Device support --- */
extern "C" __declspec(dllexport) int cuptiComputeCapabilitySupported(int major, int minor, int* supported) { if (supported) *supported = 1; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiDeviceEnumEventDomains(int dev, size_t* sz, void* domains) { if (sz) *sz = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiDeviceEnumMetrics(int dev, size_t* sz, void* metrics) { if (sz) *sz = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiDeviceGetAttribute(int dev, int attr, size_t* sz, void* val) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiDeviceGetChipName(int dev, const char** name) { if (name) *name = "GH100"; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiDeviceGetEventDomainAttribute(int dev, void* domain, int attr, size_t* sz, void* val) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiDeviceGetNumEventDomains(int dev, unsigned int* num) { if (num) *num = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiDeviceGetNumMetrics(int dev, unsigned int* num) { if (num) *num = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiDeviceSupported(int dev, int* supported) { if (supported) *supported = 1; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiDeviceVirtualizationMode(int dev, int* mode) { if (mode) *mode = 0; return CUPTI_SUCCESS; }

/* --- Callback API --- */
extern "C" __declspec(dllexport) int cuptiDisableKernelReplayMode(void* ctx) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiDisableLibcuda(void) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiDisableNonOverlappingMode(void) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEnableAllDomains(int enable, void* subscriber) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEnableCallback(int enable, void* subscriber, int domain, int cbid) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEnableCigMode(int e) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEnableDomain(int enable, void* subscriber, int domain) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEnableKernelReplayMode(void* ctx) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEnableNonOverlappingMode(void) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiSubscribe(void** subscriber, void* callback, void* userdata) { if (subscriber) *subscriber = (void*)0x1; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiSupportedDomains(size_t* sz, void* domains) { if (sz) *sz = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiUnsubscribe(void* subscriber) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetCallbackName(int domain, int cbid, const char** name) { if (name) *name = "unknown"; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetCallbackState(int* enable, void* subscriber, int domain, int cbid) { if (enable) *enable = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetGlobalCallbackState(int* enable) { if (enable) *enable = 0; return CUPTI_SUCCESS; }

/* --- Event API --- */
extern "C" __declspec(dllexport) int cuptiEnumEventDomains(size_t* sz, void* domains) { if (sz) *sz = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEnumMetrics(size_t* sz, void* metrics) { if (sz) *sz = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventDomainEnumEvents(void* domain, size_t* sz, void* events) { if (sz) *sz = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventDomainGetAttribute(void* domain, int attr, size_t* sz, void* val) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventDomainGetNumEvents(void* domain, unsigned int* num) { if (num) *num = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGetAttribute(void* event, int attr, size_t* sz, void* val) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGetIdFromName(int dev, const char* name, void* event) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupAddEvent(void* group, void* event) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupCreate(void* ctx, void** group, unsigned int flags) { if (group) *group = (void*)0x1; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupDestroy(void* group) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupDisable(void* group) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupEnable(void* group) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupGetAttribute(void* group, int attr, size_t* sz, void* val) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupReadAllEvents(void* group, int flags, void* buf, size_t* sz, void* events, size_t* esz) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupReadEvent(void* group, int flags, void* event, size_t* sz, void* buf) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupRemoveAllEvents(void* group) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupRemoveEvent(void* group, void* event) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupResetAllEvents(void* group) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupSetAttribute(void* group, int attr, size_t sz, void* val) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupSetDisable(void* set) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupSetEnable(void* set) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupSetsCreate(void* ctx, size_t sz, void* ids, void** sets) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiEventGroupSetsDestroy(void* sets) { return CUPTI_SUCCESS; }

/* --- Misc / Finalize / State --- */
extern "C" __declspec(dllexport) int cuptiFinalize(void) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetAutoBoostState(void* ctx, int* state) { if (state) *state = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetContextId(void* ctx, unsigned int* id) { if (id) *id = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetCubinCrc(void* a, void* b) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetDeviceId(void* ctx, unsigned int* id) { if (id) *id = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetGraphExecId(void* a, unsigned long long* id) { if (id) *id = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetGraphId(void* a, unsigned int* id) { if (id) *id = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetGraphNodeId(void* a, unsigned long long* id) { if (id) *id = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetNumContexts(unsigned int* num) { if (num) *num = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetNumEventDomains(unsigned int* num) { if (num) *num = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetNumMetrics(unsigned int* num) { if (num) *num = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetRecommendedBufferSize(size_t* sz) { if (sz) *sz = 8*1024*1024; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetSassToSourceCorrelation(void* a, void* b) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetStreamId(void* ctx, void* stream, unsigned int* id) { if (id) *id = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetStreamIdEx(void* ctx, void* stream, int perThread, unsigned int* id) { if (id) *id = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiGetThreadIdType(int* type) { if (type) *type = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiSetEventCollectionMode(void* ctx, int mode) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiSetThreadIdType(int type) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiStateQuery(void* a, void* b) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiKernelReplaySubscribeUpdate(void* a, void* b) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiRegisterComputeCrcCallback(void* a) { return CUPTI_SUCCESS; }

/* --- Metric API --- */
extern "C" __declspec(dllexport) int cuptiMetricCreateEventGroupSets(void* ctx, size_t sz, void* ids, void** sets) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiMetricEnumEvents(void* metric, size_t* sz, void* events) { if (sz) *sz = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiMetricEnumProperties(void* metric, size_t* sz, void* props) { if (sz) *sz = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiMetricGetAttribute(void* metric, int attr, size_t* sz, void* val) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiMetricGetIdFromName(int dev, const char* name, void* metric) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiMetricGetNumEvents(void* metric, unsigned int* num) { if (num) *num = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiMetricGetNumProperties(void* metric, unsigned int* num) { if (num) *num = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiMetricGetRequiredEventGroupSets(void* ctx, void* metric, void** sets) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiMetricGetValue(int dev, void* metric, size_t esz, void* eids, size_t vsz, void* vals, unsigned long long dur, void* out) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiMetricGetValue2(void* metric, size_t esz, void* eids, size_t vsz, void* vals, unsigned long long dur, void* out) { return CUPTI_SUCCESS; }

/* --- NVTX --- */
extern "C" __declspec(dllexport) int InitializeInjectionNvtx(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int InitializeInjectionNvtx2(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiNvtxInitialize(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiNvtxInitialize2(void* a) { return CUPTI_SUCCESS; }

/* --- PC Sampling --- */
extern "C" __declspec(dllexport) int cuptiPCSamplingDisable(void* ctx) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPCSamplingEnable(void* ctx) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPCSamplingGetConfigurationAttribute(void* ctx, void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPCSamplingGetData(void* ctx, void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPCSamplingGetNumStallReasons(void* ctx, unsigned int* num) { if (num) *num = 0; return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPCSamplingGetStallReasons(void* ctx, void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPCSamplingSetConfigurationAttribute(void* ctx, void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPCSamplingStart(void* ctx) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPCSamplingStop(void* ctx) { return CUPTI_SUCCESS; }

/* --- PM Sampling --- */
extern "C" __declspec(dllexport) int cuptiPmSamplingCounterDataGetSampleInfo(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPmSamplingCounterDataImageInitialize(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPmSamplingDecodeData(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPmSamplingDisable(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPmSamplingEnable(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPmSamplingGetCounterAvailability(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPmSamplingGetCounterDataInfo(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPmSamplingGetCounterDataSize(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPmSamplingSetConfig(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPmSamplingStart(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiPmSamplingStop(void* a) { return CUPTI_SUCCESS; }

/* --- Profiler API --- */
extern "C" __declspec(dllexport) int cuptiProfilerBeginPass(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerBeginSession(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerCounterDataImageCalculateScratchBufferSize(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerCounterDataImageCalculateSize(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerCounterDataImageInitialize(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerCounterDataImageInitializeScratchBuffer(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerDeInitialize(void) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerDeviceSupported(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerDisableProfiling(void) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerEnableProfiling(void) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerEndPass(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerEndSession(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerFlushCounterData(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerGetCounterAvailability(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerInitialize(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerIsPassCollected(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerPopRange(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerPushRange(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerSetConfig(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerUnsetConfig(void* a) { return CUPTI_SUCCESS; }

/* --- Profiler Host API --- */
extern "C" __declspec(dllexport) int cuptiProfilerHostConfigAddMetrics(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerHostDeinitialize(void) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerHostEvaluateToGpuValues(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerHostGetBaseMetrics(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerHostGetConfigImage(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerHostGetConfigImageSize(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerHostGetMaxNumHardwareMetricsPerPass(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerHostGetMetricProperties(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerHostGetNumOfPasses(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerHostGetRangeName(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerHostGetSubMetrics(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerHostGetSupportedChips(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiProfilerHostInitialize(void* a) { return CUPTI_SUCCESS; }

/* --- Range Profiler --- */
extern "C" __declspec(dllexport) int cuptiRangeProfilerCounterDataGetRangeInfo(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiRangeProfilerCounterDataImageInitialize(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiRangeProfilerDecodeData(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiRangeProfilerDisable(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiRangeProfilerEnable(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiRangeProfilerGetCounterDataInfo(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiRangeProfilerGetCounterDataSize(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiRangeProfilerPopRange(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiRangeProfilerPushRange(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiRangeProfilerSetConfig(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiRangeProfilerStart(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiRangeProfilerStop(void* a) { return CUPTI_SUCCESS; }

/* --- SASS Metrics --- */
extern "C" __declspec(dllexport) int cuptiSassMetricsDisable(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiSassMetricsEnable(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiSassMetricsFlushData(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiSassMetricsGetDataProperties(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiSassMetricsGetMetrics(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiSassMetricsGetNumOfMetrics(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiSassMetricsGetProperties(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiSassMetricsSetConfig(void* a) { return CUPTI_SUCCESS; }
extern "C" __declspec(dllexport) int cuptiSassMetricsUnsetConfig(void* a) { return CUPTI_SUCCESS; }

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}
