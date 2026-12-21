// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

/*
   ghost_optix_backend_v.h — Backend V: full Vulkan RT host implementation.

   Rewritten 2026-10-12 (autonomous pass). Every Vulkan constant below is
   value-verified against the local vkspec.pdf (1.4.364 w/ all extensions)
   via tools/check_vk_consts.py — do NOT add unverified constants.

   Design contract (see BACKEND_V_IMPLEMENTATION_PLAN.md):
   - Real Vulkan device on the (AMD) GPU, VK_KHR_acceleration_structure +
     VK_KHR_ray_query, dynamic binding of every entry point.
   - Accel builds consume real OptixBuildInput structs; geometry currently
     crosses CUDA->VK via a host bounce through the app's own loaded nvcuda.dll
     (ZLUDA) — zero-copy import is attempted when GHOST_CORE_V_INTEROP=1 and
     the driver stack supports it; every fallback is logged, never silent.
   - App PTX does NOT run under Vulkan. Per-program translation is phase-gated
     (GHOST_CORE_V_TRANSLATE); without it, launches return NOT_SUPPORTED loudly.
     `GHOST_CORE_V_PROBE=1` runs the embedded probe to validate the whole VK
     plumbing; `GHOST_CORE_V_SELFTEST=1` runs the 1-triangle RT selftest.
*/
#pragma once
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <math.h>
#include <vector>
#include <string>

extern void gh_blog(const char* fmt, ...);

/* ======================================================================
   1. VERIFIED VULKAN CONSTANTS (values: tools/vkconsts.json from vkspec.pdf)
   ====================================================================== */
enum {
    VK_SUCCESS = 0,
    VK_TRUE = 1,
    VK_FALSE = 0,
    VK_QUEUE_COMPUTE_BIT = 0x2,
    VK_SHARING_MODE_EXCLUSIVE = 0,
    VK_PIPELINE_BIND_POINT_COMPUTE = 1,

    /* sTypes — core */
    VK_STRUCTURE_TYPE_APPLICATION_INFO = 0,
    VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO = 1,
    VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO = 2,
    VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO = 3,
    VK_STRUCTURE_TYPE_SUBMIT_INFO = 4,
    VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO = 5,
    VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE = 6,
    VK_STRUCTURE_TYPE_FENCE_CREATE_INFO = 8,
    VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO = 11,
    VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO = 12,
    VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO = 16,
    VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO = 18,
    VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO = 29,
    VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO = 30,
    VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO = 32,
    VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO = 33,
    VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO = 34,
    VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET = 35,
    VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO = 39,
    VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO = 40,
    VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO = 42,
    VK_STRUCTURE_TYPE_MEMORY_BARRIER = 46,

    /* sTypes — extensions/core-1.1+ (verified) */
    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2 = 1000059000,
    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2 = 1000059001,
    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_PROPERTIES_2 = 1000059006,
    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES = 1000257000,
    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR = 1000150013,
    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAY_QUERY_FEATURES_KHR = 1000348013,
    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_PROPERTIES_KHR = 1000150014,
    VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR = 1000150006,
    VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_TRIANGLES_DATA_KHR = 1000150005,
    VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_AABBS_DATA_KHR = 1000150003,
    VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_INSTANCES_DATA_KHR = 1000150004,
    VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR = 1000150000,
    VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR = 1000150020,
    VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_CREATE_INFO_KHR = 1000150017,
    VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_DEVICE_ADDRESS_INFO_KHR = 1000150002,
    VK_STRUCTURE_TYPE_COPY_ACCELERATION_STRUCTURE_INFO_KHR = 1000150010,
    VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET_ACCELERATION_STRUCTURE_KHR = 1000150007,
    VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO = 1000244001,
    VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO = 1000072002,
    VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR = 1000073003,

    /* formats */
    VK_FORMAT_R32G32B32_SFLOAT = 106,
    VK_FORMAT_R32G32_SFLOAT = 103,
    VK_FORMAT_R16G16B16_SFLOAT = 90,
    VK_FORMAT_R16G16_SFLOAT = 83,
    VK_FORMAT_R16G16B16_SNORM = 85,
    VK_FORMAT_R16G16_SNORM = 78,

    /* index types */
    VK_INDEX_TYPE_UINT16 = 0,
    VK_INDEX_TYPE_UINT32 = 1,
    VK_INDEX_TYPE_NONE_KHR = 1000165000,

    /* AS enums */
    VK_GEOMETRY_TYPE_TRIANGLES_KHR = 0,
    VK_GEOMETRY_TYPE_AABBS_KHR = 1,
    VK_GEOMETRY_TYPE_INSTANCES_KHR = 2,
    VK_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL_KHR = 0,
    VK_ACCELERATION_STRUCTURE_TYPE_BOTTOM_LEVEL_KHR = 1,
    VK_BUILD_ACCELERATION_STRUCTURE_MODE_BUILD_KHR = 0,
    VK_BUILD_ACCELERATION_STRUCTURE_MODE_UPDATE_KHR = 1,
    VK_COPY_ACCELERATION_STRUCTURE_MODE_CLONE_KHR = 0,
    VK_COPY_ACCELERATION_STRUCTURE_MODE_COMPACT_KHR = 1,

    /* AS build flags */
    VK_BUILD_ACCELERATION_STRUCTURE_ALLOW_UPDATE_BIT_KHR = 0x1,
    VK_BUILD_ACCELERATION_STRUCTURE_ALLOW_COMPACTION_BIT_KHR = 0x2,
    VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_TRACE_BIT_KHR = 0x4,
    VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_BUILD_BIT_KHR = 0x8,

    /* geometry / instance flags */
    VK_GEOMETRY_OPAQUE_BIT_KHR = 0x1,
    VK_GEOMETRY_NO_DUPLICATE_ANY_HIT_INVOCATION_BIT_KHR = 0x2,
    VK_GEOMETRY_INSTANCE_TRIANGLE_FACING_CULL_DISABLE_BIT_KHR = 0x1,
    VK_GEOMETRY_INSTANCE_TRIANGLE_FLIP_FACING_BIT_KHR = 0x2,
    VK_GEOMETRY_INSTANCE_FORCE_OPAQUE_BIT_KHR = 0x4,
    VK_GEOMETRY_INSTANCE_FORCE_NO_OPAQUE_BIT_KHR = 0x8,

    /* buffer usage */
    VK_BUFFER_USAGE_TRANSFER_SRC_BIT = 0x1,
    VK_BUFFER_USAGE_TRANSFER_DST_BIT = 0x2,
    VK_BUFFER_USAGE_STORAGE_BUFFER_BIT = 0x20,
    VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT = 0x20000,
    VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR = 0x80000,
    VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_STORAGE_BIT_KHR = 0x100000,

    /* memory property flags */
    VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT = 0x1,
    VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT = 0x2,
    VK_MEMORY_PROPERTY_HOST_COHERENT_BIT = 0x4,

    /* descriptors / queries */
    VK_DESCRIPTOR_TYPE_STORAGE_BUFFER = 7,
    VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR = 1000150000,
    VK_QUERY_TYPE_ACCELERATION_STRUCTURE_COMPACTED_SIZE_KHR = 1000150000,
    VK_QUERY_RESULT_64_BIT = 0x1,
    VK_QUERY_RESULT_WAIT_BIT = 0x2,

    /* shader/pipeline */
    VK_SHADER_STAGE_COMPUTE_BIT = 0x20,
    VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT = 0x800,
    VK_PIPELINE_STAGE_TRANSFER_BIT = 0x1000,
    VK_PIPELINE_STAGE_ACCELERATION_STRUCTURE_BUILD_BIT_KHR = 0x2000000,
    VK_ACCESS_SHADER_READ_BIT = 0x20,
    VK_ACCESS_SHADER_WRITE_BIT = 0x40,
    VK_ACCESS_TRANSFER_READ_BIT = 0x800,
    VK_ACCESS_TRANSFER_WRITE_BIT = 0x1000,
    VK_ACCESS_ACCELERATION_STRUCTURE_READ_BIT_KHR = 0x200000,
    VK_ACCESS_ACCELERATION_STRUCTURE_WRITE_BIT_KHR = 0x400000,

    /* misc */
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT = 0x2,
    VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT = 0x2,
    VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT = 0x1,
    VK_QUEUE_FAMILY_IGNORED = ~0u,
};
static const uint64_t GHVK_WHOLE_SIZE = ~0ULL;
/* VK_MAKE_API_VERSION(0,1,2,0) — apiVersion word for instance creation */
#define GHVK_API_VERSION_1_2 ((1u << 22) | (2u << 12))

/* ======================================================================
   2. VULKAN STRUCTS — exact spec member order (Win64 ABI), dynamic binding
   ====================================================================== */
typedef void*   VkInstance;          typedef void* VkPhysicalDevice;
typedef void*   VkDevice;            typedef void* VkQueue;
typedef void*   VkCommandPool;       typedef void* VkCommandBuffer;
typedef void*   VkBuffer;            typedef void* VkDeviceMemory;
typedef void*   VkFence;             typedef int32_t VkResult, VkBool32;
typedef void*   VkShaderModule;      typedef void* VkPipelineLayout;
typedef void*   VkPipeline;          typedef void* VkDescriptorSetLayout;
typedef void*   VkDescriptorPool;    typedef void* VkDescriptorSet;
typedef void*   VkQueryPool;         typedef void* VkAccelerationStructureKHR;
typedef uint64_t VkDeviceAddress;    typedef uint64_t VkDeviceSize;

typedef struct { /* VkPhysicalDeviceFeatures — 55 VkBool32, fixed core layout (p.~606) */
    uint32_t f[55];
} GhVkPhysFeatures;
typedef struct { /* VkPhysicalDeviceMemoryProperties */
    uint32_t memoryTypeCount;
    struct { uint32_t propertyFlags; uint32_t heapIndex; } memoryTypes[32];
    uint32_t memoryHeapCount;
    struct { VkDeviceSize size; uint32_t flags; } memoryHeaps[16];
} GhVkMemProps;

typedef struct { uint32_t sType; void* pNext; uint32_t flags;             /* VkBaseInStructure-ish */ } GhVkBase;

typedef struct { /* VkApplicationInfo */
    uint32_t sType; const void* pNext; const char* pApplicationName; uint32_t applicationVersion;
    const char* pEngineName; uint32_t engineVersion; uint32_t apiVersion;
} GhVkApplicationInfo;
typedef struct { /* VkInstanceCreateInfo */
    uint32_t sType; const void* pNext; uint32_t flags;
    const GhVkApplicationInfo* pApplicationInfo;
    uint32_t enabledLayerCount; const char* const* ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char* const* ppEnabledExtensionNames;
} GhVkInstanceCreateInfo;
typedef struct { /* VkDeviceQueueCreateInfo */
    uint32_t sType; const void* pNext; uint32_t flags;
    uint32_t queueFamilyIndex; uint32_t queueCount; const float* pQueuePriorities;
} GhVkDeviceQueueCreateInfo;
typedef struct { /* VkDeviceCreateInfo */
    uint32_t sType; const void* pNext; uint32_t flags;
    uint32_t queueCreateInfoCount; const GhVkDeviceQueueCreateInfo* pQueueCreateInfos;
    uint32_t enabledLayerCount; const char* const* ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char* const* ppEnabledExtensionNames;
    const void* pEnabledFeatures;
} GhVkDeviceCreateInfo;

typedef struct { /* VkPhysicalDeviceFeatures2 */
    uint32_t sType; void* pNext; GhVkPhysFeatures features;
} GhVkPhysFeatures2;
typedef struct { /* VkPhysicalDeviceBufferDeviceAddressFeatures */
    uint32_t sType; void* pNext;
    VkBool32 bufferDeviceAddress, bufferDeviceAddressCaptureReplay, bufferDeviceAddressMultiDevice;
} GhVkBdaFeatures;
typedef struct { /* VkPhysicalDeviceAccelerationStructureFeaturesKHR */
    uint32_t sType; void* pNext;
    VkBool32 accelerationStructure, accelerationStructureCaptureReplay, accelerationStructureIndirectBuild,
             accelerationStructureHostCommands, descriptorBindingAccelerationStructureUpdateAfterBind;
} GhVkAsFeatures;
typedef struct { /* VkPhysicalDeviceRayQueryFeaturesKHR */
    uint32_t sType; void* pNext; VkBool32 rayQuery;
} GhVkRqFeatures;
typedef struct { /* VkPhysicalDeviceProperties2 header only (payload unused) */
    uint32_t sType; void* pNext; uint8_t payload[1024];
} GhVkPhysProps2;
typedef struct { /* VkPhysicalDeviceAccelerationStructurePropertiesKHR (spec p.5780) */
    uint32_t sType; void* pNext;
    uint64_t maxGeometryCount, maxInstanceCount, maxPrimitiveCount;
    uint32_t maxPerStageDescriptorAccelerationStructures;
    uint32_t maxPerStageDescriptorUpdateAfterBindAccelerationStructures;
    uint32_t maxDescriptorSetAccelerationStructures;
    uint32_t maxDescriptorSetUpdateAfterBindAccelerationStructures;
    uint32_t minAccelerationStructureScratchOffsetAlignment;
} GhVkAsProps;

typedef struct { /* VkQueueFamilyProperties */ uint32_t queueFlags; uint32_t queueCount;
    uint32_t timestampValidBits; uint32_t minImageTransferGranularity[3]; } GhVkQueueFam;

typedef struct { /* VkBufferCreateInfo */ uint32_t sType; const void* pNext; uint32_t flags;
    VkDeviceSize size; uint32_t usage; uint32_t sharingMode;
    uint32_t queueFamilyIndexCount; const uint32_t* pQueueFamilyIndices; } GhVkBufferCreateInfo;
typedef struct { /* VkMemoryRequirements */ VkDeviceSize size; VkDeviceSize alignment; uint32_t memoryTypeBits; } GhVkMemReq;
typedef struct { /* VkExportMemoryAllocateInfo */ uint32_t sType; const void* pNext; uint32_t handleTypes; } GhVkExportMemInfo;
typedef struct { /* VkMemoryAllocateInfo */ uint32_t sType; const void* pNext;
    VkDeviceSize allocationSize; uint32_t memoryTypeIndex; } GhVkMemAllocInfo;
typedef struct { /* VkMemoryGetWin32HandleInfoKHR */ uint32_t sType; const void* pNext;
    VkDeviceMemory memory; uint32_t handleType; } GhVkMemGetWin32;
typedef struct { /* VkBufferDeviceAddressInfo */ uint32_t sType; const void* pNext; VkBuffer buffer; } GhVkBufAddrInfo;
typedef struct { /* VkMappedMemoryRange */ uint32_t sType; const void* pNext;
    VkDeviceMemory memory; VkDeviceSize offset; VkDeviceSize size; } GhVkMappedRange;

typedef struct { /* VkCommandPoolCreateInfo */ uint32_t sType; const void* pNext; uint32_t flags;
    uint32_t queueFamilyIndex; } GhVkCmdPoolCreateInfo;
typedef struct { /* VkCommandBufferAllocateInfo */ uint32_t sType; const void* pNext;
    VkCommandPool commandPool; uint32_t level; uint32_t commandBufferCount; } GhVkCmdAllocInfo;
typedef struct { /* VkCommandBufferBeginInfo */ uint32_t sType; const void* pNext; uint32_t flags;
    const void* pInheritanceInfo; } GhVkCmdBeginInfo;
typedef struct { /* VkSubmitInfo */ uint32_t sType; const void* pNext;
    uint32_t waitSemaphoreCount; const void* pWaitSemaphores; const uint32_t* pWaitDstStageMask;
    uint32_t commandBufferCount; const VkCommandBuffer* pCommandBuffers;
    uint32_t signalSemaphoreCount; const void* pSignalSemaphores; } GhVkSubmitInfo;
typedef struct { /* VkFenceCreateInfo */ uint32_t sType; const void* pNext; uint32_t flags; } GhVkFenceCreateInfo;
typedef struct { /* VkMemoryBarrier */ uint32_t sType; const void* pNext;
    uint32_t srcAccessMask; uint32_t dstAccessMask; } GhVkMemBarrier;
typedef struct { /* VkBufferCopy */ VkDeviceSize srcOffset, dstOffset, size; } GhVkBufferCopy;

typedef struct { /* VkShaderModuleCreateInfo */ uint32_t sType; const void* pNext; uint32_t flags;
    size_t codeSize; const uint32_t* pCode; } GhVkShaderModuleCreateInfo;
typedef struct { /* VkPushConstantRange */ uint32_t stageFlags; uint32_t offset; uint32_t size; } GhVkPushRange;
typedef struct { /* VkPipelineLayoutCreateInfo */ uint32_t sType; const void* pNext; uint32_t flags;
    uint32_t setLayoutCount; const VkDescriptorSetLayout* pSetLayouts;
    uint32_t pushConstantRangeCount; const GhVkPushRange* pPushConstantRanges; } GhVkPipeLayoutCreateInfo;
typedef struct { /* VkPipelineShaderStageCreateInfo */ uint32_t sType; const void* pNext; uint32_t flags;
    uint32_t stage; VkShaderModule module; const char* pName; const void* pSpecializationInfo; } GhVkPipeStage;
typedef struct { /* VkComputePipelineCreateInfo */ uint32_t sType; const void* pNext; uint32_t flags;
    GhVkPipeStage stage; VkPipelineLayout layout; void* basePipelineHandle; int32_t basePipelineIndex; } GhVkComputePipeCreateInfo;
typedef struct { /* VkDescriptorSetLayoutBinding */ uint32_t binding; uint32_t descriptorType;
    uint32_t descriptorCount; uint32_t stageFlags; const void* pImmutableSamplers; } GhVkDescSetBind;
typedef struct { /* VkDescriptorSetLayoutCreateInfo */ uint32_t sType; const void* pNext; uint32_t flags;
    uint32_t bindingCount; const GhVkDescSetBind* pBindings; } GhVkDescSetLayoutCreateInfo;
typedef struct { /* VkDescriptorPoolSize */ uint32_t type; uint32_t descriptorCount; } GhVkDescPoolSize;
typedef struct { /* VkDescriptorPoolCreateInfo */ uint32_t sType; const void* pNext; uint32_t flags;
    uint32_t maxSets; uint32_t poolSizeCount; const GhVkDescPoolSize* pPoolSizes; } GhVkDescPoolCreateInfo;
typedef struct { /* VkDescriptorSetAllocateInfo */ uint32_t sType; const void* pNext;
    VkDescriptorPool descriptorPool; uint32_t descriptorSetCount; const VkDescriptorSetLayout* pSetLayouts; } GhVkDescSetAllocInfo;
typedef struct { /* VkDescriptorBufferInfo */ VkBuffer buffer; VkDeviceSize offset; VkDeviceSize range; } GhVkDescBufInfo;
typedef struct { /* VkWriteDescriptorSet */ uint32_t sType; const void* pNext;
    VkDescriptorSet dstSet; uint32_t dstBinding; uint32_t dstArrayElement; uint32_t descriptorCount;
    uint32_t descriptorType; const void* pImageInfo; const GhVkDescBufInfo* pBufferInfo; const void* pTexelBufferView; } GhVkWriteDesc;
typedef struct { /* VkWriteDescriptorSetAccelerationStructureKHR */ uint32_t sType; const void* pNext;
    uint32_t accelerationStructureCount; const VkAccelerationStructureKHR* pAccelerationStructures; } GhVkWriteDescAS;
typedef struct { /* VkQueryPoolCreateInfo */ uint32_t sType; const void* pNext; uint32_t flags;
    uint32_t queryType; uint32_t queryCount; uint32_t pipelineStatistics; } GhVkQueryPoolCreateInfo;

/* ---- KHR acceleration-structure structs (member order verified pp.1475-4625) ---- */
typedef union { uint64_t deviceAddress; const void* hostAddress; } GhVkDevOrHostConst; /* VkDeviceOrHostAddressConstKHR */
typedef struct { /* VkAccelerationStructureGeometryTrianglesDataKHR */
    uint32_t sType; const void* pNext; uint32_t vertexFormat;
    GhVkDevOrHostConst vertexData; VkDeviceSize vertexStride; uint32_t maxVertex;
    uint32_t indexType; GhVkDevOrHostConst indexData; GhVkDevOrHostConst transformData;
} GhVkAsGeomTriangles;
typedef struct { /* VkAccelerationStructureGeometryAabbsDataKHR */
    uint32_t sType; const void* pNext; GhVkDevOrHostConst data; VkDeviceSize stride;
} GhVkAsGeomAabbs;
typedef struct { /* VkAccelerationStructureGeometryInstancesDataKHR */
    uint32_t sType; const void* pNext; VkBool32 arrayOfPointers; GhVkDevOrHostConst data;
} GhVkAsGeomInstances;
typedef union { /* VkAccelerationStructureGeometryDataKHR */
    GhVkAsGeomTriangles triangles; GhVkAsGeomAabbs aabbs; GhVkAsGeomInstances instances;
} GhVkAsGeomData;
typedef struct { /* VkAccelerationStructureGeometryKHR */
    uint32_t sType; const void* pNext; uint32_t geometryType; GhVkAsGeomData geometry; uint32_t flags;
} GhVkAsGeometry;
typedef struct { /* VkAccelerationStructureBuildGeometryInfoKHR */
    uint32_t sType; const void* pNext; uint32_t type; uint32_t flags; uint32_t mode;
    VkAccelerationStructureKHR srcAccelerationStructure; VkAccelerationStructureKHR dstAccelerationStructure;
    uint32_t geometryCount; const GhVkAsGeometry* pGeometries; const GhVkAsGeometry* const* ppGeometries;
    GhVkDevOrHostConst scratchData;
} GhVkAsBuildGeomInfo;
typedef struct { /* VkAccelerationStructureBuildSizesInfoKHR */
    uint32_t sType; void* pNext;
    VkDeviceSize accelerationStructureSize, updateScratchSize, buildScratchSize;
} GhVkAsBuildSizes;
/* Field order checked against Khronos vulkan_core.h:
   accelerationStructureSize, updateScratchSize, buildScratchSize. */
static_assert(offsetof(GhVkAsBuildSizes, accelerationStructureSize) == 16, "AS sizes ABI: accelerationStructureSize");
static_assert(offsetof(GhVkAsBuildSizes, updateScratchSize)         == 24, "AS sizes ABI: updateScratchSize");
static_assert(offsetof(GhVkAsBuildSizes, buildScratchSize)          == 32, "AS sizes ABI: buildScratchSize");
typedef struct { /* VkAccelerationStructureCreateInfoKHR */
    uint32_t sType; const void* pNext; uint32_t createFlags; VkBuffer buffer;
    VkDeviceSize offset; VkDeviceSize size; uint32_t type; VkDeviceAddress deviceAddress;
} GhVkAsCreateInfo;
typedef struct { /* VkAccelerationStructureDeviceAddressInfoKHR */
    uint32_t sType; const void* pNext; VkAccelerationStructureKHR accelerationStructure;
} GhVkAsAddrInfo;
typedef struct { /* VkCopyAccelerationStructureInfoKHR */
    uint32_t sType; const void* pNext;
    VkAccelerationStructureKHR src; VkAccelerationStructureKHR dst; uint32_t mode;
} GhVkAsCopyInfo;
typedef struct { /* VkAccelerationStructureBuildRangeInfoKHR */
    uint32_t primitiveCount; uint32_t primitiveOffset; uint32_t firstVertex; uint32_t transformOffset;
} GhVkAsBuildRangeInfo;

/* ======================================================================
   3. LOADER + DEVICE (all entry points bound dynamically from vulkan-1.dll)
   ====================================================================== */
typedef struct GhVkFns {
    HMODULE dll;
    /* instance-level */
    void* vkGetInstanceProcAddr;
    VkResult (*vkCreateInstance)(const GhVkInstanceCreateInfo*, const void*, VkInstance*);
    VkResult (*vkEnumeratePhysicalDevices)(VkInstance, uint32_t*, VkPhysicalDevice*);
    void     (*vkGetPhysicalDeviceProperties)(VkPhysicalDevice, void*);
    void     (*vkGetPhysicalDeviceMemoryProperties)(VkPhysicalDevice, GhVkMemProps*);
    void     (*vkGetPhysicalDeviceQueueFamilyProperties)(VkPhysicalDevice, uint32_t*, void*);
    /* via vkGetInstanceProcAddr (core 1.1+) */
    void     (*vkGetPhysicalDeviceFeatures2)(VkPhysicalDevice, GhVkPhysFeatures2*);
    void     (*vkGetPhysicalDeviceProperties2)(VkPhysicalDevice, void*);
    /* device-level */
    void*    (*vkGetDeviceProcAddr)(VkDevice, const char*);
    VkResult (*vkCreateDevice)(VkPhysicalDevice, const GhVkDeviceCreateInfo*, const void*, VkDevice*);
    void     (*vkGetDeviceQueue)(VkDevice, uint32_t, uint32_t, VkQueue*);
    VkResult (*vkCreateBuffer)(VkDevice, const GhVkBufferCreateInfo*, const void*, VkBuffer*);
    void     (*vkGetBufferMemoryRequirements)(VkDevice, VkBuffer, GhVkMemReq*);
    VkResult (*vkAllocateMemory)(VkDevice, const GhVkMemAllocInfo*, const void*, VkDeviceMemory*);
    VkResult (*vkBindBufferMemory)(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize);
    VkResult (*vkMapMemory)(VkDevice, VkDeviceMemory, VkDeviceSize, VkDeviceSize, uint32_t, void**);
    void     (*vkUnmapMemory)(VkDevice, VkDeviceMemory);
    VkResult (*vkFlushMappedMemoryRanges)(VkDevice, uint32_t, const void*);
    void     (*vkDestroyBuffer)(VkDevice, VkBuffer, const void*);
    void     (*vkFreeMemory)(VkDevice, VkDeviceMemory, const void*);
    VkResult (*vkCreateCommandPool)(VkDevice, const GhVkCmdPoolCreateInfo*, const void*, VkCommandPool*);
    VkResult (*vkAllocateCommandBuffers)(VkDevice, const GhVkCmdAllocInfo*, VkCommandBuffer*);
    VkResult (*vkBeginCommandBuffer)(VkCommandBuffer, const GhVkCmdBeginInfo*);
    VkResult (*vkEndCommandBuffer)(VkCommandBuffer);
    VkResult (*vkResetCommandBuffer)(VkCommandBuffer, uint32_t);
    VkResult (*vkQueueSubmit)(VkQueue, uint32_t, const GhVkSubmitInfo*, VkFence);
    VkResult (*vkQueueWaitIdle)(VkQueue);
    VkResult (*vkCreateFence)(VkDevice, const GhVkFenceCreateInfo*, const void*, VkFence*);
    VkResult (*vkWaitForFences)(VkDevice, uint32_t, const VkFence*, VkBool32, uint64_t);
    VkResult (*vkResetFences)(VkDevice, uint32_t, const VkFence*);
    void     (*vkDestroyFence)(VkDevice, VkFence, const void*);
    VkResult (*vkCreateShaderModule)(VkDevice, const GhVkShaderModuleCreateInfo*, const void*, VkShaderModule*);
    void     (*vkDestroyShaderModule)(VkDevice, VkShaderModule, const void*);
    VkResult (*vkCreatePipelineLayout)(VkDevice, const GhVkPipeLayoutCreateInfo*, const void*, VkPipelineLayout*);
    VkResult (*vkCreateComputePipelines)(VkDevice, void*, uint32_t, const GhVkComputePipeCreateInfo*, const void*, VkPipeline*);
    void     (*vkDestroyPipeline)(VkDevice, VkPipeline, const void*);
    VkResult (*vkCreateDescriptorSetLayout)(VkDevice, const GhVkDescSetLayoutCreateInfo*, const void*, VkDescriptorSetLayout*);
    VkResult (*vkCreateDescriptorPool)(VkDevice, const GhVkDescPoolCreateInfo*, const void*, VkDescriptorPool*);
    VkResult (*vkAllocateDescriptorSets)(VkDevice, const GhVkDescSetAllocInfo*, VkDescriptorSet*);
    void     (*vkUpdateDescriptorSets)(VkDevice, uint32_t, const GhVkWriteDesc*, uint32_t, const void*);
    void     (*vkCmdBindPipeline)(VkCommandBuffer, uint32_t, VkPipeline);
    void     (*vkCmdBindDescriptorSets)(VkCommandBuffer, uint32_t, VkPipelineLayout, uint32_t, uint32_t, const VkDescriptorSet*, uint32_t, const uint32_t*);
    void     (*vkCmdPushConstants)(VkCommandBuffer, VkPipelineLayout, uint32_t, uint32_t, uint32_t, const void*);
    void     (*vkCmdDispatch)(VkCommandBuffer, uint32_t, uint32_t, uint32_t);
    void     (*vkCmdPipelineBarrier)(VkCommandBuffer, uint32_t, uint32_t, uint32_t, uint32_t, const GhVkMemBarrier*, uint32_t, const void*, uint32_t, const void*);
    void     (*vkCmdCopyBuffer)(VkCommandBuffer, VkBuffer, VkBuffer, uint32_t, const GhVkBufferCopy*);
    VkResult (*vkCreateQueryPool)(VkDevice, const GhVkQueryPoolCreateInfo*, const void*, VkQueryPool*);
    void     (*vkDestroyQueryPool)(VkDevice, VkQueryPool, const void*);
    void     (*vkCmdResetQueryPool)(VkCommandBuffer, VkQueryPool, uint32_t, uint32_t);
    VkResult (*vkGetQueryPoolResults)(VkDevice, VkQueryPool, uint32_t, uint32_t, size_t, void*, VkDeviceSize, uint32_t);
    /* KHR extensions (device procs) */
    uint64_t (*vkGetBufferDeviceAddress)(VkDevice, const GhVkBufAddrInfo*);
    void     (*vkGetAccelerationStructureBuildSizesKHR)(VkDevice, uint32_t, const GhVkAsBuildGeomInfo*, const uint32_t*, GhVkAsBuildSizes*);
    VkResult (*vkCreateAccelerationStructureKHR)(VkDevice, const GhVkAsCreateInfo*, const void*, VkAccelerationStructureKHR*);
    void     (*vkDestroyAccelerationStructureKHR)(VkDevice, VkAccelerationStructureKHR, const void*);
    void     (*vkCmdBuildAccelerationStructuresKHR)(VkCommandBuffer, uint32_t, const GhVkAsBuildGeomInfo*, const GhVkAsBuildRangeInfo* const*);
    void     (*vkCmdCopyAccelerationStructureKHR)(VkCommandBuffer, const GhVkAsCopyInfo*);
    void     (*vkCmdWriteAccelerationStructuresPropertiesKHR)(VkCommandBuffer, uint32_t, const VkAccelerationStructureKHR*, uint32_t, VkQueryPool, uint32_t);
    uint64_t (*vkGetAccelerationStructureDeviceAddressKHR)(VkDevice, const GhVkAsAddrInfo*);
    VkResult (*vkGetMemoryWin32HandleKHR)(VkDevice, const GhVkMemGetWin32*, HANDLE*);
} GhVkFns;

typedef struct GhVkDev {
    int state;                 /* <0 untried, 0 fail, 1 ok */
    VkInstance inst;
    VkPhysicalDevice gpu;
    VkDevice dev;
    VkQueue queue;
    uint32_t qfam;
    int rt, bda, extmem;
    uint32_t scratchAlign;
    GhVkMemProps memProps;
    char gpuName[256];
} GhVkDev;

static GhVkFns VK;
static GhVkDev VD = { -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, {0} };

/* VkExtensionProperties: {char extensionName[256]; uint32_t specVersion;} = 260 bytes */
#define GHVK_EXTPROP_SIZE 260u

static int ghv_fn_load() {
    if (VK.dll) return 1;
    VK.dll = LoadLibraryA("vulkan-1.dll");
    if (!VK.dll) { gh_blog("BV: vulkan-1.dll missing"); return 0; }
    #define GVN(n) do { VK.n = (decltype(VK.n))GetProcAddress(VK.dll, #n); } while(0)
    GVN(vkGetInstanceProcAddr); GVN(vkCreateInstance); GVN(vkEnumeratePhysicalDevices);
    GVN(vkGetPhysicalDeviceProperties); GVN(vkGetPhysicalDeviceMemoryProperties);
    GVN(vkGetPhysicalDeviceQueueFamilyProperties); GVN(vkCreateDevice); GVN(vkGetDeviceQueue);
    #undef GVN
    if (!VK.vkCreateInstance || !VK.vkEnumeratePhysicalDevices) { gh_blog("BV: loader incomplete"); return 0; }
    return 1;
}

typedef void* (*GHVK_GIPA)(VkInstance, const char*);
typedef void* (*GHVK_GDPA)(VkDevice, const char*);

static int ghv_has_dev_ext(VkPhysicalDevice gpu, const char* name) {
    if (!VK.vkGetInstanceProcAddr) return 0;
    typedef VkResult (*PFN_EnumT)(VkPhysicalDevice, const char*, uint32_t*, void*);
    static PFN_EnumT enumFn = NULL;
    if (!enumFn) enumFn = (PFN_EnumT)((GHVK_GIPA)VK.vkGetInstanceProcAddr)(VD.inst, "vkEnumerateDeviceExtensionProperties");
    if (!enumFn) return 0;
    uint32_t n = 0;
    if (enumFn(gpu, NULL, &n, NULL) != VK_SUCCESS || !n) return 0;
    std::vector<uint8_t> blob((size_t)n * GHVK_EXTPROP_SIZE);
    if (enumFn(gpu, NULL, &n, blob.data()) != VK_SUCCESS) return 0;
    for (uint32_t i = 0; i < n; i++) {
        const char* en = (const char*)(blob.data() + (size_t)i * GHVK_EXTPROP_SIZE); /* 260B stride */
        if (!strcmp(en, name)) return 1;
    }
    return 0;
}

/* Log every device extension once so a missing RT extension can be told apart
   from a driver that simply does not expose it. */
static void ghv_dump_dev_exts(VkPhysicalDevice gpu) {
    typedef VkResult (*PFN_EnumT)(VkPhysicalDevice, const char*, uint32_t*, void*);
    static PFN_EnumT enumFn = NULL;
    if (!enumFn) enumFn = (PFN_EnumT)((GHVK_GIPA)VK.vkGetInstanceProcAddr)(VD.inst, "vkEnumerateDeviceExtensionProperties");
    if (!enumFn) return;
    uint32_t n = 0;
    if (enumFn(gpu, NULL, &n, NULL) != VK_SUCCESS || !n) { gh_blog("BV: ext dump: enum failed"); return; }
    std::vector<uint8_t> blob((size_t)n * GHVK_EXTPROP_SIZE);
    if (enumFn(gpu, NULL, &n, blob.data()) != VK_SUCCESS) return;
    gh_blog("BV: device extension count=%u", n);
    for (uint32_t i = 0; i < n; i++) {
        const char* en = (const char*)(blob.data() + (size_t)i * GHVK_EXTPROP_SIZE);
        gh_blog("BV:   ext[%u] %s", i, en);
    }
}

/* pick first device with AS+rayQuery+BDA features (queried, not assumed); else GPU 0 */
static int ghv_pick_gpu_and_probe() {
    uint32_t n = 0;
    if (VK.vkEnumeratePhysicalDevices(VD.inst, &n, NULL) != VK_SUCCESS || !n) { gh_blog("BV: no vulkan devices"); return 0; }
    std::vector<VkPhysicalDevice> gpus(n);
    VK.vkEnumeratePhysicalDevices(VD.inst, &n, gpus.data());

    ghv_dump_dev_exts(gpus[0]);
    if (VK.vkGetPhysicalDeviceProperties) {
        uint8_t pb[1024] = {0};
        VK.vkGetPhysicalDeviceProperties(gpus[0], pb);
        uint32_t api = 0, drv = 0;
        memcpy(&api, pb, 4); memcpy(&drv, pb + 4, 4);
        const char* nm = (const char*)(pb + 20);
        gh_blog("BV: gpu0 api=%u.%u.%u driver=0x%08x name='%s'",
                (api >> 22) & 0x7f, (api >> 12) & 0x3ff, api & 0xfff, drv, nm);
    }

    GHVK_GIPA gipa = (GHVK_GIPA)VK.vkGetInstanceProcAddr;
    if (gipa) {
        VK.vkGetPhysicalDeviceFeatures2 = (decltype(VK.vkGetPhysicalDeviceFeatures2))gipa(VD.inst, "vkGetPhysicalDeviceFeatures2");
        VK.vkGetPhysicalDeviceProperties2 = (decltype(VK.vkGetPhysicalDeviceProperties2))gipa(VD.inst, "vkGetPhysicalDeviceProperties2");
    }
    VD.gpu = gpus[0];
    VD.rt = 0; VD.bda = 0; VD.extmem = 0;
    for (size_t i = 0; i < gpus.size(); i++) {
        int hasAS = ghv_has_dev_ext(gpus[i], "VK_KHR_acceleration_structure");
        int hasRQ = ghv_has_dev_ext(gpus[i], "VK_KHR_ray_query");
        int hasExtMem = ghv_has_dev_ext(gpus[i], "VK_KHR_external_memory_win32");
        int featOk = 0, bdaOk = 0;
        if (VK.vkGetPhysicalDeviceFeatures2) {
            GhVkPhysFeatures2 f2 = {}; f2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2;
            GhVkBdaFeatures bda = {};   bda.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES;
            GhVkAsFeatures asf = {};    asf.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR;
            GhVkRqFeatures rqf = {};    rqf.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAY_QUERY_FEATURES_KHR;
            f2.pNext = &bda; bda.pNext = &asf; asf.pNext = &rqf;
            VK.vkGetPhysicalDeviceFeatures2(gpus[i], &f2);
            bdaOk = bda.bufferDeviceAddress == VK_TRUE;
            featOk = bdaOk && asf.accelerationStructure == VK_TRUE && rqf.rayQuery == VK_TRUE;
        }
        gh_blog("BV: gpu[%zu] exts: AS=%d RQ=%d feats ok=%d (bda=%d) extmem=%d", i, hasAS, hasRQ, featOk, bdaOk, hasExtMem);
        if (hasAS && hasRQ && featOk) { VD.gpu = gpus[i]; VD.rt = 1; VD.bda = 1; VD.extmem = hasExtMem; break; }
    }
    return 1;
}
static int ghv_find_qfam() {
    if (!VK.vkGetPhysicalDeviceQueueFamilyProperties) return 0;
    gh_blog("BV: qfam probe begin");
    uint32_t n = 0;
    VK.vkGetPhysicalDeviceQueueFamilyProperties(VD.gpu, &n, NULL);
    if (!n) return 0;
    std::vector<GhVkQueueFam> fams(n);
    VK.vkGetPhysicalDeviceQueueFamilyProperties(VD.gpu, &n, fams.data());
    for (uint32_t i = 0; i < n; i++) {
        if ((fams[i].queueFlags & VK_QUEUE_COMPUTE_BIT) && fams[i].queueCount > 0) { VD.qfam = i; gh_blog("BV: qfam=%u", i); return 1; }
    }
    VD.qfam = 0;
    gh_blog("BV: qfam fallback 0");
    return fams[0].queueCount > 0; /* conservative fallback; driver validates */
}

/* VK_EXT_device_fault: official device-loss diagnostics. */
typedef struct { uint32_t sType; void* pNext; uint32_t addressInfoCount; uint32_t vendorInfoCount; uint64_t vendorBinarySize; } GhVkFaultCounts;
typedef struct { uint32_t addressType; uint64_t reportedAddress; uint64_t addressPrecision; } GhVkFaultAddr;
typedef struct { char description[256]; uint64_t vendorFaultCode; uint64_t vendorFaultAddress; uint64_t vendorFaultData; } GhVkFaultVendor;
typedef struct { uint32_t sType; void* pNext; char description[256]; GhVkFaultAddr* pAddressInfos; GhVkFaultVendor* pVendorInfos; void* pVendorBinaryData; } GhVkFaultInfo;
typedef VkResult (*PFN_GHVK_GETFAULT)(VkDevice, GhVkFaultCounts*, GhVkFaultInfo*);
static PFN_GHVK_GETFAULT g_getFaultInfo = NULL;

static void ghv_report_device_fault(const char* tag) {
    if (!g_getFaultInfo || !VD.dev) return;
    GhVkFaultCounts counts = {}; counts.sType = 1000340000u; /* DEVICE_FAULT_COUNTS_EXT */
    if (g_getFaultInfo(VD.dev, &counts, NULL) != VK_SUCCESS) return;
    std::vector<GhVkFaultAddr> addrs(counts.addressInfoCount ? counts.addressInfoCount : 1);
    std::vector<GhVkFaultVendor> vend(counts.vendorInfoCount ? counts.vendorInfoCount : 1);
    GhVkFaultInfo info = {}; info.sType = 1000340001u;    /* DEVICE_FAULT_INFO_EXT */
    info.pAddressInfos = addrs.data();
    info.pVendorInfos = vend.data();
    if (g_getFaultInfo(VD.dev, &counts, &info) != VK_SUCCESS) return;
    gh_blog("BV: FAULT[%s] count=%u/%u desc='%s'", tag, counts.addressInfoCount,
            counts.vendorInfoCount, info.description);
    for (uint32_t i = 0; i < counts.addressInfoCount && i < 8; i++)
        gh_blog("BV: FAULT[%s] addr[%u] type=%u at=0x%llx precision=0x%llx", tag, i,
                addrs[i].addressType,
                (unsigned long long)addrs[i].reportedAddress,
                (unsigned long long)addrs[i].addressPrecision);
    for (uint32_t i = 0; i < counts.vendorInfoCount && i < 4; i++)
        gh_blog("BV: FAULT[%s] vendor[%u] code=0x%llx addr=0x%llx data=0x%llx desc='%s'", tag, i,
                (unsigned long long)vend[i].vendorFaultCode,
                (unsigned long long)vend[i].vendorFaultAddress,
                (unsigned long long)vend[i].vendorFaultData, vend[i].description);
}

extern "C" void __cdecl ghost_backend_v_teardown_idle(void) {
    if (!VD.dev || !VK.vkGetDeviceProcAddr) return;
    typedef VkResult (*PFN_IDLE)(VkDevice);
    PFN_IDLE di = (PFN_IDLE)VK.vkGetDeviceProcAddr(VD.dev, "vkDeviceWaitIdle");
    if (di) { VkResult r = di(VD.dev); gh_blog("BV: teardown idle rc=%d", (int)r); }
}

static int ghv_create_device() {
    /* build extension list from what actually exists */
    const char* wanted[] = {
        "VK_KHR_acceleration_structure", "VK_KHR_ray_query", "VK_KHR_deferred_host_operations",
        "VK_KHR_buffer_device_address", "VK_KHR_external_memory", "VK_KHR_external_memory_win32",
        "VK_KHR_external_memory_capabilities", "VK_EXT_device_fault"
    };
    const char* enabled[10]; uint32_t nen = 0;
    for (size_t i = 0; i < sizeof(wanted)/sizeof(wanted[0]); i++) {
        if (ghv_has_dev_ext(VD.gpu, wanted[i])) enabled[nen++] = wanted[i];
        else gh_blog("BV: ext absent (skipped): %s", wanted[i]);
    }
    gh_blog("BV: create_device begin nen=%u rt=%d", nen, VD.rt);
    if (!ghv_has_dev_ext(VD.gpu, "VK_KHR_acceleration_structure")) {
        gh_blog("BV: VK_KHR_acceleration_structure missing — Backend V disabled");
        VD.rt = 0;
    }

    static GhVkPhysFeatures2 f2 = {}; f2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2;
    static GhVkBdaFeatures bda = {}; bda.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES;
    static GhVkAsFeatures asf = {}; asf.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR;
    static GhVkRqFeatures rqf = {}; rqf.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAY_QUERY_FEATURES_KHR;
    f2.pNext = NULL;
    if (VD.rt) {
        bda.bufferDeviceAddress = VK_TRUE;
        asf.accelerationStructure = VK_TRUE; asf.descriptorBindingAccelerationStructureUpdateAfterBind = VK_FALSE;
        rqf.rayQuery = VK_TRUE;
        f2.pNext = &bda; bda.pNext = &asf; asf.pNext = &rqf; rqf.pNext = NULL;
        VD.bda = 1;
    }
    static float prio = 1.0f;
    GhVkDeviceQueueCreateInfo qci = {};
    qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueFamilyIndex = VD.qfam; qci.queueCount = 1; qci.pQueuePriorities = &prio;
    GhVkDeviceCreateInfo dci = {};
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.pNext = f2.pNext ? (const void*)&f2 : NULL;
    dci.queueCreateInfoCount = 1; dci.pQueueCreateInfos = &qci;
    dci.enabledExtensionCount = nen; dci.ppEnabledExtensionNames = enabled;
    gh_blog("BV: create_device calling vkCreateDevice");
    VkResult r = VK.vkCreateDevice(VD.gpu, &dci, NULL, &VD.dev);
    gh_blog("BV: vkCreateDevice rc=%d dev=%p", r, VD.dev);
    if (r != VK_SUCCESS) { gh_blog("BV: vkCreateDevice rc=%d", r); return 0; }
    VK.vkGetDeviceQueue(VD.dev, VD.qfam, 0, &VD.queue);

    /* device-level procs via vkGetDeviceProcAddr */
    GHVK_GDPA gdpa = (GHVK_GDPA)((GHVK_GIPA)VK.vkGetInstanceProcAddr)(VD.inst, "vkGetDeviceProcAddr");
    if (!gdpa) { gh_blog("BV: no vkGetDeviceProcAddr"); return 0; }
    VK.vkGetDeviceProcAddr = gdpa;
    g_getFaultInfo = (PFN_GHVK_GETFAULT)gdpa(VD.dev, "vkGetDeviceFaultInfoEXT");
    gh_blog("BV: device fault reporting %s", g_getFaultInfo ? "available" : "unavailable");
    #define GVD(n) do { VK.n = (decltype(VK.n))gdpa(VD.dev, #n); if (!VK.n) gh_blog("BV: warn missing %s", #n); } while(0)
    GVD(vkGetDeviceQueue); GVD(vkCreateBuffer); GVD(vkGetBufferMemoryRequirements); GVD(vkAllocateMemory);
    GVD(vkBindBufferMemory); GVD(vkMapMemory); GVD(vkUnmapMemory); GVD(vkFlushMappedMemoryRanges); GVD(vkDestroyBuffer); GVD(vkFreeMemory);
    GVD(vkCreateCommandPool); GVD(vkAllocateCommandBuffers); GVD(vkBeginCommandBuffer); GVD(vkEndCommandBuffer);
    GVD(vkResetCommandBuffer); GVD(vkQueueSubmit); GVD(vkQueueWaitIdle); GVD(vkCreateFence); GVD(vkWaitForFences);
    GVD(vkResetFences); GVD(vkDestroyFence); GVD(vkCreateShaderModule); GVD(vkDestroyShaderModule);
    GVD(vkCreatePipelineLayout); GVD(vkCreateComputePipelines); GVD(vkDestroyPipeline);
    GVD(vkCreateDescriptorSetLayout); GVD(vkCreateDescriptorPool); GVD(vkAllocateDescriptorSets); GVD(vkUpdateDescriptorSets);
    GVD(vkCmdBindPipeline); GVD(vkCmdBindDescriptorSets); GVD(vkCmdPushConstants); GVD(vkCmdDispatch);
    GVD(vkCmdPipelineBarrier); GVD(vkCmdCopyBuffer); GVD(vkCreateQueryPool); GVD(vkDestroyQueryPool);
    GVD(vkCmdResetQueryPool); GVD(vkGetQueryPoolResults);
    GVD(vkGetBufferDeviceAddress); GVD(vkGetAccelerationStructureBuildSizesKHR); GVD(vkCreateAccelerationStructureKHR);
    GVD(vkDestroyAccelerationStructureKHR); GVD(vkCmdBuildAccelerationStructuresKHR); GVD(vkCmdCopyAccelerationStructureKHR);
    GVD(vkCmdWriteAccelerationStructuresPropertiesKHR); GVD(vkGetAccelerationStructureDeviceAddressKHR);
    GVD(vkGetMemoryWin32HandleKHR);
    #undef GVD

    /* AS properties for scratch alignment */
    VD.scratchAlign = 256;
    if (VK.vkGetPhysicalDeviceProperties2) {
        static struct { uint32_t sType; void* pNext; uint8_t pad[4096]; } p2 = {};
        p2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
        static GhVkAsProps asp = {};
        asp.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_PROPERTIES_KHR;
        p2.pNext = &asp;
        VK.vkGetPhysicalDeviceProperties2(VD.gpu, &p2);
        if (asp.minAccelerationStructureScratchOffsetAlignment) VD.scratchAlign = asp.minAccelerationStructureScratchOffsetAlignment;
    }
    if (VK.vkGetPhysicalDeviceProperties) {
        /* VkPhysicalDeviceProperties: 520 bytes fixed v1 layout; deviceName at offset 0x2C? we use blob + find */
        uint8_t blob[1024]; memset(blob, 0, sizeof blob);
        VK.vkGetPhysicalDeviceProperties(VD.gpu, blob);
        /* VkPhysicalDeviceProperties: apiVersion(4) driverVersion(4) vendorID(4) deviceID(4) deviceType(4) deviceName[256] */
        memcpy(VD.gpuName, blob + 20, 255);
        VD.gpuName[255] = 0;
    }
    if (VK.vkGetPhysicalDeviceMemoryProperties) VK.vkGetPhysicalDeviceMemoryProperties(VD.gpu, &VD.memProps);
    gh_blog("BV: device ready gpu='%s' qfam=%u rt=%d bda=%d extmem=%d scratchAlign=%u",
            VD.gpuName, VD.qfam, VD.rt, VD.bda, VD.extmem, VD.scratchAlign);
    return 1;
}

static CRITICAL_SECTION gVkCs;
static volatile LONG gVkCsOnce = 0;
static void ghv_vk_lock() {
    if (InterlockedCompareExchange(&gVkCsOnce, 1, 0) == 0) InitializeCriticalSection(&gVkCs);
    EnterCriticalSection(&gVkCs);
}
static void ghv_vk_unlock() { LeaveCriticalSection(&gVkCs); }
/* Vulkan queues (and ZLUDA's bounce copies) require external synchronization;
   Blender builds BLASes from several threads at once. */
struct GhVkLockGuard {
    GhVkLockGuard() { ghv_vk_lock(); }
    ~GhVkLockGuard() { ghv_vk_unlock(); }
};

/* Ghost's Vulkan implicit layer (and other injected hooks) crash inside
   vulkan-1.dll when our ray-query instance is created under the Ghost shell.
   Disable implicit layers for our own instance only; restore the environment
   afterwards so the application's Vulkan instances are unaffected. */
struct GhVkLayerBypass {
    char old[1024];
    DWORD n;
    GhVkLayerBypass() {
        old[0] = 0;
        n = GetEnvironmentVariableA("VK_LOADER_LAYERS_DISABLE", old, sizeof(old));
        SetEnvironmentVariableA("VK_LOADER_LAYERS_DISABLE", "~implicit~");
    }
    ~GhVkLayerBypass() {
        if (n) SetEnvironmentVariableA("VK_LOADER_LAYERS_DISABLE", old);
        else SetEnvironmentVariableA("VK_LOADER_LAYERS_DISABLE", NULL);
    }
};

static int ghv_device_init() {
    GhVkLockGuard gk;
    if (VD.state >= 0) return VD.state;
    GhVkLayerBypass layerBypass;
    VD.state = 0;
    if (!ghv_fn_load()) return 0;
    GhVkApplicationInfo app = {};
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "ghost-optix-v";
    app.applicationVersion = 1;
    app.pEngineName = "ghost";
    app.engineVersion = 1;
    app.apiVersion = GHVK_API_VERSION_1_2;
    GhVkInstanceCreateInfo ici = {};
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;
    VkResult r = VK.vkCreateInstance(&ici, NULL, &VD.inst);
    if (r != VK_SUCCESS) { gh_blog("BV: vkCreateInstance rc=%d", r); return 0; }
    if (!ghv_pick_gpu_and_probe()) return 0;
    if (!ghv_find_qfam()) { gh_blog("BV: no compute queue family"); return 0; }
    if (!ghv_create_device()) return 0;
    VD.state = 1;
    return 1;
}
/* ======================================================================
   4. MEMORY / BUFFERS / CUDA BRIDGE
   ====================================================================== */
typedef struct GhVkBuf {
    VkBuffer buf;
    VkDeviceMemory mem;
    VkDeviceSize size;
    VkDeviceAddress addr;      /* 0 when bda unavailable */
    HANDLE win32;              /* exported handle or NULL */
    void* mapped;              /* non-NULL when host-visible */
    int coherent;              /* memory type has HOST_COHERENT */
    const char* tag;           /* audit: logical name */
    unsigned long long gen;    /* audit: buffer generation */
    int exported;              /* audit: win32 handle obtained */
} GhVkBuf;

static int ghv_memtype(uint32_t typeBits, uint32_t required, uint32_t preferred, uint32_t avoid) {
    /* Choose among allowed types: must have `required`; prefer having
       `preferred`; avoid `avoid` when a type without it exists.
       Discrete AMD GPUs expose the small host-visible BAR aperture as memory
       type 0 with DEVICE_LOCAL set, before the real VRAM heap.  Taking the
       first DEVICE_LOCAL type therefore put every BLAS/TLAS and wavefront
       buffer in the ~256 MB aperture and the second render died with
       VK_ERROR_OUT_OF_DEVICE_MEMORY (-2). */
    int fallback = -1;
    int usable = -1;
    for (uint32_t i = 0; i < VD.memProps.memoryTypeCount && i < 32; i++) {
        if (!(typeBits & (1u << i))) continue;
        uint32_t pf = VD.memProps.memoryTypes[i].propertyFlags;
        if ((pf & required) != required) continue;
        if (avoid && (pf & avoid)) {
            if (fallback < 0) fallback = (int)i;
            continue;
        }
        if ((pf & preferred) == preferred) return (int)i;
        if (usable < 0) usable = (int)i;
    }
    return usable >= 0 ? usable : fallback;
}

static size_t gVkLiveBytes = 0;
static int gVkLiveCount = 0;

static int ghv_buf_create(GhVkBuf* out, VkDeviceSize size, uint32_t usage, uint32_t memReq, int withExport) {
    if (!ghv_device_init()) return 0;
    memset(out, 0, sizeof *out);
    if (VK.vkGetBufferDeviceAddress) usage |= VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT;
    GhVkBufferCreateInfo bc = {};
    bc.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    bc.size = size; bc.usage = usage; bc.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    VkResult r = VK.vkCreateBuffer(VD.dev, &bc, NULL, &out->buf);
    if (r != VK_SUCCESS) { gh_blog("BV: vkCreateBuffer rc=%d size=%llu", r, (unsigned long long)size); return 0; }
    GhVkMemReq req = {};
    VK.vkGetBufferMemoryRequirements(VD.dev, out->buf, &req);
    /* host-visible coherent preferred for bounce; device-local when interop active */
    uint32_t pref = (memReq & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) ? VK_MEMORY_PROPERTY_HOST_COHERENT_BIT
                                                                  : VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    uint32_t avoid = (memReq & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)
                   ? 0u : (uint32_t)VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT;
    int mt = ghv_memtype(req.memoryTypeBits, memReq, pref, avoid);
    if (mt < 0) { gh_blog("BV: no memory type for bits=0x%x req=0x%x", req.memoryTypeBits, memReq); return 0; }
    static unsigned loggedMt = 0;
    if (!(loggedMt & (1u << mt))) {
        loggedMt |= (1u << mt);
        uint32_t pf = VD.memProps.memoryTypes[mt].propertyFlags;
        uint32_t hi = VD.memProps.memoryTypes[mt].heapIndex;
        unsigned long long hs = (hi < VD.memProps.memoryHeapCount)
                              ? (unsigned long long)VD.memProps.memoryHeaps[hi].size : 0ull;
        gh_blog("BV: memtype[%d] flags=0x%x heap=%u size=%llu MB (req=0x%x)",
                mt, pf, hi, hs >> 20, memReq);
    }
    GhVkExportMemInfo ex = {};
    GhVkMemAllocInfo ai = {};
    ai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    ai.allocationSize = req.size; ai.memoryTypeIndex = (uint32_t)mt;
    if (withExport && VD.extmem) { ex.sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO; ex.handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT; ai.pNext = &ex; }
    r = VK.vkAllocateMemory(VD.dev, &ai, NULL, &out->mem);
    if (r != VK_SUCCESS) {
        gh_blog("BV: vkAllocateMemory rc=%d size=%llu type=%d live=%llu MB in %d buffers dev=%p",
                (int)r, (unsigned long long)ai.allocationSize, mt,
                (unsigned long long)(gVkLiveBytes >> 20), gVkLiveCount, (void*)VD.dev);
        ghv_report_device_fault("vkAllocateMemory");
        /* One-shot probe: which memory types still accept a tiny allocation at
           the point of failure?  Distinguishes a dead device (all fail) from a
           host-visible heap that stopped working (device-local still ok). */
        static int probeDone = 0;
        if (!probeDone) {
            probeDone = 1;
            for (uint32_t pt = 0; pt < VD.memProps.memoryTypeCount && pt < 8; pt++) {
                GhVkMemAllocInfo pi = {};
                pi.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
                pi.allocationSize = 4096;
                pi.memoryTypeIndex = pt;
                VkDeviceMemory pm = NULL;
                VkResult pr = VK.vkAllocateMemory(VD.dev, &pi, NULL, &pm);
                gh_blog("BV: probe type=%u flags=0x%x heap=%u rc=%d",
                        pt, VD.memProps.memoryTypes[pt].propertyFlags,
                        VD.memProps.memoryTypes[pt].heapIndex, (int)pr);
                if (pr == VK_SUCCESS && pm) VK.vkFreeMemory(VD.dev, pm, NULL);
            }
        }
        VK.vkDestroyBuffer(VD.dev, out->buf, NULL);
        out->buf = NULL;
        return 0;
    }
    r = VK.vkBindBufferMemory(VD.dev, out->buf, out->mem, 0);
    if (r == VK_SUCCESS) { gVkLiveBytes += req.size; gVkLiveCount++; }
    if (r != VK_SUCCESS) {
        gh_blog("BV: vkBindBufferMemory rc=%d", (int)r);
        VK.vkFreeMemory(VD.dev, out->mem, NULL); out->mem = NULL;
        VK.vkDestroyBuffer(VD.dev, out->buf, NULL); out->buf = NULL;
        return 0;
    }
    out->size = size;
    if (VK.vkGetBufferDeviceAddress) {
        GhVkBufAddrInfo bi = { VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO, NULL, out->buf };
        out->addr = VK.vkGetBufferDeviceAddress(VD.dev, &bi);
    }
    if (withExport && VD.extmem && VK.vkGetMemoryWin32HandleKHR) {
        GhVkMemGetWin32 gw = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, out->mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        HANDLE hOut = NULL;
        if (VK.vkGetMemoryWin32HandleKHR(VD.dev, &gw, &hOut) == VK_SUCCESS) {
            out->win32 = hOut;
            out->exported = 1;
        }
    }
    uint32_t pf = VD.memProps.memoryTypes[mt].propertyFlags;
    out->coherent = (pf & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) != 0;
    if (pf & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) {
        if (VK.vkMapMemory && VK.vkMapMemory(VD.dev, out->mem, 0, GHVK_WHOLE_SIZE, 0, &out->mapped) == VK_SUCCESS) {
            /* mapped */
        }
    }
    return 1;
}

static void ghv_buf_free(GhVkBuf* b) {
    if (!b || !VD.dev) return;
    if (b->mem) {
        int live = b->win32 ? gh_c_import_live((unsigned long long)(uintptr_t)b->win32) : 0;
        gh_blog("BV-INTP: free-begin seq=%u tag=%s mem=%p buf=%p size=%llu h=%p exported=%d gen=%llu cudaLive=%d",
                gh_intp_seq(), b->tag ? b->tag : "?", (void*)b->mem, (void*)b->buf,
                (unsigned long long)b->size, (void*)b->win32, b->exported,
                (unsigned long long)b->gen, live);
        if (gVkLiveBytes >= (size_t)b->size) gVkLiveBytes -= (size_t)b->size;
        if (gVkLiveCount > 0) gVkLiveCount--;
    }
    if (b->mapped && VK.vkUnmapMemory) VK.vkUnmapMemory(VD.dev, b->mem);
    if (b->buf && VK.vkDestroyBuffer) VK.vkDestroyBuffer(VD.dev, b->buf, NULL);
    if (b->mem && VK.vkFreeMemory) VK.vkFreeMemory(VD.dev, b->mem, NULL);
    if (b->win32) {
        gh_blog("BV-INTP: close-handle seq=%u h=%p (mem %p already freed)",
                gh_intp_seq(), (void*)b->win32, (void*)b->mem);
        CloseHandle(b->win32);
    }
    memset(b, 0, sizeof *b);
}

/* ---- one-shot command buffer ---- */
typedef struct GhVkCmd {
    VkCommandPool pool;
    VkCommandBuffer cb;
    VkFence fence;
    int begun;
} GhVkCmd;

static int ghv_cmd_begin(GhVkCmd* c) {
    if (!ghv_device_init()) return 0;
    if (!c->pool) {
        GhVkCmdPoolCreateInfo cpi = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL,
            VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, VD.qfam };
        if (VK.vkCreateCommandPool(VD.dev, &cpi, NULL, &c->pool) != VK_SUCCESS) { gh_blog("BV: cmdpool fail"); return 0; }
        GhVkCmdAllocInfo ai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, c->pool, 0 /*PRIMARY*/, 1 };
        if (VK.vkAllocateCommandBuffers(VD.dev, &ai, &c->cb) != VK_SUCCESS) { gh_blog("BV: cmd alloc fail"); return 0; }
        GhVkFenceCreateInfo fc = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
        VK.vkCreateFence(VD.dev, &fc, NULL, &c->fence);
    }
    if (c->begun) return 1;
    if (VK.vkResetCommandBuffer) VK.vkResetCommandBuffer(c->cb, 0);
    GhVkCmdBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
    if (VK.vkBeginCommandBuffer(c->cb, &bi) != VK_SUCCESS) return 0;
    c->begun = 1;
    return 1;
}
/* Latched once the device reports VK_ERROR_DEVICE_LOST (or an unrecoverable
   timeout).  Every later submit fails immediately instead of blocking. */
static int gVkLost = 0;

static int ghv_cmd_submit_wait(GhVkCmd* c) {
    if (!c->begun) return 0;
    if (gVkLost) return 0;
    VK.vkEndCommandBuffer(c->cb);
    GhVkSubmitInfo si = {}; si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1; si.pCommandBuffers = &c->cb;
    VkResult rs = VK.vkQueueSubmit(VD.queue, 1, &si, c->fence);
    if (rs != VK_SUCCESS) {
        gh_blog("BV: submit fail rc=%d", (int)rs);
        ghv_report_device_fault("vkQueueSubmit");
        if ((int)rs == -4) gVkLost = 1;   /* VK_ERROR_DEVICE_LOST */
        return 0;
    }
    /* Bounded wait: an unbounded wait turns a lost device into a permanently
       "Not Responding" window with the GPU idle at ~0% utilisation. */
    VkResult rw = VK.vkWaitForFences(VD.dev, 1, &c->fence, VK_TRUE, 10000000000ULL);
    if (rw != VK_SUCCESS) {
        if ((int)rw == 2)        gh_blog("BV: fence wait TIMEOUT (GPU idle/stuck)");
        else if ((int)rw == -4)  gh_blog("BV: fence wait DEVICE_LOST");
        else                     gh_blog("BV: fence wait rc=%d", (int)rw);
        ghv_report_device_fault("fenceWait");
        if ((int)rw == -4 || (int)rw == 2) {
            if (!gVkLost) gh_blog("BV: Vulkan device latched as lost; failing fast from now on");
            gVkLost = 1;
        }
        return 0;
    }
    VK.vkResetFences(VD.dev, 1, &c->fence);
    c->begun = 0;
    return 1;
}

/* ---- CUDA bounce bridge (V-owned; app already loaded nvcuda.dll = ZLUDA shim) ---- */
typedef int (*PFN_GV_CURESULT)(void);
typedef struct GhVcu {
    int state; /* -1 untried */
    HMODULE h;
    int (*cuInit)(unsigned int);
    int (*cuMemcpyDtoH_v2)(void*, unsigned long long, size_t);
    int (*cuMemcpyHtoD_v2)(unsigned long long, const void*, size_t);
    int (*cuMemAlloc_v2)(unsigned long long*, size_t);
    int (*cuMemFree_v2)(unsigned long long);
    int (*cuGetErrorString)(int, const char**);
} GhVcu;
static GhVcu gvcu = { -1, 0 };

static int ghv_cu() {
    if (gvcu.state >= 0) return gvcu.state;
    gvcu.state = 0;
    gvcu.h = GetModuleHandleA("nvcuda.dll");
    if (!gvcu.h) {
        char p[MAX_PATH];
        if (GetEnvironmentVariableA("GHOST_ZLUDA_DLL", p, MAX_PATH)) gvcu.h = LoadLibraryA(p);
        if (!gvcu.h) gvcu.h = LoadLibraryA("nvcuda.dll");
    }
    if (!gvcu.h) { gh_blog("BV: nvcuda unavailable for bounce bridge"); return 0; }
    #define GVC(x) gvcu.x = (decltype(gvcu.x))GetProcAddress(gvcu.h, #x)
    GVC(cuInit); GVC(cuMemcpyDtoH_v2); GVC(cuMemcpyHtoD_v2); GVC(cuMemAlloc_v2); GVC(cuMemFree_v2); GVC(cuGetErrorString);
    #undef GVC
    if (!gvcu.cuMemcpyDtoH_v2 || !gvcu.cuMemcpyHtoD_v2) { gh_blog("BV: cuMemcpy exports missing"); return 0; }
    if (gvcu.cuInit) gvcu.cuInit(0);
    gvcu.state = 1;
    gh_blog("BV: cuda bounce bridge up (nvcuda=%p)", (void*)gvcu.h);
    return 1;
}
static const char* ghv_cu_err(int rc) { const char* s = NULL; if (gvcu.cuGetErrorString) gvcu.cuGetErrorString(rc, &s); return s ? s : "?"; }

/* copy CUDA device buffer -> host memory (caller frees) */
static void* ghv_cu_dtoh(unsigned long long src, size_t bytes) {
    if (!bytes) return NULL;
    if (!ghv_cu()) return NULL;
    void* host = malloc(bytes);
    if (!host) return NULL;
    int rc = gvcu.cuMemcpyDtoH_v2(host, src, bytes);
    if (rc != 0) { gh_blog("BV: cuMemcpyDtoH %zuB rc=%d (%s)", bytes, rc, ghv_cu_err(rc)); free(host); return NULL; }
    return host;
}
/* copy host -> existing Vk buffer (mapped); bounce-safe */
static int ghv_vk_write(GhVkBuf* dst, size_t dstOfs, const void* src, size_t bytes) {
    if (!bytes) return 1;
    if (dst->mapped) {
        memcpy((uint8_t*)dst->mapped + dstOfs, src, bytes);
        if (!dst->coherent && VK.vkFlushMappedMemoryRanges) {
            GhVkMappedRange r = { VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE, NULL, dst->mem, dstOfs, bytes };
            VK.vkFlushMappedMemoryRanges(VD.dev, 1, &r);
        }
        return 1;
    }
    gh_blog("BV: ghv_vk_write: dst buffer not host-visible (interop path TODO)");
    return 0;
}
/* CUDA device -> Vk buffer (host bounce) */
static int ghv_cu_to_vk(GhVkBuf* dst, size_t dstOfs, unsigned long long srcCu, size_t bytes) {
    void* host = ghv_cu_dtoh(srcCu, bytes);
    if (!host) return 0;
    int ok = ghv_vk_write(dst, dstOfs, host, bytes);
    if (!ok) gh_blog("BV: bounce write %zuB failed", bytes);
    free(host);
    return ok;
}
/* ======================================================================
   5a. OPTIX -> VULKAN MAPPING (pure functions; unit tested on host)
   Requires optix_abi.h included before this header (ghost_optix_all.cpp does).
   ====================================================================== */

/* vertex format: returns VK_FORMAT_* or 0 (=NONE) when unmappable */
static int ghv_map_vertex_format(unsigned optixFmt, uint32_t* vkFmt, uint32_t* elemBytes) {
    switch (optixFmt) {
        case 0x2121: *vkFmt = VK_FORMAT_R32G32B32_SFLOAT; *elemBytes = 12; return 1;
        case 0x2122: *vkFmt = VK_FORMAT_R32G32_SFLOAT;    *elemBytes = 8;  return 1;
        case 0x2123: *vkFmt = VK_FORMAT_R16G16B16_SFLOAT; *elemBytes = 6;  return 1;
        case 0x2124: *vkFmt = VK_FORMAT_R16G16_SFLOAT;    *elemBytes = 4;  return 1;
        case 0x2125: *vkFmt = VK_FORMAT_R16G16B16_SNORM;  *elemBytes = 6;  return 1;
        case 0x2126: *vkFmt = VK_FORMAT_R16G16_SNORM;     *elemBytes = 4;  return 1;
        default: *vkFmt = 0; *elemBytes = 0; return 0;
    }
}
/* index format: 0=none, 0x2102=ushort triplet, 0x2103=uint triplet */
static int ghv_map_index_format(unsigned optixFmt, uint32_t* vkIdx, uint32_t* elemBytes) {
    switch (optixFmt) {
        case 0:       *vkIdx = VK_INDEX_TYPE_NONE_KHR; *elemBytes = 0; return 1;
        case 0x2102:  *vkIdx = VK_INDEX_TYPE_UINT16;   *elemBytes = 2; return 1;
        case 0x2103:  *vkIdx = VK_INDEX_TYPE_UINT32;   *elemBytes = 4; return 1;
        default: *vkIdx = 0; *elemBytes = 0; return 0;
    }
}
/* geometry flags: Optix -> VkGeometryFlagsKHR. Bit 2 (face culling) has no BLAS-level
   VK equivalent — tracked separately in *unhandledFaceCulling, applied at instance level. */
static uint32_t ghv_map_geometry_flags(const unsigned* recFlags, unsigned nRec, uint32_t* unhandledFaceCull) {
    uint32_t allDisable = 1, allNoDup = 1, faceCull = 0;
    if (unhandledFaceCull) *unhandledFaceCull = 0;
    if (!recFlags || !nRec) return 0;
    for (unsigned i = 0; i < nRec; i++) {
        unsigned f = recFlags[i];
        if (!(f & 0x1)) allDisable = 0;        /* OPTIX_GEOMETRY_FLAG_DISABLE_ANYHIT */
        if (!(f & 0x2)) allNoDup = 0;          /* OPTIX_GEOMETRY_FLAG_REQUIRE_SINGLE_ANYHIT_CALL */
        if (f & 0x4) faceCull = 1;             /* OPTIX_GEOMETRY_FLAG_DISABLE_TRIANGLE_FACE_CULLING */
    }
    uint32_t vk = 0;
    if (allDisable) vk |= VK_GEOMETRY_OPAQUE_BIT_KHR;
    if (allNoDup) vk |= VK_GEOMETRY_NO_DUPLICATE_ANY_HIT_INVOCATION_BIT_KHR;
    if (faceCull && unhandledFaceCull) *unhandledFaceCull = 1;
    return vk;
}
/* instance flags: Optix(8b) -> VkGeometryInstanceFlagsKHR — exact semantic parallels */
static uint32_t ghv_map_instance_flags(unsigned oflags) {
    uint32_t vk = 0;
    if (oflags & 0x1) vk |= VK_GEOMETRY_INSTANCE_TRIANGLE_FACING_CULL_DISABLE_BIT_KHR;
    if (oflags & 0x2) vk |= VK_GEOMETRY_INSTANCE_TRIANGLE_FLIP_FACING_BIT_KHR;
    if (oflags & 0x4) vk |= VK_GEOMETRY_INSTANCE_FORCE_OPAQUE_BIT_KHR;      /* disable anyhit ~= opaque */
    if (oflags & 0x8) vk |= VK_GEOMETRY_INSTANCE_FORCE_NO_OPAQUE_BIT_KHR;  /* enforce anyhit ~= no opaque */
    /* bits 4/5 are opacity-micromap only — unsupported, logged by caller */
    return vk;
}
/* build flags: identical bit values in OptiX and Vulkan for the shared subset */
static uint32_t ghv_map_build_flags(unsigned obuild) {
    return obuild & (VK_BUILD_ACCELERATION_STRUCTURE_ALLOW_UPDATE_BIT_KHR
                   | VK_BUILD_ACCELERATION_STRUCTURE_ALLOW_COMPACTION_BIT_KHR
                   | VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_TRACE_BIT_KHR
                   | VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_BUILD_BIT_KHR);
}

/* OptixInstance (80B) -> VkAccelerationStructureInstanceKHR (64B), bit-exact.
   optix: float transform[12]; u32 instanceId; u32 sbtOffset; u32 visibilityMask; u32 flags;
          u64 traversableHandle; u32 pad[2];
   vk:    float transform[3][4]; u32 customIndex:24|mask:8; u32 sbtOffset:24|flags:8; u64 asRef */
static void ghv_pack_vk_instance(uint8_t out[64], const uint8_t* oi, uint64_t childAddr, uint32_t* droppedFlags) {
    memset(out, 0, 64);
    memcpy(out, oi, 48);                                   /* 3x4 row-major transform, identical layout */
    uint32_t instId, sbtOff, visMask, iflags;
    memcpy(&instId,  oi + 48, 4);
    memcpy(&sbtOff,  oi + 52, 4);
    memcpy(&visMask, oi + 56, 4);
    memcpy(&iflags,  oi + 60, 4);
    uint32_t w0 = (instId & 0xFFFFFFu) | ((visMask & 0xFFu) << 24);
    /* Backend H's triangle test is two-sided, so C must be too.  Honor the
       OptiX cull-disable request and always disable Vulkan face culling;
       otherwise back-facing secondary hits present in H go missing. */
    uint32_t vkfl = ghv_map_instance_flags(iflags) |
                    VK_GEOMETRY_INSTANCE_TRIANGLE_FACING_CULL_DISABLE_BIT_KHR;
    if (droppedFlags) *droppedFlags = iflags & ~0xFu;
    uint32_t w1 = (sbtOff & 0xFFFFFFu) | ((vkfl & 0xFFu) << 24);
    memcpy(out + 48, &w0, 4);
    memcpy(out + 52, &w1, 4);
    memcpy(out + 56, &childAddr, 8);
}

/* ======================================================================
   5b. ACCELERATION STRUCTURE BUILDS (real KHR AS on-device)
   ====================================================================== */
typedef struct GhVAccel {
    VkAccelerationStructureKHR as;
    GhVkBuf storage;              /* AS storage buffer */
    VkDeviceSize asSize;
    VkDeviceAddress addr;
    int isTLAS;
    uint32_t prims;
    uint32_t flags;               /* mapped vk build flags */
    GhVkBuf geomA, geomB;         /* source buffers kept alive while AS alive (bounce copies) */
    uint64_t publicHandle;
    int compacted;
} GhVAccel;

static std::vector<GhVAccel*> gVAccels;

static void ghv_accel_free(GhVAccel* a) {
    if (!a) return;
    if (a->as && VK.vkDestroyAccelerationStructureKHR)
        VK.vkDestroyAccelerationStructureKHR(VD.dev, a->as, NULL);
    ghv_buf_free(&a->storage);
    ghv_buf_free(&a->geomA);
    ghv_buf_free(&a->geomB);
    free(a);
}
/* Most recently built TLAS: Backend C traces the application's top-level AS. */
static GhVAccel* gVLastTlas = NULL;

/* Backend C keeps the public handle owned by Backend H; the shim aliases that
   handle to the V record so IAS child references resolve on the Vulkan side. */
typedef struct GhVAlias { uint64_t pub; GhVAccel* rec; } GhVAlias;
static std::vector<GhVAlias> gVAliases;

static GhVAccel* ghv_accel_find(uint64_t publicHandle) {
    for (size_t i = gVAccels.size(); i-- > 0; )
        if (gVAccels[i] && gVAccels[i]->publicHandle == publicHandle) return gVAccels[i];
    /* Newest-first: Cycles frees its public handles between renders and Ghost
       recycles the addresses, so an oldest-first scan would resolve a current
       instance to the previous render's record. */
    for (size_t i = gVAliases.size(); i-- > 0; )
        if (gVAliases[i].pub == publicHandle) return gVAliases[i].rec;
    return NULL;
}

extern "C" int __cdecl ghost_backend_v_accel_alias(unsigned long long publicHandle, void* vrec) {
    GhVkLockGuard gk;
    if (!publicHandle || !vrec) return 0;
    /* Replace, not append: a recycled public handle must map to the record
       built for the current render, and the table must not grow per render. */
    for (size_t i = 0; i < gVAliases.size(); i++) {
        if (gVAliases[i].pub == (uint64_t)publicHandle) {
            gVAliases[i].rec = (GhVAccel*)vrec;
            return 1;
        }
    }
    gVAliases.push_back({ (uint64_t)publicHandle, (GhVAccel*)vrec });
    return 1;
}

extern "C" int __cdecl ghost_backend_v_has_tlas(void) { return gVLastTlas != NULL; }

static uint64_t ghv_aligned(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }

/* query build sizes for a single-geometry descriptor */
static int ghv_as_query_sizes(uint32_t asType, const GhVkAsGeometry* geoms, uint32_t nGeoms,
                              const uint32_t* primCounts, GhVkAsBuildSizes* out) {
    if (!ghv_device_init() || !VD.rt || !VK.vkGetAccelerationStructureBuildSizesKHR) return 0;
    GhVkAsBuildGeomInfo info = {};
    info.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR;
    info.type = asType;
    info.flags = VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_TRACE_BIT_KHR;
    info.mode = VK_BUILD_ACCELERATION_STRUCTURE_MODE_BUILD_KHR;
    info.geometryCount = nGeoms;
    info.pGeometries = geoms;
    memset(out, 0, sizeof *out);
    out->sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR;
    /* VK_ACCELERATION_STRUCTURE_BUILD_TYPE_HOST_KHR is 0; DEVICE is 1.
       Querying HOST sizes returns zero device scratch and host-sized storage,
       which a device build then overruns (DEVICE_LOST). */
    VK.vkGetAccelerationStructureBuildSizesKHR(VD.dev, 1 /*DEVICE*/, &info, primCounts, out);
    {
        static int qlog = 0;
        if (qlog < 6) {
            qlog++;
            gh_blog("BV: sizequery type=%u nGeoms=%u prim=%u -> as=%llu upd=%llu build=%llu",
                    asType, nGeoms, (primCounts ? primCounts[0] : 0),
                    (unsigned long long)out->accelerationStructureSize,
                    (unsigned long long)out->updateScratchSize,
                    (unsigned long long)out->buildScratchSize);
        }
    }
    return out->accelerationStructureSize != 0;
}

/* create AS storage + AS object; returns 1 on success */
static int ghv_as_alloc(GhVAccel* a, uint32_t asType, VkDeviceSize asSize) {
    uint32_t upBda = VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_STORAGE_BIT_KHR;
    /* No export: only the C wavefront buffers are imported by CUDA.  Asking
       for an OPAQUE_WIN32 handle on every AS allocation puts the storage in
       the driver's exportable path, which hangs real builds on this AMD
       driver (observed as a multi-second stall + DEVICE_LOST). */
    if (!ghv_buf_create(&a->storage, asSize, upBda, 0, 0)) return 0;
    GhVkAsCreateInfo ci = {};
    ci.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_CREATE_INFO_KHR;
    ci.buffer = a->storage.buf;
    ci.offset = 0;
    ci.size = asSize;
    ci.type = asType;
    if (VK.vkCreateAccelerationStructureKHR(VD.dev, &ci, NULL, &a->as) != VK_SUCCESS || !a->as) {
        gh_blog("BV: vkCreateAccelerationStructureKHR failed");
        return 0;
    }
    GhVkAsAddrInfo ai = { VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_DEVICE_ADDRESS_INFO_KHR, NULL, a->as };
    a->addr = VK.vkGetAccelerationStructureDeviceAddressKHR ? VK.vkGetAccelerationStructureDeviceAddressKHR(VD.dev, &ai) : 0;
    a->asSize = asSize;
    return 1;
}

typedef struct GhVGeoUpload { /* per-geometry host-bounce bookkeeping */
    GhVkBuf buf;      /* uploaded VK-side copy */
    int used;
} GhVGeoUpload;

/* Build a BLAS from the bounce-uploaded geometry descriptors. Caller owns bufs lifetime during call. */
static GhVAccel* ghv_as_build_common(int isTLAS, const GhVkAsGeometry* geoms, uint32_t nGeoms,
                                     const uint32_t* primCounts, uint32_t vkFlags,
                                     const char* tag) {
    if (!ghv_device_init()) return NULL;
    if (!VD.rt) { gh_blog("BV: AS build %s skipped (no RT device)", tag); return NULL; }
    GhVkAsBuildSizes sizes;
    /* Must match the building flags exactly: the size query below always asks
       for fast-trace, so the build has to use it too.  A mismatch lets the
       build write past the queried storage (observed as a 2.8 s GPU stall and
       VK_ERROR_DEVICE_LOST on the next submit). */
    uint32_t fl = vkFlags | VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_TRACE_BIT_KHR;
    if (ghv_as_query_sizes(isTLAS ? VK_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL_KHR
                                  : VK_ACCELERATION_STRUCTURE_TYPE_BOTTOM_LEVEL_KHR,
                           geoms, nGeoms, primCounts, &sizes) == 0) {
        gh_blog("BV: %s size query failed", tag);
        return NULL;
    }
    GhVAccel* a = (GhVAccel*)calloc(1, sizeof(GhVAccel));
    a->isTLAS = isTLAS; a->flags = vkFlags;
    if (!ghv_as_alloc(a, isTLAS ? VK_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL_KHR
                                : VK_ACCELERATION_STRUCTURE_TYPE_BOTTOM_LEVEL_KHR,
                      sizes.accelerationStructureSize)) { free(a); return NULL; }
    /* scratch */
    GhVkBuf scratch = {};
    VkDeviceSize scSize = sizes.buildScratchSize + VD.scratchAlign;
    if (!ghv_buf_create(&scratch, scSize, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, 0, 0)) {
        gh_blog("BV: %s scratch alloc fail", tag); free(a); return NULL;
    }
    uint64_t scAddr = ghv_aligned(scratch.addr, VD.scratchAlign);

    GhVkAsBuildGeomInfo info = {};
    info.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR;
    info.type = isTLAS ? VK_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL_KHR
                       : VK_ACCELERATION_STRUCTURE_TYPE_BOTTOM_LEVEL_KHR;
    info.flags = fl;
    info.mode = VK_BUILD_ACCELERATION_STRUCTURE_MODE_BUILD_KHR;
    info.dstAccelerationStructure = a->as;
    info.geometryCount = nGeoms;
    info.pGeometries = geoms;
    info.scratchData.deviceAddress = scAddr;

    std::vector<GhVkAsBuildRangeInfo> ranges(nGeoms);
    for (uint32_t i = 0; i < nGeoms; i++) {
        ranges[i].primitiveCount = primCounts[i];
        ranges[i].primitiveOffset = 0;
        ranges[i].firstVertex = 0;
        ranges[i].transformOffset = 0;
    }
    const GhVkAsBuildRangeInfo* pr[1] = { ranges.data() };

    GhVkCmd cmd = {};
    ULONGLONG tb0 = GetTickCount64();
    if (!ghv_cmd_begin(&cmd)) { ghv_buf_free(&scratch); free(a); return NULL; }
    ULONGLONG tb1 = GetTickCount64();
    {
        /* GHOST_CORE_C_ASDRY=1 isolates the AS build command from the V-side
           data plumbing: everything is allocated and submitted, but the
           build call itself is skipped. */
        char dry[8] = {0};
        int isDry = GetEnvironmentVariableA("GHOST_CORE_C_ASDRY", dry, sizeof(dry)) && dry[0] == '1';
        if (!isDry) VK.vkCmdBuildAccelerationStructuresKHR(cmd.cb, 1, &info, pr);
    }
    ULONGLONG tb2 = GetTickCount64();
    /* barrier: AS write -> AS/compute read */
    GhVkMemBarrier mb = { VK_STRUCTURE_TYPE_MEMORY_BARRIER, NULL,
        VK_ACCESS_ACCELERATION_STRUCTURE_WRITE_BIT_KHR,
        VK_ACCESS_ACCELERATION_STRUCTURE_READ_BIT_KHR | VK_ACCESS_SHADER_READ_BIT };
    VK.vkCmdPipelineBarrier(cmd.cb, VK_PIPELINE_STAGE_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
        VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
        0, 1, &mb, 0, NULL, 0, NULL);
    int ok = ghv_cmd_submit_wait(&cmd);
    ULONGLONG tb3 = GetTickCount64();
    static int stageLog = 0;
    if (stageLog < 6) {
        stageLog++;
        gh_blog("BV: AS stage %s begin=%llums record=%llums submitwait=%llums ok=%d asAddr=%llu scAddr=%llu asSize=%llu scSize=%llu",
                tag, (unsigned long long)(tb1 - tb0), (unsigned long long)(tb2 - tb1),
                (unsigned long long)(tb3 - tb2), ok,
                (unsigned long long)a->storage.addr, (unsigned long long)scAddr,
                (unsigned long long)a->asSize, (unsigned long long)sizes.buildScratchSize);
    }
    ghv_buf_free(&scratch);
    if (!ok) { gh_blog("BV: %s build submit fail", tag); free(a); return NULL; }

    a->publicHandle = (uint64_t)(uintptr_t)a;
    gVAccels.push_back(a);
    a->prims = 0;
    for (uint32_t i = 0; i < nGeoms; i++) a->prims += primCounts[i];
    gh_blog("BV: %s built: prims=%u asSize=%llu addr=%llu", tag, a->prims,
            (unsigned long long)a->asSize, (unsigned long long)a->addr);
    return a;
}

/* ---- build from real OptiX inputs (TRIANGLES / CUSTOM_PRIMITIVES / INSTANCES) ---- */
/* cuSrcAddrs are CUDA device pointers (ZLUDA); data is host-bounced into VK buffers.
   Returns accel record; caller wraps into whatever public handle it needs. */
extern "C" int __cdecl ghost_backend_v_accel_build(const void* buildInputs, unsigned nInputs,
                                                   unsigned optixBuildFlags, void** outRec);
extern "C" int __cdecl ghost_backend_v_accel_compact(void* srcRec, void** outRec);
extern "C" int __cdecl ghost_backend_v_accel_lookup(unsigned long long publicHandle, void** outRec);

/* translate + build; requires optix_abi.h types (OptixBuildInput) */
extern "C" int __cdecl ghost_backend_v_accel_build(const void* buildInputs, unsigned nInputs,
                                                   unsigned optixBuildFlags, void** outRec)
{
    GhVkLockGuard gk;
    if (outRec) *outRec = NULL;
    if (!ghv_device_init() || !VD.rt) { gh_blog("BV: accelBuild deferred (rt=%d)", VD.rt); return 0; }
    if (!buildInputs || !nInputs) return 0;

    std::vector<GhVkAsGeometry> geoms;
    std::vector<uint32_t> prims;
    std::vector<GhVkBuf> uploads; /* keep alive until build completes */
    uint32_t vkFlags = ghv_map_build_flags(optixBuildFlags);
    int anyIAS = 0;

    for (unsigned gi = 0; gi < nInputs; gi++) {
        const OptixBuildInput* bi = ((const OptixBuildInput*)buildInputs) + gi;
        int32_t t = (int32_t)bi->type;
        if (t == 0x2141) { /* TRIANGLES */
            const OptixBuildInputTriangleArray* ta = &bi->triangleArray;
            uint32_t vfmt = 0, velem = 0, ifmt = 0, ielem = 0;
            if (!ghv_map_vertex_format((unsigned)ta->vertexFormat, &vfmt, &velem)) {
                gh_blog("BV: BLAS[%u] unsupported vertex format 0x%x", gi, (unsigned)ta->vertexFormat);
                continue;
            }
            if (!ghv_map_index_format((unsigned)ta->indexFormat, &ifmt, &ielem)) {
                gh_blog("BV: BLAS[%u] unsupported index format 0x%x", gi, (unsigned)ta->indexFormat);
                continue;
            }
            uint32_t vstride = ta->vertexStrideInBytes ? ta->vertexStrideInBytes : velem;
            size_t vbytes = (size_t)ta->numVertices * vstride;
            GhVkBuf vbuf = {};
            if (!ghv_buf_create(&vbuf, vbytes, VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
                                VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 1)) continue;
            if (ta->vertexBuffers && ta->vertexBuffers[0]) {
                if (!ghv_cu_to_vk(&vbuf, 0, (unsigned long long)ta->vertexBuffers[0], vbytes)) {
                    gh_blog("BV: BLAS[%u] vertex bounce failed (%zuB)", gi, vbytes);
                    ghv_buf_free(&vbuf);
                    continue;
                }
            } else { gh_blog("BV: BLAS[%u] has no vertex buffer", gi); ghv_buf_free(&vbuf); continue; }

            GhVkAsGeometry g = {};
            g.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
            g.geometryType = VK_GEOMETRY_TYPE_TRIANGLES_KHR;
            g.geometry.triangles.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_TRIANGLES_DATA_KHR;
            g.geometry.triangles.vertexFormat = vfmt;
            g.geometry.triangles.vertexData.deviceAddress = vbuf.addr;
            g.geometry.triangles.vertexStride = vstride;
            g.geometry.triangles.maxVertex = ta->numVertices ? ta->numVertices - 1 : 0;
            g.geometry.triangles.indexType = VK_INDEX_TYPE_NONE_KHR;
            uint32_t tris = ta->numIndexTriplets;
            if (ta->indexBuffer && ta->numIndexTriplets) {
                g.geometry.triangles.indexType = ifmt;
                uint32_t istride = ta->indexStrideInBytes ? ta->indexStrideInBytes : ielem * 3;
                size_t ibytes = (size_t)ta->numIndexTriplets * istride;
                GhVkBuf ibuf = {};
                if (ghv_buf_create(&ibuf, ibytes, VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
                                   VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 1)
                    && ghv_cu_to_vk(&ibuf, 0, (unsigned long long)ta->indexBuffer, ibytes)) {
                    g.geometry.triangles.indexData.deviceAddress = ibuf.addr;
                    uploads.push_back(ibuf);
                } else {
                    gh_blog("BV: BLAS[%u] index bounce failed; switching to non-indexed", gi);
                    g.geometry.triangles.indexType = VK_INDEX_TYPE_NONE_KHR;
                    tris = ta->numVertices / 3;
                }
            } else {
                tris = ta->numVertices / 3;
            }
            if (ta->preTransform) {
                GhVkBuf tbuf = {};
                if (ghv_buf_create(&tbuf, 48, VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
                                   VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 1)
                    && ghv_cu_to_vk(&tbuf, 0, (unsigned long long)ta->preTransform, 48)) {
                    g.geometry.triangles.transformData.deviceAddress = tbuf.addr;
                    uploads.push_back(tbuf);
                }
            }
            uint32_t faceCull = 0;
            g.flags = ghv_map_geometry_flags(ta->flags, ta->numSbtRecords, &faceCull);
            if (faceCull) gh_blog("BV: BLAS[%u] DISABLE_TRIANGLE_FACE_CULLING: deferred to instance flags", gi);
            uploads.push_back(vbuf);
            geoms.push_back(g);
            prims.push_back(tris);
            if (ta->opacityMicromap.opacityMicromapArray) gh_blog("BV: BLAS[%u] OMM input ignored (unsupported)", gi);
        } else if (t == 0x2142) { /* CUSTOM_PRIMITIVES (AABBs) */
            const OptixBuildInputCustomPrimitiveArray* ca = &bi->customPrimitiveArray;
            uint32_t stride = ca->strideInBytes ? ca->strideInBytes : 24;
            if (stride % 8) { gh_blog("BV: AABB stride %u not multiple of 8", stride); continue; }
            size_t abytes = (size_t)ca->numPrimitives * stride;
            GhVkBuf abuf = {};
            if (!ghv_buf_create(&abuf, abytes, VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
                                VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 1)) continue;
            if (!ca->aabbBuffers || !ca->aabbBuffers[0] ||
                !ghv_cu_to_vk(&abuf, 0, (unsigned long long)ca->aabbBuffers[0], abytes)) {
                gh_blog("BV: AABB[%u] bounce failed", gi); ghv_buf_free(&abuf); continue;
            }
            GhVkAsGeometry g = {};
            g.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
            g.geometryType = VK_GEOMETRY_TYPE_AABBS_KHR;
            g.geometry.aabbs.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_AABBS_DATA_KHR;
            g.geometry.aabbs.data.deviceAddress = abuf.addr;
            g.geometry.aabbs.stride = stride;
            uploads.push_back(abuf);
            geoms.push_back(g);
            prims.push_back(ca->numPrimitives);
            gh_blog("BV: AABB[%u] n=%u stride=%u (custom prims need intersection prog on-device)", gi, ca->numPrimitives, stride);
        } else if (t == 0x2143 || t == 0x2144) { /* INSTANCES / INSTANCE_POINTERS */
            const OptixBuildInputInstanceArray* ia = &bi->instanceArray;
            anyIAS = 1;
            int isPtrs = (t == 0x2144);
            uint32_t stride = ia->instanceStride ? ia->instanceStride : (isPtrs ? 8u : 80u); /* sizeof(OptixInstance) or ptr */
            size_t ibytes = (size_t)ia->numInstances * stride;
            void* host = ghv_cu_dtoh((unsigned long long)ia->instances, ibytes);
            if (!host) { gh_blog("BV: IAS instances bounce failed (%zuB)", ibytes); continue; }
            std::vector<uint8_t> vkInst((size_t)ia->numInstances * 64);
            uint32_t droppedAcc = 0;
            uint32_t resolved = 0;
            for (uint32_t k = 0; k < ia->numInstances; k++) {
                const uint8_t* src = (const uint8_t*)host + (size_t)k * stride;
                uint8_t onestack[80];
                if (isPtrs) {
                    /* array of CUdeviceptr pointing at OptixInstance records */
                    uint64_t p = 0; memcpy(&p, src, 8);
                    if (!p) { gh_blog("BV: IAS ptrs[%u] null", k); continue; }
                    void* one = ghv_cu_dtoh(p, 80);
                    if (!one) { gh_blog("BV: IAS ptrs[%u] bounce fail", k); continue; }
                    memcpy(onestack, one, 80); free(one);
                    src = onestack;
                }
                uint64_t childHandle = 0;
                memcpy(&childHandle, src + 64, 8);
                GhVAccel* child = ghv_accel_find(childHandle);
                uint64_t childAddr = child ? child->addr : 0;
                if (!child) gh_blog("BV: IAS inst[%u] child handle %llu unresolved", k, (unsigned long long)childHandle);
                else resolved++;
                if (k == 0) {
                    float mt[12]; memcpy(mt, src, 48);
                    uint32_t iid0 = 0, vis0 = 0, off0 = 0, fl0 = 0;
                    memcpy(&iid0, src + 48, 4); memcpy(&off0, src + 52, 4);
                    memcpy(&vis0, src + 56, 4); memcpy(&fl0, src + 60, 4);
                    gh_blog("BV: IAS inst0 m=[%g %g %g %g | %g %g %g %g | %g %g %g %g] iid=%u sbt=%u vis=0x%x flags=0x%x child=%llu",
                            mt[0],mt[1],mt[2],mt[3], mt[4],mt[5],mt[6],mt[7], mt[8],mt[9],mt[10],mt[11],
                            iid0, off0, vis0, fl0, (unsigned long long)childAddr);
                }
                uint32_t dropped = 0;
                ghv_pack_vk_instance(vkInst.data() + (size_t)k * 64, src, childAddr, &dropped);
                droppedAcc |= dropped;
            }
            free(host);
            if (droppedAcc) gh_blog("BV: IAS instance flags dropped bits=0x%x (micromap flags unsupported)", droppedAcc);
            GhVkBuf ibuf = {};
            if (!ghv_buf_create(&ibuf, vkInst.size(), VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
                                VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 1)) continue;
            if (!ghv_vk_write(&ibuf, 0, vkInst.data(), vkInst.size())) { ghv_buf_free(&ibuf); continue; }
            GhVkAsGeometry g = {};
            g.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
            g.geometryType = VK_GEOMETRY_TYPE_INSTANCES_KHR;
            g.geometry.instances.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_INSTANCES_DATA_KHR;
            g.geometry.instances.arrayOfPointers = VK_FALSE;
            g.geometry.instances.data.deviceAddress = ibuf.addr;
            uploads.push_back(ibuf);
            geoms.push_back(g);
            prims.push_back(ia->numInstances);
            gh_blog("BV: IAS n=%u resolved=%u", ia->numInstances, resolved);
        } else if (t == 0x2145 || t == 0x2146) {
            gh_blog("BV: build input type 0x%x (curves/spheres) — unsupported (no corpus use)", (unsigned)t);
        } else {
            gh_blog("BV: unknown build input type 0x%x", (unsigned)t);
        }
    }
    if (geoms.empty()) { gh_blog("BV: no buildable geometry"); return 0; }

    GhVAccel* a = ghv_as_build_common(anyIAS ? 1 : 0, geoms.data(), (uint32_t)geoms.size(), prims.data(), vkFlags,
                                      anyIAS ? "TLAS" : "BLAS");
    for (size_t i = 0; i < uploads.size(); i++) ghv_buf_free(&uploads[i]);
    if (!a) return 0;
    if (anyIAS) gVLastTlas = a;
    if (outRec) *outRec = a;
    return 1;
}

/* ======================================================================
   Backend C: deferred accel builds from Backend H's device copies.
   Cycles' BLAS builds run on many threads; submitting Vulkan work from all
   of them while ZLUDA/HIP is also copying on other threads loses the device.
   The C path instead records nothing at build time and calls this once, on
   the launch thread, after all H accel work has finished.
   ====================================================================== */
extern "C" int __cdecl ghost_backend_v_build_gas(unsigned long long vptr, unsigned nVerts, unsigned vStride,
                                                 unsigned long long iptr, unsigned nTris, unsigned iStride,
                                                 void** outRec) {
    GhVkLockGuard gk;
    if (outRec) *outRec = NULL;
    if (!ghv_device_init() || !VD.rt) return 0;
    if (!vptr || !nVerts || !nTris || !iptr) return 0;
    if (!vStride) vStride = 12;
    if (!iStride) iStride = 12;
    if (iStride != 12) {
        gh_blog("BV: core-c BLAS index stride %u unsupported (need packed uint32 triples)", iStride);
        return 0;
    }
    size_t vbytes = (size_t)nVerts * vStride;
    size_t ibytes = (size_t)nTris * iStride;
    static int prepLog = 0;
    ULONGLONG t0 = GetTickCount64(), t1 = 0, t2 = 0, t3 = 0, t4 = 0;
    GhVkBuf vbuf = {}, ibuf = {};
    if (!ghv_buf_create(&vbuf, vbytes, VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 0)) return 0;
    t1 = GetTickCount64();
    if (!ghv_cu_to_vk(&vbuf, 0, vptr, vbytes)) { ghv_buf_free(&vbuf); return 0; }
    t2 = GetTickCount64();
    if (!ghv_buf_create(&ibuf, ibytes, VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 0)) { ghv_buf_free(&vbuf); return 0; }
    if (!ghv_cu_to_vk(&ibuf, 0, iptr, ibytes)) { ghv_buf_free(&vbuf); ghv_buf_free(&ibuf); return 0; }
    t3 = GetTickCount64();
    if (prepLog < 8) {
        prepLog++;
        const uint32_t* ixp = (const uint32_t*)ibuf.mapped;
        unsigned maxIx = 0;
        if (ixp) for (size_t t = 0; t < (size_t)nTris * 3; t++) if (ixp[t] > maxIx) maxIx = ixp[t];
        const float* vp = (const float*)vbuf.mapped;
        int badVert = 0;
        if (vp) for (size_t k = 0; k < (size_t)nVerts * 3 && k < 4096; k++) if (!(vp[k] == vp[k])) badVert++;
        gh_blog("BV: c-BLAS prep nVerts=%u nTris=%u maxIndex=%u badVert=%d vA=%llu iA=%llu",
                nVerts, nTris, maxIx, badVert,
                (unsigned long long)vbuf.addr, (unsigned long long)ibuf.addr);
    }

    GhVkAsGeometry g = {};
    g.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
    g.geometryType = VK_GEOMETRY_TYPE_TRIANGLES_KHR;
    g.geometry.triangles.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_TRIANGLES_DATA_KHR;
    g.geometry.triangles.vertexFormat = VK_FORMAT_R32G32B32_SFLOAT;
    g.geometry.triangles.vertexData.deviceAddress = vbuf.addr;
    g.geometry.triangles.vertexStride = vStride;
    g.geometry.triangles.maxVertex = nVerts - 1;
    g.geometry.triangles.indexType = VK_INDEX_TYPE_UINT32;
    g.geometry.triangles.indexData.deviceAddress = ibuf.addr;
    g.flags = VK_GEOMETRY_OPAQUE_BIT_KHR;
    uint32_t primCnt = nTris;
    GhVAccel* a = ghv_as_build_common(0, &g, 1, &primCnt, 0, "c-BLAS");
    t4 = GetTickCount64();
    if (prepLog < 8)
        gh_blog("BV: c-BLAS timing vbuf=%llums vcopy=%llums ibuf=%llums build=%llums ok=%d",
                (unsigned long long)(t1 - t0), (unsigned long long)(t2 - t1),
                (unsigned long long)(t3 - t2), (unsigned long long)(t4 - t3), a ? 1 : 0);
    if (!a) { ghv_buf_free(&vbuf); ghv_buf_free(&ibuf); return 0; }
    /* The BLAS is self-contained: drop the source copies immediately so the V
       side does not mirror the whole scene's geometry in VRAM. */
    ghv_buf_free(&vbuf);
    ghv_buf_free(&ibuf);
    if (outRec) *outRec = a;
    return 1;
}

extern "C" int __cdecl ghost_backend_v_build_ias(unsigned long long instPtr, unsigned nInst, unsigned stride,
                                                 void** outRec) {
    GhVkLockGuard gk;
    if (outRec) *outRec = NULL;
    if (!ghv_device_init() || !VD.rt) return 0;
    if (!instPtr || !nInst) return 0;
    if (!stride) stride = 80;
    size_t ibytes = (size_t)nInst * stride;
    void* host = ghv_cu_dtoh(instPtr, ibytes);
    if (!host) { gh_blog("BV: core-c IAS bounce fail (%zuB)", ibytes); return 0; }
    std::vector<uint8_t> vkInst((size_t)nInst * 64);
    uint32_t resolved = 0;
    static int instDump = 0;
    for (uint32_t k = 0; k < nInst; k++) {
        const uint8_t* src = (const uint8_t*)host + (size_t)k * stride;
        if (instDump < 8) {
            instDump++;
            const float* mt = (const float*)src;
            uint32_t iid = 0, sbt = 0, vis = 0, fl = 0;
            memcpy(&iid, src + 48, 4); memcpy(&sbt, src + 52, 4);
            memcpy(&vis, src + 56, 4); memcpy(&fl, src + 60, 4);
            gh_blog("BV: inst[%u] m=[%g %g %g %g | %g %g %g %g | %g %g %g %g] iid=%u sbt=%u vis=0x%x fl=0x%x",
                    k, mt[0],mt[1],mt[2],mt[3], mt[4],mt[5],mt[6],mt[7], mt[8],mt[9],mt[10],mt[11],
                    iid, sbt, vis, fl);
        }
        uint64_t childHandle = 0;
        memcpy(&childHandle, src + 64, 8);
        GhVAccel* child = ghv_accel_find(childHandle);
        if (child) resolved++;
        else gh_blog("BV: core-c IAS inst[%u] child %llu unresolved", k, (unsigned long long)childHandle);
        ghv_pack_vk_instance(vkInst.data() + (size_t)k * 64, src, child ? child->addr : 0, NULL);
    }
    {
        unsigned emptyChild = 0, iasChild = 0;
        for (uint32_t k = 0; k < nInst; k++) {
            uint64_t ch = 0;
            memcpy(&ch, (const uint8_t*)host + (size_t)k * stride + 64, 8);
            GhVAccel* c = ghv_accel_find(ch);
            if (c && c->prims == 0) emptyChild++;
            if (c && c->isTLAS) iasChild++;
        }
        gh_blog("BV: core-c TLAS children resolved=%u/%u emptyPrims=%u iasChildren=%u",
                resolved, nInst, emptyChild, iasChild);
    }
    free(host);
    if (resolved != nInst) {
        gh_blog("BV: core-c TLAS aborted (%u/%u children resolved)", resolved, nInst);
        return 0;
    }
    GhVkBuf ibuf = {};
    if (!ghv_buf_create(&ibuf, vkInst.size(), VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 1)) return 0;
    if (!ghv_vk_write(&ibuf, 0, vkInst.data(), vkInst.size())) { ghv_buf_free(&ibuf); return 0; }
    GhVkAsGeometry g = {};
    g.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
    g.geometryType = VK_GEOMETRY_TYPE_INSTANCES_KHR;
    g.geometry.instances.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_INSTANCES_DATA_KHR;
    g.geometry.instances.arrayOfPointers = VK_FALSE;
    g.geometry.instances.data.deviceAddress = ibuf.addr;
    uint32_t icnt = nInst;
    GhVAccel* a = ghv_as_build_common(1, &g, 1, &icnt, 0, "c-TLAS");
    if (!a) { ghv_buf_free(&ibuf); return 0; }
    ghv_buf_free(&ibuf);   /* TLAS is self-contained */
    {
        char dry[8] = {0};
        if (GetEnvironmentVariableA("GHOST_CORE_C_ASDRY", dry, sizeof(dry)) && dry[0] == '1') {
            if (outRec) *outRec = a;
            gh_blog("BV: core-c TLAS dry-built inst=%u resolved=%u (no AS build)", nInst, resolved);
            return 1;
        }
    }
    gVLastTlas = a;
    gh_blog("BV: core-c TLAS built inst=%u resolved=%u", nInst, resolved);
    if (outRec) *outRec = a;
    return 1;
}

extern "C" int __cdecl ghost_backend_v_accel_lookup(unsigned long long publicHandle, void** outRec) {
    GhVAccel* a = ghv_accel_find(publicHandle);
    if (outRec) *outRec = a;
    return a ? 1 : 0;
}

extern "C" int __cdecl ghost_backend_v_accel_compact(void* srcRec, void** outRec) {
    GhVkLockGuard gk;
    /* Spec-correct compaction: query compacted size, build clone into smaller storage. */
    if (outRec) *outRec = NULL;
    GhVAccel* src = (GhVAccel*)srcRec;
    if (!src || !VD.rt || !VK.vkCmdWriteAccelerationStructuresPropertiesKHR) return 0;
    VkQueryPool qp = NULL;
    GhVkQueryPoolCreateInfo qci = { VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO, NULL, 0,
        VK_QUERY_TYPE_ACCELERATION_STRUCTURE_COMPACTED_SIZE_KHR, 1, 0 };
    if (VK.vkCreateQueryPool(VD.dev, &qci, NULL, &qp) != VK_SUCCESS) { gh_blog("BV: compact querypool fail"); return 0; }
    GhVkCmd cmd = {};
    if (!ghv_cmd_begin(&cmd)) { VK.vkDestroyQueryPool(VD.dev, qp, NULL); return 0; }
    VK.vkCmdResetQueryPool(cmd.cb, qp, 0, 1);
    VK.vkCmdWriteAccelerationStructuresPropertiesKHR(cmd.cb, 1, &src->as,
        VK_QUERY_TYPE_ACCELERATION_STRUCTURE_COMPACTED_SIZE_KHR, qp, 0);
    if (!ghv_cmd_submit_wait(&cmd)) { VK.vkDestroyQueryPool(VD.dev, qp, NULL); return 0; }
    uint64_t compactSize = 0;
    if (VK.vkGetQueryPoolResults(VD.dev, qp, 0, 1, sizeof compactSize, &compactSize, 8,
                                 VK_QUERY_RESULT_64_BIT) != VK_SUCCESS) {
        VK.vkDestroyQueryPool(VD.dev, qp, NULL); gh_blog("BV: compact query read fail"); return 0;
    }
    VK.vkDestroyQueryPool(VD.dev, qp, NULL);
    if (!compactSize) { gh_blog("BV: compacted size 0"); return 0; }
    GhVAccel* dst = (GhVAccel*)calloc(1, sizeof(GhVAccel));
    dst->isTLAS = src->isTLAS; dst->flags = src->flags;
    if (!ghv_as_alloc(dst, src->isTLAS ? VK_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL_KHR
                                     : VK_ACCELERATION_STRUCTURE_TYPE_BOTTOM_LEVEL_KHR, compactSize)) { free(dst); return 0; }
    GhVkAsCopyInfo cp = { VK_STRUCTURE_TYPE_COPY_ACCELERATION_STRUCTURE_INFO_KHR, NULL, src->as, dst->as,
        VK_COPY_ACCELERATION_STRUCTURE_MODE_COMPACT_KHR };
    GhVkCmd c2 = {};
    if (!ghv_cmd_begin(&c2)) { free(dst); return 0; }
    VK.vkCmdCopyAccelerationStructureKHR(c2.cb, &cp);
    if (!ghv_cmd_submit_wait(&c2)) { free(dst); return 0; }
    if (VK.vkGetAccelerationStructureDeviceAddressKHR) {
        GhVkAsAddrInfo ai = { VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_DEVICE_ADDRESS_INFO_KHR, NULL, dst->as };
        dst->addr = VK.vkGetAccelerationStructureDeviceAddressKHR(VD.dev, &ai);
    }
    dst->asSize = compactSize; dst->publicHandle = (uint64_t)(uintptr_t)dst; dst->compacted = 1;
    gVAccels.push_back(dst);
    gh_blog("BV: compacted %llu -> %llu bytes", (unsigned long long)src->asSize, (unsigned long long)compactSize);
    if (outRec) *outRec = dst;
    return 1;
}

/* ======================================================================
   6a. MODULE / PG / PIPELINE REGISTRY (mirrors Backend H ordinality rules)
   ====================================================================== */
typedef struct GhVModule {
    unsigned id;
    std::string ptx;
} GhVModule;
typedef struct GhVPg {
    unsigned kind;            /* 0x2421 raygen, 0x2422 miss, 0x2423 exception, 0x2424 hitgroup, 0x2425 callables */
    unsigned modId;
    unsigned pgOrdinal;       /* global registration order — SBT index semantics, shared with H */
    std::string entryCH, entryAH, entryIS, entrySingle, entryDC, entryCC;
} GhVPg;
typedef struct GhVPipe {
    std::vector<unsigned> groups;
    unsigned rgOrdinal;
    VkShaderModule shader;
    VkPipelineLayout pipeLayout;
    VkPipeline pipeline;
    int built;
} GhVPipe;

static std::vector<GhVModule*> gVMods;
static std::vector<GhVPg*>     gVPgs;
static std::vector<GhVPipe*>   gVPipes;

extern "C" int __cdecl ghost_backend_v_module_create(const char* input, size_t sz, void** outRec) {
    if (outRec) *outRec = NULL;
    if (!input || !sz) return 0;
    GhVModule* m = new GhVModule();
    m->id = (unsigned)gVMods.size();
    m->ptx.assign(input, sz);
    gVMods.push_back(m);
    gh_blog("BV: module[%u] recorded (%zuB ptx)", m->id, sz);
    if (outRec) *outRec = m;
    return 1;
}
/* names[6]: [0]=single(raygen/miss/exception) [1]=CH [2]=AH [3]=IS [4]=DC [5]=CC */
extern "C" int __cdecl ghost_backend_v_pg_create(unsigned kind, const char* const names[6],
                                                 void* modRec, void** outPg) {
    if (outPg) *outPg = NULL;
    GhVPg* p = new GhVPg();
    p->kind = kind;
    p->modId = modRec ? ((GhVModule*)modRec)->id : ~0u;
    p->pgOrdinal = (unsigned)gVPgs.size();
    if (names) {
        if (names[0]) p->entrySingle = names[0];
        if (names[1]) p->entryCH = names[1];
        if (names[2]) p->entryAH = names[2];
        if (names[3]) p->entryIS = names[3];
        if (names[4]) p->entryDC = names[4];
        if (names[5]) p->entryCC = names[5];
    }
    gVPgs.push_back(p);
    gh_blog("BV: pg[%u] kind=0x%x entry='%s'", p->pgOrdinal, kind, p->entrySingle.c_str());
    if (outPg) *outPg = p;
    return 1;
}
extern "C" unsigned __cdecl ghost_backend_v_pg_ordinal(void* pgRec) {
    return pgRec ? ((GhVPg*)pgRec)->pgOrdinal : ~0u;
}
extern "C" int __cdecl ghost_backend_v_pipeline_create(const unsigned* ords, unsigned n, void** outPipe) {
    if (outPipe) *outPipe = NULL;
    GhVPipe* p = new GhVPipe();
    p->rgOrdinal = ~0u; p->shader = NULL; p->pipeLayout = NULL; p->pipeline = NULL; p->built = 0;
    for (unsigned i = 0; i < n; i++) {
        p->groups.push_back(ords[i]);
        if (ords[i] < gVPgs.size() && gVPgs[ords[i]] && gVPgs[ords[i]]->kind == 0x2421u)
            p->rgOrdinal = ords[i];
    }
    gVPipes.push_back(p);
    gh_blog("BV: pipeline[%zu] groups=%u rgOrdinal=%u", gVPipes.size() - 1, n, p->rgOrdinal);
    if (outPipe) *outPipe = p;
    return 1;
}

/* ======================================================================
   6b. GLSL DISPATCH GENERATOR (per pipeline, mirrors Backend H's switch)
   ====================================================================== */
/* Pure function (host-testable): emits a GLSL 460 rayQuery compute source with
   dispatch switches over PG ordinals. Entry points from translated modules are
   OPTIONAL; the generator emits them as extern-linked function–style decls. */
static std::string ghv_gen_dispatch_glsl(const GhVPipe* pipe) {
    std::string s;
    s += "#version 460\n";
    s += "#extension GL_EXT_ray_query : require\n";
    s += "layout(local_size_x = 8, local_size_y = 8, local_size_z = 1) in;\n";
    s += "layout(binding = 0) uniform accelerationStructureEXT ghostTlas;\n";
    s += "struct GhSbtEnt { uint pgOrdinal; uint spare0; uint64_t userPtr; };\n";
    s += "layout(binding = 1, std430) buffer SBTEnt { GhSbtEnt hits[]; } sbtHit;\n";
    s += "layout(binding = 2, std430) buffer SBTMiss { GhSbtEnt miss[]; } sbtMiss;\n";
    s += "layout(binding = 3, std430) buffer Out { vec4 px[]; } outBuf;\n";
    s += "layout(binding = 4) uniform Cfg { uvec3 dims; uint nAccel; uint64_t accelTab; uint64_t stateBase; } cfg;\n";
    /* one extern decl per entry (slang link-time resolution) */
    for (size_t i = 0; i < pipe->groups.size(); i++) {
        unsigned gp = pipe->groups[i];
        if (gp >= gVPgs.size() || !gVPgs[gp]) continue;
        const GhVPg* g = gVPgs[gp];
        if (!g->entrySingle.empty()) {
            s += "void ghv_pg_" + std::to_string(g->pgOrdinal) + "();\n"; /* forward; slang link */
        }
    }
    s += "\nvoid ghostDispMiss(uint idx){ switch(idx){\n";
    for (size_t i = 0; i < pipe->groups.size(); i++) {
        unsigned gp = pipe->groups[i];
        if (gp >= gVPgs.size() || !gVPgs[gp]) continue;
        const GhVPg* g = gVPgs[gp];
        if (g->kind == 0x2422u && !g->entrySingle.empty())
            s += "  case " + std::to_string(g->pgOrdinal) + ": ghv_pg_" + std::to_string(g->pgOrdinal) + "(); break;\n";
    }
    s += "  default: break; } }\n";
    s += "void ghostDispCH(uint idx){ switch(idx){\n";
    for (size_t i = 0; i < pipe->groups.size(); i++) {
        unsigned gp = pipe->groups[i];
        if (gp >= gVPgs.size() || !gVPgs[gp]) continue;
        const GhVPg* g = gVPgs[gp];
        if (g->kind == 0x2424u && (!g->entryCH.empty() || !g->entrySingle.empty()))
            s += "  case " + std::to_string(g->pgOrdinal) + ": ghv_pg_" + std::to_string(g->pgOrdinal) + "(); break;\n";
    }
    s += "  default: break; } }\n";
    return s;
}
/* unit-test entry (exposed) */
extern "C" const char* __cdecl ghost_backend_v_gen_dispatch_test(void) {
    static std::string out;
    GhVPipe p; p.groups.push_back(0); p.rgOrdinal = 0;
    GhVPg g; g.kind = 0x2421; g.pgOrdinal = 0; g.entrySingle = "__raygen__demo";
    gVPgs.push_back(&g);
    out = ghv_gen_dispatch_glsl(&p);
    gVPgs.pop_back();
    return out.c_str();
}

/* ======================================================================
   6c. EMBEDDED SPIR-V PROBE (hand-emitted, driver-validated) + PIPELINE + LAUNCH
   ====================================================================== */
/* Minimal compute kernel: out[gid.x*8 + gid.y] = 42.0f, 8x8 dispatch.
   Purpose: prove the entire VK plumbing (instance/device/buffer/descriptor/
   pipeline/dispatch/map) end-to-end on ANY Vulkan 1.0+ device. */
static void ghv_spv_u32(std::vector<uint32_t>& v, uint32_t w) { v.push_back(w); }
static void ghv_spv_op(std::vector<uint32_t>& v, uint32_t op, const uint32_t* ops, uint32_t n) {
    v.push_back(((n + 1) << 16) | op);
    for (uint32_t i = 0; i < n; i++) v.push_back(ops[i]);
}
static void ghv_emit_probe_spirv(std::vector<uint32_t>& spv) {
    spv.clear();
    ghv_spv_u32(spv, 0x07230203u);      /* magic */
    ghv_spv_u32(spv, 0x00010000u);      /* version 1.0 */
    ghv_spv_u32(spv, 0u);               /* generator: unknown/khronos 0 */
    ghv_spv_u32(spv, 24u);              /* bound */
    ghv_spv_u32(spv, 0u);               /* schema */
    uint32_t o[8];
    o[0]=1;                                ghv_spv_op(spv, 17, o, 1);            /* OpCapability Shader */
    o[0]=0; o[1]=1;                        ghv_spv_op(spv, 14, o, 2);            /* OpMemoryModel Logical GLSL450 */
    o[0]=5; o[1]=16; o[2]=0x6e69616d; o[3]=0; ghv_spv_op(spv, 15, o, 4);        /* OpEntryPoint GLCompute %16 "main" */
    o[0]=16; o[1]=17; o[2]=8; o[3]=8; o[4]=1; ghv_spv_op(spv, 16, o, 5);        /* OpExecutionMode %16 LocalSize 8 8 1 */
    o[0]=15; o[1]=11; o[2]=28;             ghv_spv_op(spv, 71, o, 3);            /* OpDecorate %15 BuiltIn GlobalInvocationId */
    o[0]=10; o[1]=34; o[2]=0;              ghv_spv_op(spv, 71, o, 3);            /* OpDecorate %10 DescriptorSet 0 */
    o[0]=10; o[1]=33; o[2]=0;              ghv_spv_op(spv, 71, o, 3);            /* OpDecorate %10 Binding 0 */
    o[0]=7;  o[1]=6;  o[2]=4;              ghv_spv_op(spv, 71, o, 3);            /* OpDecorate %7 ArrayStride 4 */
    o[0]=8;  o[1]=3;                       ghv_spv_op(spv, 71, o, 2);            /* OpDecorate %8 BufferBlock */
    o[0]=8;  o[1]=0;  o[2]=35; o[3]=0;     ghv_spv_op(spv, 72, o, 4);            /* OpMemberDecorate %8 0 Offset 0 */
    o[0]=1;                                ghv_spv_op(spv, 19, o, 1);            /* %1 void */
    o[0]=2; o[1]=1;                        ghv_spv_op(spv, 33, o, 2);            /* %2 fn void->void */
    o[0]=3; o[1]=32; o[2]=0;               ghv_spv_op(spv, 21, o, 3);            /* %3 u32 */
    o[0]=4; o[1]=32;                       ghv_spv_op(spv, 22, o, 2);            /* %4 f32 */
    o[0]=5; o[1]=3; o[2]=3;                ghv_spv_op(spv, 23, o, 3);            /* %5 v3u32 */
    o[0]=6; o[1]=1; o[2]=5;                ghv_spv_op(spv, 32, o, 3);            /* %6 ptr Input v3u32 */
    o[0]=7; o[1]=4;                        ghv_spv_op(spv, 29, o, 2);            /* %7 rtarr f32 */
    o[0]=8; o[1]=7;                        ghv_spv_op(spv, 30, o, 2);            /* %8 struct{rt} */
    o[0]=9; o[1]=2; o[2]=8;                ghv_spv_op(spv, 32, o, 3);            /* %9 ptr Uniform %8 */
    o[0]=11; o[1]=2; o[2]=4;               ghv_spv_op(spv, 32, o, 3);            /* %11 ptr Uniform f32 */
    o[0]=3; o[1]=12; o[2]=0;               ghv_spv_op(spv, 43, o, 3);            /* %12 = u32 0 */
    o[0]=3; o[1]=13; o[2]=8;               ghv_spv_op(spv, 43, o, 3);            /* %13 = u32 8 */
    o[0]=4; o[1]=14; o[2]=0x42280000;      ghv_spv_op(spv, 43, o, 3);            /* %14 = f32 42.0 */
    o[0]=9; o[1]=10; o[2]=2;               ghv_spv_op(spv, 59, o, 3);            /* %10 = var Uniform %9 */
    o[0]=6; o[1]=15; o[2]=1;               ghv_spv_op(spv, 59, o, 3);            /* %15 = var Input %6 */
    o[0]=1; o[1]=16; o[2]=0; o[3]=2;       ghv_spv_op(spv, 54, o, 4);            /* OpFunction %16 */
    o[0]=17;                               ghv_spv_op(spv, 248, o, 1);           /* label */
    o[0]=5; o[1]=18; o[2]=15;              ghv_spv_op(spv, 61, o, 3);            /* %18 = load %15 */
    o[0]=3; o[1]=19; o[2]=18; o[3]=0;      ghv_spv_op(spv, 81, o, 4);            /* %19 = extr .x */
    o[0]=3; o[1]=20; o[2]=19; o[3]=13;     ghv_spv_op(spv, 132, o, 4);           /* %20 = mul x*8 */
    o[0]=3; o[1]=21; o[2]=18; o[3]=1;      ghv_spv_op(spv, 81, o, 4);            /* %21 = extr .y */
    o[0]=3; o[1]=22; o[2]=20; o[3]=21;     ghv_spv_op(spv, 128, o, 4);           /* %22 = add */
    o[0]=11; o[1]=23; o[2]=10; o[3]=12; o[4]=22; ghv_spv_op(spv, 65, o, 5);     /* %23 = access chain */
    o[0]=23; o[1]=14;                      ghv_spv_op(spv, 62, o, 2);            /* store */
    ghv_spv_op(spv, 253, o, 0);                                               /* OpReturn */
    ghv_spv_op(spv, 56, o, 0);                                                /* OpFunctionEnd */
}

/* ---- slang presence probe (full compile pipeline is phase-gated) ---- */
typedef struct GhSlang { HMODULE dll; void* createGlobalSession; void* versionStr; } GhSlang;
static GhSlang g_slang = { NULL, NULL, NULL };
static int ghv_slang_probe() {
    if (g_slang.dll) return 1;
    char p[MAX_PATH];
    if (GetEnvironmentVariableA("GHOST_SLANG_DLL", p, MAX_PATH)) g_slang.dll = LoadLibraryA(p);
    if (!g_slang.dll) g_slang.dll = LoadLibraryA("slang.dll");
    if (!g_slang.dll) { gh_blog("BV: slang.dll unavailable"); return 0; }
    g_slang.createGlobalSession = (void*)GetProcAddress(g_slang.dll, "slang_createGlobalSession");
    g_slang.versionStr = (void*)GetProcAddress(g_slang.dll, "slang_getVersionString");
    gh_blog("BV: slang.dll loaded (cgs=%p ver=%p)", g_slang.createGlobalSession, g_slang.versionStr);
    if (g_slang.versionStr) {
        typedef const char* (*PFN_VER)(void);
        gh_blog("BV: slang version: %s", ((PFN_VER)g_slang.versionStr)());
    }
    return g_slang.createGlobalSession != NULL;
}

/* ---- probe plumbing end-to-end (compute-only; runs on any Vulkan device) ---- */
static int ghv_run_probe() {
    if (!ghv_device_init()) { gh_blog("BV: probe: no device"); return 0; }
    std::vector<uint32_t> spv; ghv_emit_probe_spirv(spv);
    gh_blog("BV: probe SPIR-V words=%zu", spv.size());

    GhVkBuf out = {};
    if (!ghv_buf_create(&out, 64 * 4, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 0))
        { gh_blog("BV: probe out buffer fail"); return 0; }

    GhVkDescSetBind b = {}; b.binding = 0; b.descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    b.descriptorCount = 1; b.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    GhVkDescSetLayoutCreateInfo dli = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, NULL, 0, 1, &b };
    VkDescriptorSetLayout dsl = NULL;
    if (VK.vkCreateDescriptorSetLayout(VD.dev, &dli, NULL, &dsl) != VK_SUCCESS) { gh_blog("BV: probe dsl fail"); return 0; }

    GhVkDescPoolSize ps = { VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1 };
    GhVkDescPoolCreateInfo dpi = { VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, NULL, 0, 1, 1, &ps };
    VkDescriptorPool dp = NULL;
    if (VK.vkCreateDescriptorPool(VD.dev, &dpi, NULL, &dp) != VK_SUCCESS) { gh_blog("BV: probe pool fail"); return 0; }
    GhVkDescSetAllocInfo dai = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, NULL, dp, 1, &dsl };
    VkDescriptorSet ds = NULL;
    if (VK.vkAllocateDescriptorSets(VD.dev, &dai, &ds) != VK_SUCCESS) { gh_blog("BV: probe set fail"); return 0; }
    GhVkDescBufInfo dbi = { out.buf, 0, out.size };
    GhVkWriteDesc wd = {}; wd.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
    wd.dstSet = ds; wd.dstBinding = 0; wd.descriptorCount = 1; wd.descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    wd.pBufferInfo = &dbi;
    VK.vkUpdateDescriptorSets(VD.dev, 1, &wd, 0, NULL);

    GhVkPipeLayoutCreateInfo pli = { VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, NULL, 0, 1, &dsl, 0, NULL };
    VkPipelineLayout pl = NULL;
    if (VK.vkCreatePipelineLayout(VD.dev, &pli, NULL, &pl) != VK_SUCCESS) { gh_blog("BV: probe layout fail"); return 0; }

    GhVkShaderModuleCreateInfo smi = { VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, NULL, 0,
        spv.size() * 4, spv.data() };
    VkShaderModule sm = NULL;
    VkResult r = VK.vkCreateShaderModule(VD.dev, &smi, NULL, &sm);
    if (r != VK_SUCCESS || !sm) { gh_blog("BV: probe shader module REJECTED rc=%d (SPIR-V invalid)", r); return 0; }

    GhVkComputePipeCreateInfo cpi = {};
    cpi.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
    cpi.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    cpi.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
    cpi.stage.module = sm; cpi.stage.pName = "main";
    cpi.layout = pl; cpi.basePipelineIndex = -1;
    VkPipeline pipe = NULL;
    r = VK.vkCreateComputePipelines(VD.dev, NULL, 1, &cpi, NULL, &pipe);
    if (r != VK_SUCCESS || !pipe) { gh_blog("BV: probe pipeline rc=%d", r); return 0; }

    GhVkCmd cmd = {};
    if (!ghv_cmd_begin(&cmd)) return 0;
    VK.vkCmdBindPipeline(cmd.cb, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
    VK.vkCmdBindDescriptorSets(cmd.cb, VK_PIPELINE_BIND_POINT_COMPUTE, pl, 0, 1, &ds, 0, NULL);
    /* exactly one 8x8 group: flat index x*8+y covers out[0..63], nothing OOB */
    VK.vkCmdDispatch(cmd.cb, 1, 1, 1);
    if (!ghv_cmd_submit_wait(&cmd)) { gh_blog("BV: probe submit fail"); return 0; }

    int pass = 0;
    if (out.mapped) {
        const float* f = (const float*)out.mapped;
        for (int i = 0; i < 64; i++) if (f[i] == 42.0f) pass++;
        gh_blog("BV: probe readback %d/64 correct", pass);
    } else gh_blog("BV: probe readback: not mapped");
    if (VK.vkDestroyShaderModule) VK.vkDestroyShaderModule(VD.dev, sm, NULL);
    if (VK.vkDestroyPipeline) VK.vkDestroyPipeline(VD.dev, pipe, NULL);
    ghv_buf_free(&out);
    return pass == 64;
}

/* ======================================================================
   7. HOST-FACING API (called from ghost_optix_all.cpp)
   ====================================================================== */
static int ghv_run_rayquery_probe();

extern "C" int __cdecl ghost_backend_v_init_probe() {
    int ok = ghv_device_init();
    gh_blog("BV: init probe -> %d (rt=%d bda=%d extmem=%d gpu='%s')", ok, VD.rt, VD.bda, VD.extmem, VD.gpuName);
    {
        char rq[8] = {0};
        if (GetEnvironmentVariableA("GHOST_CORE_V_RQ_PROBE", rq, sizeof(rq)) && rq[0] == '1') {
            gh_blog("BV: RQ probe requested");
            ghv_run_rayquery_probe();
        }
    }
    return ok;
}

extern "C" int __cdecl ghost_backend_v_probe_plumbing() { return ghv_run_probe(); }

/* SBT header contract: bytes [0..8) magic; [8..16) full 64-bit program-group record ptr;
   [16..32) reserved. This matches ghost_optix_all.cpp FXN_sbtPack. */

extern "C" int __cdecl ghost_backend_v_launch(void* pipeRec, unsigned long long paramsPtr, size_t paramsSz,
                                              unsigned w, unsigned h, unsigned depth,
                                              unsigned long long raygenRec, unsigned long long excRec,
                                              unsigned long long missB, unsigned missStride, unsigned missCount,
                                              unsigned long long hitB, unsigned hitStride, unsigned hitCount,
                                              unsigned long long callB, unsigned callStride, unsigned callCount) {
    GhVPipe* p = (GhVPipe*)pipeRec;
    gh_blog("BV: launch pipe=%p grid=%ux%ux%u params=%llu/%zu", pipeRec, w, h, depth, paramsPtr, paramsSz);
    gh_blog("BV:   sbt rg=%llu exc=%llu miss=%llu/%u/%u hit=%llu/%u/%u call=%llu/%u/%u",
        raygenRec, excRec, missB, missStride, missCount, hitB, hitStride, hitCount, callB, callStride, callCount);
    if (!p) return 0;
    if (!ghv_device_init() || !VD.rt) { gh_blog("BV: no RT device"); return 0; }
    /* Phase gate: app PTX does not execute on Vulkan. Requires translated .cu corpus
       (NVRTC tee) + slang compile (GHOST_CORE_V_TRANSLATE=1). */
    char e[8] = {0};
    int translate = GetEnvironmentVariableA("GHOST_CORE_V_TRANSLATE", e, sizeof e) && e[0] == '1';
    if (!translate) { gh_blog("BV: NOT_SUPPORTED (set GHOST_CORE_V_TRANSLATE=1 to enable slang path)"); return 0; }
    if (!ghv_slang_probe()) { gh_blog("BV: slang unavailable"); return 0; }
    gh_blog("BV: pipeline shader compile not yet linked (dispatch GLSL ready, entry set nogap)");
    return 0;
}

/* selftest: 1-triangle BLAS + TLAS (AS build correctness on-device); then probe. */
extern "C" int __cdecl ghost_backend_v_selftest() {
    gh_blog("BV: selftest begin");
    if (!ghv_device_init()) { gh_blog("BV: selftest no vulkan"); return 0; }
    int probe = ghv_run_probe();
    gh_blog("BV: selftest probe=%d", probe);
    if (!VD.rt) { gh_blog("BV: selftest: no RT on this device — AS part skipped"); return probe; }
    /* single triangle (0,0,0)(1,0,0)(0,1,0) */
    float tri[9] = { 0,0,0, 1,0,0, 0,1,0 };
    GhVkBuf vbuf = {};
    if (!ghv_buf_create(&vbuf, sizeof tri, VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 0)) return 0;
    if (!ghv_vk_write(&vbuf, 0, tri, sizeof tri)) { ghv_buf_free(&vbuf); return 0; }
    GhVkAsGeometry g = {};
    g.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
    g.geometryType = VK_GEOMETRY_TYPE_TRIANGLES_KHR;
    g.geometry.triangles.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_TRIANGLES_DATA_KHR;
    g.geometry.triangles.vertexFormat = VK_FORMAT_R32G32B32_SFLOAT;
    g.geometry.triangles.vertexData.deviceAddress = vbuf.addr;
    g.geometry.triangles.vertexStride = 12;
    g.geometry.triangles.maxVertex = 2;
    g.geometry.triangles.indexType = VK_INDEX_TYPE_NONE_KHR;
    g.flags = VK_GEOMETRY_OPAQUE_BIT_KHR;
    uint32_t primCnt = 1;
    GhVAccel* blas = ghv_as_build_common(0, &g, 1, &primCnt, 0, "selftest-BLAS");
    ghv_buf_free(&vbuf);
    if (!blas) { gh_blog("BV: selftest BLAS build FAIL"); return 0; }
    /* TLAS: one identity instance referencing the BLAS */
    uint8_t inst[64]; memset(inst, 0, sizeof inst);
    float* m = (float*)inst; m[0]=1; m[5]=1; m[10]=1;       /* identity 3x3 */
    uint32_t w0 = 0 /*customIndex*/ | (0xFFu << 24);          /* mask */
    uint32_t w1 = 0 /*sbtOffset*/;
    memcpy(inst + 48, &w0, 4); memcpy(inst + 52, &w1, 4);
    memcpy(inst + 56, &blas->addr, 8);
    GhVkBuf ibuf = {};
    if (!ghv_buf_create(&ibuf, 64, VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 0)) return 0;
    if (!ghv_vk_write(&ibuf, 0, inst, 64)) { ghv_buf_free(&ibuf); return 0; }
    GhVkAsGeometry gi = {};
    gi.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
    gi.geometryType = VK_GEOMETRY_TYPE_INSTANCES_KHR;
    gi.geometry.instances.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_INSTANCES_DATA_KHR;
    gi.geometry.instances.arrayOfPointers = VK_FALSE;
    gi.geometry.instances.data.deviceAddress = ibuf.addr;
    uint32_t icnt = 1;
    GhVAccel* tlas = ghv_as_build_common(1, &gi, 1, &icnt, 0, "selftest-TLAS");
    ghv_buf_free(&ibuf);
    if (!tlas) { gh_blog("BV: selftest TLAS build FAIL"); return 0; }
    gh_blog("BV: selftest PASS (probe=%d blas=%llu tlas=%llu)", probe,
            (unsigned long long)blas->addr, (unsigned long long)tlas->addr);
    /* traversal validation requires the slang-translated shader path — gated, see plan */
    return 1;
}

/* ======================================================================
   8. BACKEND C FOUNDATION — GLSL RAY-QUERY COMPUTE PASS

   Compiles GLSL at runtime through slang-glslang.dll (the Slang-bundled
   glslang), dispatches a compute shader that traces a ray buffer against a
   real Vulkan TLAS, and reads hit records back.  This is the traversal core
   that Backend C will use to replace gh_isect_gas' software loop.
   ====================================================================== */

typedef void (*GhGlslangOutputFn)(const void*, size_t, void*);
struct GhGlslangReq12 {
    size_t sizeInBytes;
    const char* sourcePath;
    const void* inputBegin;
    const void* inputEnd;
    GhGlslangOutputFn diagnosticFunc;
    void* diagnosticUserData;
    GhGlslangOutputFn outputFunc;
    void* outputUserData;
    int slangStage;
    unsigned action;
    unsigned optimizationLevel;
    unsigned debugInfoType;
    const char* spirvTargetName;
    struct { int major, minor, patch; } spirvVersion;
    const char* entryPointName;
};
typedef int (*PFN_glslang_compile_12)(GhGlslangReq12*);

struct GhGlslang {
    HMODULE dll = NULL;
    PFN_glslang_compile_12 compile12 = NULL;
};
static GhGlslang g_glslang;

static int ghv_glslang_init() {
    if (g_glslang.dll) return g_glslang.compile12 != NULL;
    char p[MAX_PATH] = {0};
    if (GetEnvironmentVariableA("GHOST_SLANG_GLSLANG", p, MAX_PATH)) g_glslang.dll = LoadLibraryA(p);
    if (!g_glslang.dll) g_glslang.dll = LoadLibraryA("slang-glslang.dll");
    if (!g_glslang.dll) {
        /* Portable Ghost tree fallback: <GHOST_BASE_DIR>\slang\slang-glslang.dll */
        char gb[MAX_PATH] = {0};
        if (GetEnvironmentVariableA("GHOST_BASE_DIR", gb, MAX_PATH)) {
            char fb[MAX_PATH];
            _snprintf_s(fb, sizeof(fb), _TRUNCATE, "%s\\slang\\slang-glslang.dll", gb);
            g_glslang.dll = LoadLibraryA(fb);
        }
    }
    if (!g_glslang.dll) { gh_blog("BV: slang-glslang.dll unavailable"); return 0; }
    g_glslang.compile12 = (PFN_glslang_compile_12)GetProcAddress(g_glslang.dll, "glslang_compile_1_2");
    gh_blog("BV: glslang loaded (compile12=%p)", g_glslang.compile12);
    return g_glslang.compile12 != NULL;
}

struct GhGlslangOut {
    std::vector<uint8_t> data;
    std::string diag;
};
static void ghv_glslang_out(const void* data, size_t size, void* user) {
    GhGlslangOut* o = (GhGlslangOut*)user;
    o->data.insert(o->data.end(), (const uint8_t*)data, (const uint8_t*)data + size);
}
static void ghv_glslang_diag(const void* data, size_t size, void* user) {
    GhGlslangOut* o = (GhGlslangOut*)user;
    o->diag.append((const char*)data, size);
}
static int ghv_compile_glsl(const char* src, std::vector<uint32_t>& spv) {
    if (!ghv_glslang_init()) return 0;
    GhGlslangOut out;
    GhGlslangReq12 req = {};
    req.sizeInBytes = sizeof(req);
    req.sourcePath = "ghost_rq.comp";
    req.inputBegin = src;
    req.inputEnd = src + strlen(src);
    req.diagnosticFunc = ghv_glslang_diag;
    req.diagnosticUserData = &out;
    req.outputFunc = ghv_glslang_out;
    req.outputUserData = &out;
    req.slangStage = 6; /* SLANG_STAGE_COMPUTE */
    req.action = 0;     /* GLSL -> SPIR-V */
    req.optimizationLevel = 0;
    req.debugInfoType = 0;
    req.spirvTargetName = "vulkan1.2";
    req.spirvVersion.major = 1;
    req.spirvVersion.minor = 5;
    req.spirvVersion.patch = 0;
    req.entryPointName = "main";
    int rc = g_glslang.compile12(&req);
    if (!out.diag.empty()) gh_blog("BV: glslang diag: %s", out.diag.c_str());
    if (rc != 0 || out.data.empty()) {
        gh_blog("BV: glslang compile rc=%d bytes=%zu", rc, out.data.size());
        return 0;
    }
    spv.assign((const uint32_t*)out.data.data(),
               (const uint32_t*)(out.data.data() + out.data.size()));
    gh_blog("BV: glslang compiled %zu SPIR-V words", spv.size());
    return 1;
}

static const char* GHV_RQ_GLSL =
    "#version 460\n"
    "#extension GL_EXT_ray_query : require\n"
    "layout(local_size_x = 64) in;\n"
    "layout(binding = 0) uniform accelerationStructureEXT tlas;\n"
    "struct Ray { vec4 o; vec4 d; };\n"
    "layout(std430, binding = 1) readonly buffer Rays { Ray rays[]; };\n"
    "layout(std430, binding = 2) writeonly buffer Hits { vec4 hits[]; };\n"
    "layout(std430, binding = 3) readonly buffer Cfg { uint n; };\n"
    "void main() {\n"
    "  uint i = gl_GlobalInvocationID.x;\n"
    "  if (i >= n) return;\n"
    "  rayQueryEXT q;\n"
    "  rayQueryInitializeEXT(q, tlas, gl_RayFlagsNoneEXT, 0xFF,\n"
    "      rays[i].o.xyz, 0.0, rays[i].d.xyz, 1000.0);\n"
    "  while (rayQueryProceedEXT(q)) {}\n"
    "  vec4 h = vec4(-1.0, 0.0, 0.0, 0.0);\n"
    "  if (rayQueryGetIntersectionTypeEXT(q, true) !=\n"
    "      gl_RayQueryCommittedIntersectionNoneEXT) {\n"
    "    float t = rayQueryGetIntersectionTEXT(q, true);\n"
    "    float prim = float(rayQueryGetIntersectionPrimitiveIndexEXT(q, true));\n"
    "    vec2 b = rayQueryGetIntersectionBarycentricsEXT(q, true);\n"
    "    h = vec4(t, prim, b.x, b.y);\n"
    "  }\n"
    "  hits[i] = h;\n"
    "}\n";

static void ghv_norm3(float* v) {
    float l = sqrtf(v[0]*v[0] + v[1]*v[1] + v[2]*v[2]);
    if (l > 1e-20f) { v[0] /= l; v[1] /= l; v[2] /= l; }
}

/* Self-contained probe: cube BLAS/TLAS + 64 camera rays through the GLSL
   ray-query shader.  Proves the hardware traversal path before wiring it to
   Cycles' path state. */
static int ghv_run_rayquery_probe() {
    if (!ghv_device_init()) { gh_blog("BV: RQ probe: no device"); return 0; }
    if (!VD.rt) { gh_blog("BV: RQ probe: device has no RT"); return 0; }

    static const float cv[8][3] = {
        {1,1,1},{1,1,-1},{1,-1,1},{1,-1,-1},{-1,1,1},{-1,1,-1},{-1,-1,1},{-1,-1,-1}
    };
    static const unsigned ci[36] = {
        0,4,6, 0,6,2, 3,2,6, 3,6,7, 7,6,4, 7,4,5,
        5,1,3, 5,3,7, 1,0,2, 1,2,3, 5,4,0, 5,0,1
    };
    float verts[36 * 3];
    for (int t = 0; t < 12; t++)
        for (int k = 0; k < 3; k++)
            for (int c = 0; c < 3; c++)
                verts[(t * 3 + k) * 3 + c] = cv[ci[t * 3 + k]][c];

    GhVkBuf vbuf = {};
    if (!ghv_buf_create(&vbuf, sizeof(verts), VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 0)) return 0;
    if (!ghv_vk_write(&vbuf, 0, verts, sizeof(verts))) return 0;

    GhVkAsGeometry g = {};
    g.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
    g.geometryType = VK_GEOMETRY_TYPE_TRIANGLES_KHR;
    g.geometry.triangles.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_TRIANGLES_DATA_KHR;
    g.geometry.triangles.vertexFormat = VK_FORMAT_R32G32B32_SFLOAT;
    g.geometry.triangles.vertexData.deviceAddress = vbuf.addr;
    g.geometry.triangles.vertexStride = 12;
    g.geometry.triangles.maxVertex = 35;
    g.geometry.triangles.indexType = 0; /* VK_INDEX_TYPE_NONE_KHR */
    g.flags = VK_GEOMETRY_OPAQUE_BIT_KHR;
    uint32_t primCnt = 12;
    GhVAccel* blas = ghv_as_build_common(0, &g, 1, &primCnt, 0, "rq-BLAS");
    ghv_buf_free(&vbuf);
    if (!blas) { gh_blog("BV: RQ probe BLAS FAIL"); return 0; }

    uint8_t inst[64]; memset(inst, 0, sizeof(inst));
    float* m = (float*)inst; m[0] = 1; m[5] = 1; m[10] = 1;
    uint32_t w0 = (0xFFu << 24), w1 = 0;
    memcpy(inst + 48, &w0, 4); memcpy(inst + 52, &w1, 4);
    memcpy(inst + 56, &blas->addr, 8);
    GhVkBuf ibuf = {};
    if (!ghv_buf_create(&ibuf, 64, VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 0)) return 0;
    if (!ghv_vk_write(&ibuf, 0, inst, 64)) return 0;
    GhVkAsGeometry gi = {};
    gi.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
    gi.geometryType = VK_GEOMETRY_TYPE_INSTANCES_KHR;
    gi.geometry.instances.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_INSTANCES_DATA_KHR;
    gi.geometry.instances.arrayOfPointers = VK_FALSE;
    gi.geometry.instances.data.deviceAddress = ibuf.addr;
    uint32_t icnt = 1;
    GhVAccel* tlas = ghv_as_build_common(1, &gi, 1, &icnt, 0, "rq-TLAS");
    ghv_buf_free(&ibuf);
    if (!tlas) { gh_blog("BV: RQ probe TLAS FAIL"); return 0; }
    gh_blog("BV: RQ probe AS blas=%llu tlas=%llu as=%p",
            (unsigned long long)blas->addr, (unsigned long long)tlas->addr, (void*)tlas->as);

    const int NRAY = 64;
    struct GhRQ { float o[4]; float d[4]; };
    GhRQ rays[NRAY];
    float o[3] = { 7.29394f, -6.86379f, 4.91429f };
    float c[3] = { -o[0], -o[1], -o[2] };
    ghv_norm3(c);
    float up0[3] = { 0, 0, 1 };
    float right[3] = { c[1]*up0[2] - c[2]*up0[1], c[2]*up0[0] - c[0]*up0[2], c[0]*up0[1] - c[1]*up0[0] };
    ghv_norm3(right);
    float up[3] = { right[1]*c[2] - right[2]*c[1], right[2]*c[0] - right[0]*c[2], right[0]*c[1] - right[1]*c[0] };
    for (int i = 0; i < NRAY; i++) {
        float u = (((i % 8) / 7.0f) * 2.0f - 1.0f) * 0.10f;
        float v = (((i / 8) / 7.0f) * 2.0f - 1.0f) * 0.10f;
        float d[3] = { c[0] + right[0]*u + up[0]*v,
                       c[1] + right[1]*u + up[1]*v,
                       c[2] + right[2]*u + up[2]*v };
        ghv_norm3(d);
        rays[i].o[0] = o[0]; rays[i].o[1] = o[1]; rays[i].o[2] = o[2]; rays[i].o[3] = 0;
        rays[i].d[0] = d[0]; rays[i].d[1] = d[1]; rays[i].d[2] = d[2]; rays[i].d[3] = 0;
    }

    GhVkBuf rbuf = {}, hbuf = {}, cbuf = {};
    if (!ghv_buf_create(&rbuf, sizeof(rays), VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 0)) return 0;
    if (!ghv_buf_create(&hbuf, NRAY * 16, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 0)) return 0;
    if (!ghv_buf_create(&cbuf, 16, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 0)) return 0;
    ghv_vk_write(&rbuf, 0, rays, sizeof(rays));
    unsigned n = NRAY;
    ghv_vk_write(&cbuf, 0, &n, sizeof(n));
    memset(hbuf.mapped, 0xFF, (size_t)hbuf.size);

    std::vector<uint32_t> spv;
    if (!ghv_compile_glsl(GHV_RQ_GLSL, spv)) return 0;

    GhVkDescSetBind b[4] = {};
    b[0] = { 0, VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL };
    b[1] = { 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL };
    b[2] = { 2, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL };
    b[3] = { 3, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL };
    GhVkDescSetLayoutCreateInfo dli = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, NULL, 0, 4, b };
    VkDescriptorSetLayout dsl = NULL;
    if (VK.vkCreateDescriptorSetLayout(VD.dev, &dli, NULL, &dsl) != VK_SUCCESS) { gh_blog("BV: RQ dsl fail"); return 0; }

    GhVkDescPoolSize ps[2] = {
        { VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR, 1 },
        { VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 3 }
    };
    GhVkDescPoolCreateInfo dpi = { VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, NULL, 0, 1, 2, ps };
    VkDescriptorPool dp = NULL;
    if (VK.vkCreateDescriptorPool(VD.dev, &dpi, NULL, &dp) != VK_SUCCESS) { gh_blog("BV: RQ pool fail"); return 0; }
    GhVkDescSetAllocInfo dai = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, NULL, dp, 1, &dsl };
    VkDescriptorSet ds = NULL;
    if (VK.vkAllocateDescriptorSets(VD.dev, &dai, &ds) != VK_SUCCESS) { gh_blog("BV: RQ set fail"); return 0; }

    GhVkWriteDescAS was = {};
    was.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET_ACCELERATION_STRUCTURE_KHR;
    was.accelerationStructureCount = 1;
    was.pAccelerationStructures = &tlas->as;
    GhVkDescBufInfo dbi0 = { rbuf.buf, 0, rbuf.size };
    GhVkDescBufInfo dbi1 = { hbuf.buf, 0, hbuf.size };
    GhVkDescBufInfo dbi2 = { cbuf.buf, 0, cbuf.size };
    GhVkWriteDesc w[4] = {};
    w[0].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
    w[0].pNext = &was;
    w[0].dstSet = ds; w[0].dstBinding = 0; w[0].descriptorCount = 1;
    w[0].descriptorType = VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR;
    for (int k = 0; k < 3; k++) {
        w[1+k].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        w[1+k].dstSet = ds; w[1+k].dstBinding = 1 + k; w[1+k].descriptorCount = 1;
        w[1+k].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        w[1+k].pBufferInfo = (k == 0) ? &dbi0 : (k == 1 ? &dbi1 : &dbi2);
    }
    VK.vkUpdateDescriptorSets(VD.dev, 4, w, 0, NULL);

    GhVkPipeLayoutCreateInfo pli = { VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, NULL, 0, 1, &dsl, 0, NULL };
    VkPipelineLayout pl = NULL;
    if (VK.vkCreatePipelineLayout(VD.dev, &pli, NULL, &pl) != VK_SUCCESS) { gh_blog("BV: RQ layout fail"); return 0; }

    GhVkShaderModuleCreateInfo smi = { VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, NULL, 0,
        spv.size() * 4, spv.data() };
    VkShaderModule sm = NULL;
    VkResult r = VK.vkCreateShaderModule(VD.dev, &smi, NULL, &sm);
    if (r != VK_SUCCESS || !sm) { gh_blog("BV: RQ shader module REJECTED rc=%d", r); return 0; }

    GhVkComputePipeCreateInfo cpi = {};
    cpi.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
    cpi.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    cpi.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
    cpi.stage.module = sm; cpi.stage.pName = "main";
    cpi.layout = pl; cpi.basePipelineIndex = -1;
    VkPipeline pipe = NULL;
    r = VK.vkCreateComputePipelines(VD.dev, NULL, 1, &cpi, NULL, &pipe);
    if (r != VK_SUCCESS || !pipe) { gh_blog("BV: RQ pipeline rc=%d", r); return 0; }

    GhVkCmd cmd = {};
    if (!ghv_cmd_begin(&cmd)) return 0;
    VK.vkCmdBindPipeline(cmd.cb, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
    VK.vkCmdBindDescriptorSets(cmd.cb, VK_PIPELINE_BIND_POINT_COMPUTE, pl, 0, 1, &ds, 0, NULL);
    VK.vkCmdDispatch(cmd.cb, (NRAY + 63) / 64, 1, 1);
    if (!ghv_cmd_submit_wait(&cmd)) { gh_blog("BV: RQ submit fail"); return 0; }

    float* hits = (float*)hbuf.mapped;
    int nhit = 0;
    for (int i = 0; i < NRAY; i++)
        if (hits[i*4 + 0] >= 0.0f) nhit++;
    gh_blog("BV: RQ probe hits=%d/%d", nhit, NRAY);
    for (int i = 0; i < 5 && i < NRAY; i++)
        gh_blog("BV: RQ ray[%d] t=%g prim=%g u=%g v=%g",
                i, hits[i*4+0], hits[i*4+1], hits[i*4+2], hits[i*4+3]);
    return nhit > 0 ? 1 : 0;
}

/* ======================================================================
   Backend C: batched hardware ray query over the application's TLAS.
   Ray record  (8 floats): ox,oy,oz,dx, dy,dz,tmin,tmax
   Hit record  (8 floats): t,prim,u,v, instId,instIdx,-1,-1   (t<0 = miss)
   ====================================================================== */
static const char* GHV_TRACE_GLSL =
    "#version 460\n"
    "#extension GL_EXT_ray_query : require\n"
    "layout(local_size_x = 64) in;\n"
    "layout(binding = 0) uniform accelerationStructureEXT tlas;\n"
    "struct Ray { vec4 o; vec4 d; };\n"
    "struct Hit { vec4 a; vec4 b; };\n"
    "layout(std430, binding = 1) readonly buffer Rays { Ray rays[]; };\n"
    "layout(std430, binding = 2) writeonly buffer Hits { Hit hits[]; };\n"
    "layout(std430, binding = 3) buffer Cfg { uint n; uint hitCount; uint pad0; uint pad1; };\n"
    "layout(std430, binding = 4) readonly buffer Idx { uint tid[]; };\n"
    "struct Cand { vec4 a; vec4 b; };\n"
    "layout(std430, binding = 5) writeonly buffer CandBuf { Cand cands[]; };\n"
    "void main() {\n"
    "  uint i = gl_GlobalInvocationID.x;\n"
    "  if (i >= n) return;\n"
    "  rayQueryEXT q;\n"
    "  float t0 = rays[i].o.w;\n"
    "  if (!(t0 > 0.0)) t0 = 0.0;\n"
    // OptiX/H use a strict t > tmin test, which rejects the t~0 self-hit a
    // ray starting exactly on a surface makes.  Vulkan is inclusive at tmin
    // and its watertight test reports ~1e-9 here, so use a small scale-
    // relative offset (1e-6 of the ray-origin magnitude) to reproduce the
    // OptiX decision without hiding real hits.
    "  t0 = max(t0, 1e-6 * (1.0 + length(rays[i].o.xyz)));\n"
    "  t0 = uintBitsToFloat(floatBitsToUint(t0) + 1u);\n"
    "  rayQueryInitializeEXT(q, tlas, gl_RayFlagsNoneEXT, 0xFF,\n"
    "      rays[i].o.xyz, t0, rays[i].d.xyz, rays[i].d.w);\n"
    "  uint cbase = tid[i] * 8u;\n"
    "  uint cnt = 0u;\n"
    "  while (rayQueryProceedEXT(q)) {\n"
    "    if (rayQueryGetIntersectionTypeEXT(q, false) !=\n"
    "        gl_RayQueryCommittedIntersectionNoneEXT) {\n"
    "      if (cnt < 8u) {\n"
    "        Cand c;\n"
    "        float ct = rayQueryGetIntersectionTEXT(q, false);\n"
    "        float cp = float(rayQueryGetIntersectionPrimitiveIndexEXT(q, false));\n"
    "        vec2 cb = rayQueryGetIntersectionBarycentricsEXT(q, false);\n"
    "        c.a = vec4(ct, cp, cb);\n"
    "        c.b = vec4(float(rayQueryGetIntersectionInstanceCustomIndexEXT(q, false)),\n"
    "                   float(rayQueryGetIntersectionInstanceIdEXT(q, false)),\n"
    "                   0.0, 0.0);\n"
    "        cands[cbase + cnt] = c;\n"
    "      }\n"
    "      cnt++;\n"
    "    }\n"
    "  }\n"
    "  Hit h;\n"
    "  h.a = vec4(-1.0, 0.0, 0.0, 0.0);\n"
    "  h.b = vec4(0.0);\n"
    "  if (rayQueryGetIntersectionTypeEXT(q, true) !=\n"
    "      gl_RayQueryCommittedIntersectionNoneEXT) {\n"
    "    float t = rayQueryGetIntersectionTEXT(q, true);\n"
    "    float p = float(rayQueryGetIntersectionPrimitiveIndexEXT(q, true));\n"
    "    vec2 bc = rayQueryGetIntersectionBarycentricsEXT(q, true);\n"
    "    h.a = vec4(t, p, bc);\n"
    "    atomicAdd(hitCount, 1u);\n"
    "    h.b = vec4(float(rayQueryGetIntersectionInstanceCustomIndexEXT(q, true)),\n"
    "               float(rayQueryGetIntersectionInstanceIdEXT(q, true)),\n"
    "               -1.0, -1.0);\n"
    "  }\n"
    "  h.b.z = float(min(cnt, 8u));\n"
    "  h.b.w = (cnt > 8u) ? 1.0 : 0.0;\n"
    "  hits[tid[i]] = h;\n"
    "}\n";

/* V-owned wavefront buffers.  Layout of sRay:
     +0                u32 atomic counter (written by the H gather kernel)
     +64               Ray rays[capacity]       (compact)
     +64+capacity*32   u32 tid[capacity]        (scatter index)
   Both buffers are exported as OPAQUE_WIN32 so the Ghost CUDA interop bridge
   (main.rs -> ghost_cuda_interop.dll -> HIP) can map them into the CUDA
   address space and the H kernels read/write them in place. */
static VkDescriptorSetLayout sDsl = NULL;
static VkDescriptorPool sPool = NULL;
static VkDescriptorSet sSet = NULL;
static VkPipelineLayout sPl = NULL;
static VkPipeline sPipe = NULL;
static GhVkBuf sRay = {}, sHit = {}, sCfg = {}, sCand = {};
static GhVkCmd sCmd = {};
static unsigned sCap = 0;
static int sHostVis = -1;
static int sBad = 0;
/* Bumped whenever the exported wavefront buffers are recreated.  Win32 export
   handles are small recycled integers, so the CUDA side must drop its import
   cache when this changes. */
static int gVBufferGen = 0;

/* hostVisible=0: device-local memory (fast path, imported by CUDA).
   hostVisible=1: host-visible memory (bounce fallback when import fails). */
static int ghv_c_bufs(unsigned capacity, int hostVisible) {
    if (sBad) return 0;
    if (!ghv_device_init() || !VD.rt) return 0;
    if (capacity < 1) capacity = 1;
    if (sCap >= capacity && sRay.buf && sHit.buf && sCfg.buf && sHostVis == hostVisible) return 1;
    ghv_buf_free(&sRay); ghv_buf_free(&sHit); ghv_buf_free(&sCfg); ghv_buf_free(&sCand);
    gVBufferGen++;
    memset(&sRay, 0, sizeof(sRay)); memset(&sHit, 0, sizeof(sHit));
    memset(&sCfg, 0, sizeof(sCfg)); memset(&sCand, 0, sizeof(sCand));
    VkDeviceSize raySz = 64 + (VkDeviceSize)capacity * 32 + (VkDeviceSize)capacity * 4;
    uint32_t memReq = hostVisible ? VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT
                                  : VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    /* Exporting host-visible memory is not reliable on this driver; the
       bounce path needs no export at all. */
    int exp = hostVisible ? 0 : 1;
    uint32_t candMem = hostVisible ? VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT
                                   : VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    if (!ghv_buf_create(&sRay, raySz, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, memReq, exp)) { sBad = 1; return 0; }
    if (!ghv_buf_create(&sHit, (VkDeviceSize)capacity * 32, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, memReq, exp)) { sBad = 1; return 0; }
    if (!ghv_buf_create(&sCfg, 16, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, 0)) { sBad = 1; return 0; }
    if (!ghv_buf_create(&sCand, (VkDeviceSize)capacity * 8 * 32, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                        candMem, exp)) { sBad = 1; return 0; }
    sRay.tag = "ray"; sHit.tag = "hit"; sCfg.tag = "cfg"; sCand.tag = "cand";
    sRay.gen = sHit.gen = sCand.gen = (unsigned long long)gVBufferGen;
    gh_blog("BV-INTP: create seq=%u gen=%d | ray mem=%p h=%p sz=%llu | hit mem=%p h=%p sz=%llu | cand mem=%p h=%p sz=%llu",
            gh_intp_seq(), gVBufferGen,
            (void*)sRay.mem, (void*)sRay.win32, (unsigned long long)sRay.size,
            (void*)sHit.mem, (void*)sHit.win32, (unsigned long long)sHit.size,
            (void*)sCand.mem, (void*)sCand.win32, (unsigned long long)sCand.size);
    if (!sRay.win32 || !sHit.win32)
        gh_blog("BV: core-c direct: export unavailable (ray=%p hit=%p extmem=%d hostVis=%d)",
                (void*)sRay.win32, (void*)sHit.win32, VD.extmem, hostVisible);
    sCap = capacity;
    sHostVis = hostVisible;
    return 1;
}

extern "C" int __cdecl ghost_backend_v_buffer_gen(void) { return gVBufferGen; }
extern "C" unsigned __cdecl ghost_backend_v_accel_count(void) { return (unsigned)gVAccels.size(); }

/* Logging-only snapshot of every exported wavefront buffer. */
/* Full allocation sizes of the wavefront buffers.  The CUDA import must use
   these (stable across launches), not the per-launch ray/hit byte counts. */
extern "C" void __cdecl ghost_backend_v_c_buffer_sizes(unsigned long long* ray,
                                                       unsigned long long* hit,
                                                       unsigned long long* cand) {
    if (ray) *ray = (unsigned long long)sRay.size;
    if (hit) *hit = (unsigned long long)sHit.size;
    if (cand) *cand = (unsigned long long)sCand.size;
}

extern "C" void __cdecl ghost_backend_v_dump_exports(const char* why) {
    GhVkLockGuard gk;
    gh_blog("BV-INTP: dump exports (%s): dev=%p gen=%d", why, (void*)VD.dev, gVBufferGen);
    GhVkBuf* all[4] = { &sRay, &sHit, &sCfg, &sCand };
    for (int i = 0; i < 4; i++) {
        GhVkBuf* b = all[i];
        if (!b->mem) continue;
        gh_blog("BV-INTP:  export[%d] tag=%s mem=%p buf=%p size=%llu h=%p mapped=%p exported=%d gen=%llu",
                i, b->tag ? b->tag : "?", (void*)b->mem, (void*)b->buf,
                (unsigned long long)b->size, (void*)b->win32, b->mapped, b->exported,
                (unsigned long long)b->gen);
    }
}

/* Host pointer of the any-hit candidate block when the wavefront buffers are
   host-visible (bounce transport).  Returns 0 in direct/import mode. */
extern "C" int __cdecl ghost_backend_v_cand_host(void** out, unsigned long long* bytes) {
    GhVkLockGuard gk;
    if (out) *out = sCand.mapped;
    if (bytes) *bytes = (unsigned long long)sCand.size;
    return sCand.mapped ? 1 : 0;
}

/* The CUDA context that imported our exported wavefront memory is gone.  The
   Vulkan device shared that memory and is no longer trustworthy (observed as
   VK_ERROR_OUT_OF_DEVICE_MEMORY on a 48-byte allocation afterward), so abandon
   it without touching the wedged driver and let the next launch build a fresh
   instance/device.  Objects are leaked on purpose; a 2-3 render session costs
   one abandoned device instead of a dead GPU. */
extern "C" void __cdecl ghost_backend_v_device_reset(void) {
    GhVkLockGuard gk;
    if (!VD.dev) { VD.state = -1; return; }

    /* Order matters: this runs from optixDeviceContextDestroy, i.e. before the
       CUDA context that imported our exported memory is torn down.  Destroy
       the Vulkan objects first so the driver never sees a live VkDevice whose
       external memory is being pulled out from under it. */
    typedef void (*PFN_D1)(VkDevice, void*, const void*);
    typedef void (*PFN_D2)(VkDevice, const void*);
    PFN_D1 dp = (PFN_D1)VK.vkGetDeviceProcAddr(VD.dev, "vkDestroyPipeline");
    PFN_D1 dpl = (PFN_D1)VK.vkGetDeviceProcAddr(VD.dev, "vkDestroyPipelineLayout");
    PFN_D1 ddsl = (PFN_D1)VK.vkGetDeviceProcAddr(VD.dev, "vkDestroyDescriptorSetLayout");
    PFN_D1 ddp = (PFN_D1)VK.vkGetDeviceProcAddr(VD.dev, "vkDestroyDescriptorPool");
    PFN_D1 dcp = (PFN_D1)VK.vkGetDeviceProcAddr(VD.dev, "vkDestroyCommandPool");

    ghv_buf_free(&sRay);
    ghv_buf_free(&sHit);
    ghv_buf_free(&sCfg);
    ghv_buf_free(&sCand);
    for (size_t i = 0; i < gVAccels.size(); i++) ghv_accel_free(gVAccels[i]);
    gVAccels.clear();
    gVAliases.clear();
    gVLastTlas = NULL;
    if (dp && sPipe) dp(VD.dev, sPipe, NULL);
    if (dpl && sPl) dpl(VD.dev, sPl, NULL);
    if (ddsl && sDsl) ddsl(VD.dev, sDsl, NULL);
    if (ddp && sPool) ddp(VD.dev, sPool, NULL);
    if (dcp && sCmd.pool) dcp(VD.dev, sCmd.pool, NULL);
    memset(&sCmd, 0, sizeof(sCmd));
    sPipe = NULL; sPl = NULL; sSet = NULL; sPool = NULL; sDsl = NULL;

    typedef void (*PFN_DD)(VkDevice, const void*);
    typedef void (*PFN_DI)(VkInstance, const void*);
    PFN_DD dd = (PFN_DD)GetProcAddress(VK.dll, "vkDestroyDevice");
    PFN_DI di = (PFN_DI)GetProcAddress(VK.dll, "vkDestroyInstance");
    if (dd) dd(VD.dev, NULL);
    if (di && VD.inst) di(VD.inst, NULL);

    VD.dev = NULL; VD.inst = NULL; VD.queue = NULL;
    VD.gpu = NULL; VD.state = -1; VD.rt = 0;
    sCap = 0; sHostVis = -1; sBad = 0;
    gVBufferGen++;
    gVkLost = 0;
    gh_blog("BV: Vulkan device destroyed cleanly at CUDA context boundary");
}

/* Drop every V accel built before `keepFrom`.  Called once per render, after
   the new scene (BLASes + TLAS) is complete, so a long session does not keep
   every previous render's acceleration structures resident. */
extern "C" void __cdecl ghost_backend_v_reclaim_before(unsigned keepFrom) {
    GhVkLockGuard gk;
    if (keepFrom == 0 || keepFrom > gVAccels.size()) return;
    std::vector<GhVAccel*> dead(gVAccels.begin(), gVAccels.begin() + keepFrom);
    for (size_t i = 0; i < dead.size(); i++) ghv_accel_free(dead[i]);
    gVAccels.erase(gVAccels.begin(), gVAccels.begin() + keepFrom);
    size_t w = 0;
    for (size_t i = 0; i < gVAliases.size(); i++) {
        bool gone = false;
        for (size_t k = 0; k < dead.size(); k++) if (gVAliases[i].rec == dead[k]) { gone = true; break; }
        if (!gone) gVAliases[w++] = gVAliases[i];
    }
    gVAliases.resize(w);
    gh_blog("BV: reclaimed %zu accel(s), %zu alias(es) left, %zu live", dead.size(), w, gVAccels.size());
}

extern "C" int __cdecl ghost_backend_v_c_buffers(unsigned capacity, int hostVisible,
                                                 unsigned long long* rayHandle,
                                                 unsigned long long* hitHandle,
                                                 unsigned long long* candHandle,
                                                 unsigned long long* bytes) {
    GhVkLockGuard gk;
    if (!ghv_c_bufs(capacity, hostVisible)) return 0;
    if (rayHandle) *rayHandle = (unsigned long long)(uintptr_t)sRay.win32;
    if (hitHandle) *hitHandle = (unsigned long long)(uintptr_t)sHit.win32;
    if (candHandle) *candHandle = (unsigned long long)(uintptr_t)sCand.win32;
    if (bytes) *bytes = (unsigned long long)sCap * 32;
    return (sRay.win32 && sHit.win32) ? 1 : 0;
}

/*  raysCompact/ids/hitsOut == NULL: direct mode, the H kernels already wrote
    the compact rays and read the hits in place.  Returns the number of rays
    the gather kernel reported, or -1 on failure. */
extern "C" int __cdecl ghost_backend_v_trace_rays(const float* raysCompact, const unsigned* ids,
                                                  unsigned active, unsigned capacity, float* hitsOut) {
    GhVkLockGuard gk;
    char dbgEnv[8] = {0};
    int dbgOn = GetEnvironmentVariableA("GHOST_OPTIX_LAUNCH_DEBUG", dbgEnv, sizeof(dbgEnv)) != 0;
    if (!gVLastTlas || !gVLastTlas->as) return -1;
    if (!capacity) return -1;
    if (!ghv_c_bufs(capacity, sHostVis < 0 ? 0 : sHostVis)) return -1;
    if (!sCfg.mapped) { sBad = 1; return -1; }

    if (!sPipe) {
        std::vector<uint32_t> spv;
        if (!ghv_compile_glsl(GHV_TRACE_GLSL, spv)) { sBad = 1; gh_blog("BV: core-c trace shader compile failed"); return -1; }
        GhVkDescSetBind b[6] = {};
        b[0] = { 0, VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL };
        b[1] = { 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL };
        b[2] = { 2, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL };
        b[3] = { 3, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL };
        b[4] = { 4, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL };
        b[5] = { 5, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL };
        GhVkDescSetLayoutCreateInfo dli = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, NULL, 0, 6, b };
        if (VK.vkCreateDescriptorSetLayout(VD.dev, &dli, NULL, &sDsl) != VK_SUCCESS) { sBad = 1; return -1; }
        GhVkDescPoolSize ps[2] = {
            { VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR, 1 },
            { VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 5 }
        };
        GhVkDescPoolCreateInfo dpi = { VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, NULL, 0, 1, 2, ps };
        if (VK.vkCreateDescriptorPool(VD.dev, &dpi, NULL, &sPool) != VK_SUCCESS) { sBad = 1; return -1; }
        GhVkDescSetAllocInfo dai = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, NULL, sPool, 1, &sDsl };
        if (VK.vkAllocateDescriptorSets(VD.dev, &dai, &sSet) != VK_SUCCESS) { sBad = 1; return -1; }
        GhVkPipeLayoutCreateInfo pli = { VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, NULL, 0, 1, &sDsl, 0, NULL };
        if (VK.vkCreatePipelineLayout(VD.dev, &pli, NULL, &sPl) != VK_SUCCESS) { sBad = 1; return -1; }
        GhVkShaderModuleCreateInfo smi = { VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, NULL, 0,
            spv.size() * 4, spv.data() };
        VkShaderModule sm = NULL;
        if (VK.vkCreateShaderModule(VD.dev, &smi, NULL, &sm) != VK_SUCCESS || !sm) { sBad = 1; return -1; }
        GhVkComputePipeCreateInfo cpi = {};
        cpi.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
        cpi.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        cpi.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        cpi.stage.module = sm; cpi.stage.pName = "main";
        cpi.layout = sPl; cpi.basePipelineIndex = -1;
        if (VK.vkCreateComputePipelines(VD.dev, NULL, 1, &cpi, NULL, &sPipe) != VK_SUCCESS || !sPipe) { sBad = 1; return -1; }
        gh_blog("BV: core-c trace pipeline ready");
    }

    if (raysCompact && ids) {
        if (!sRay.mapped) return -1;
        if (active > sCap) active = sCap;
        memcpy((char*)sRay.mapped + 64, raysCompact, (size_t)active * 32);
        memcpy((char*)sRay.mapped + 64 + (size_t)sCap * 32, ids, (size_t)active * 4);
        *(unsigned*)sRay.mapped = active;
    } else {
        /* Direct mode: the caller read the 4-byte counter through its imported
           device pointer and passes the count.  Device-local buffers have no
           host mapping. */
        if (active > sCap) active = sCap;
    }

    /* Re-point the descriptors only when the TLAS or buffers actually changed;
       during a render they are constant and this runs once. */
    static VkAccelerationStructureKHR sLastAs = NULL;
    static VkBuffer sLastRay = NULL, sLastHit = NULL, sLastCfg = NULL, sLastCand = NULL;
    static unsigned sLastCap = 0;
    if (gVLastTlas->as != sLastAs || sRay.buf != sLastRay || sHit.buf != sLastHit ||
        sCfg.buf != sLastCfg || sCand.buf != sLastCand || sLastCap != sCap) {
        sLastAs = gVLastTlas->as; sLastRay = sRay.buf; sLastHit = sHit.buf;
        sLastCfg = sCfg.buf; sLastCand = sCand.buf; sLastCap = sCap;
        GhVkWriteDescAS was = {};
        was.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET_ACCELERATION_STRUCTURE_KHR;
        was.accelerationStructureCount = 1;
        was.pAccelerationStructures = &gVLastTlas->as;
        GhVkDescBufInfo d0 = { sRay.buf, 64, (VkDeviceSize)sCap * 32 };
        GhVkDescBufInfo d1 = { sHit.buf, 0, (VkDeviceSize)sCap * 32 };
        GhVkDescBufInfo d2 = { sCfg.buf, 0, 16 };
        GhVkDescBufInfo d3 = { sRay.buf, 64 + (VkDeviceSize)sCap * 32, (VkDeviceSize)sCap * 4 };
        GhVkDescBufInfo dcc = { sCand.buf, 0, (VkDeviceSize)sCap * 8 * 32 };
        GhVkWriteDesc w[6] = {};
        w[0].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        w[0].pNext = &was;
        w[0].dstSet = sSet; w[0].dstBinding = 0; w[0].descriptorCount = 1;
        w[0].descriptorType = VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR;
        const GhVkDescBufInfo* d4[5] = { &d0, &d1, &d2, &d3, &dcc };
        for (int k = 0; k < 5; k++) {
            w[1+k].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
            w[1+k].dstSet = sSet; w[1+k].dstBinding = 1 + k; w[1+k].descriptorCount = 1;
            w[1+k].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            w[1+k].pBufferInfo = d4[k];
        }
        VK.vkUpdateDescriptorSets(VD.dev, 6, w, 0, NULL);
    }
    unsigned n = active;
    { unsigned init[4] = { n, 0u, 0u, 0u }; memcpy(sCfg.mapped, init, sizeof(init)); }

    if (!ghv_cmd_begin(&sCmd)) return -1;
    VK.vkCmdBindPipeline(sCmd.cb, VK_PIPELINE_BIND_POINT_COMPUTE, sPipe);
    VK.vkCmdBindDescriptorSets(sCmd.cb, VK_PIPELINE_BIND_POINT_COMPUTE, sPl, 0, 1, &sSet, 0, NULL);
    VK.vkCmdDispatch(sCmd.cb, (active + 63) / 64, 1, 1);
    if (!ghv_cmd_submit_wait(&sCmd)) return -1;
    {
        unsigned vh = ((const unsigned*)sCfg.mapped)[1];
        static VkAccelerationStructureKHR hlogAs = NULL;
        static int hlog = 0;
        if (dbgOn || hlog < 6 || gVLastTlas->as != hlogAs) {
            hlogAs = gVLastTlas->as; hlog++;
            gh_blog("BV: core-c trace hits=%u/%u tlas=%p", vh, active, (void*)gVLastTlas->as);
        }
    }
    if (sHit.mapped && dbgOn) {
        const float* hp = (const float*)sHit.mapped;
        int nh = 0;
        for (unsigned k = 0; k < active; k++) if (hp[k*8] >= 0.f) nh++;
        gh_blog("BV: core-c trace hits=%d/%u h0=(%g,%g,%g,%g)", nh, active,
                hp[0], hp[1], hp[2], hp[4]);
    }
    if (hitsOut) {
        if (!sHit.mapped) return -1;
        memcpy(hitsOut, sHit.mapped, (size_t)sCap * 32);
    }

    static int tlog = 0;
    if (tlog < 8 || dbgOn) {
        tlog++;
        gh_blog("BV: core-c trace tlas=%p prims=%u active=%u cap=%u%s",
                (void*)gVLastTlas->as, gVLastTlas->prims, active, sCap,
                raysCompact ? " bounce" : " direct");
        for (unsigned i = 0; i < 3 && i < active && sRay.mapped && sHit.mapped; i++) {
            const float* rr = (const float*)((const char*)sRay.mapped + 64) + (size_t)i * 8;
            const float* hh = (const float*)sHit.mapped + (size_t)i * 8; /* only sample tid 0..2 */
            gh_blog("BV: ray[%u] o=(%g,%g,%g) tmin=%g d=(%g,%g,%g) tmax=%g -> t=%g prim=%g uv=(%g,%g)",
                    i, rr[0], rr[1], rr[2], rr[3], rr[4], rr[5], rr[6], rr[7],
                    hh[0], hh[1], hh[2], hh[3]);
        }
    }
    return (int)active;
}

/* @@GHOSTV_APPEND@@ */
