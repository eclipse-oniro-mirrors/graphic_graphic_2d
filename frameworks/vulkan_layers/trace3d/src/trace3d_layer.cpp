/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "trace3d_helper.h"

#include <vulkan/vk_layer.h>

#define TRACE3D_LAYER_LAYER_NAME  "VK_LAYER_TRACE3D_Loader"

#define TRACE3D_LAYER_DESCRIPTION "Trace3D Layer Loader 0.2.0"
#define TRACE3D_LAYER_VERSION_MAJOR_VALUE 0
#define TRACE3D_LAYER_VERSION_MINOR_VALUE 2
#define TRACE3D_LAYER_VERSION_PATCH_VALUE 0

static const VkLayerProperties g_LayerProps = {
    TRACE3D_LAYER_LAYER_NAME,
    VK_HEADER_VERSION_COMPLETE,
    VK_MAKE_VERSION(TRACE3D_LAYER_VERSION_MAJOR_VALUE,
                    TRACE3D_LAYER_VERSION_MINOR_VALUE,
                    TRACE3D_LAYER_VERSION_PATCH_VALUE),
    TRACE3D_LAYER_DESCRIPTION
};

namespace trace3d {

void* CaptureInit();

VkResult EnumerateInstanceLayerProperties(uint32_t* pPropertyCount, VkLayerProperties* pProperties)
{
    VkResult result = VK_SUCCESS;
    if (pProperties == nullptr) {
        if (pPropertyCount != nullptr) {
            *pPropertyCount = 1;
        }
    } else if ((pPropertyCount != nullptr) && (*pPropertyCount >= 1)) {
        errno_t ret = memcpy_s(pProperties, sizeof(VkLayerProperties), &g_LayerProps, sizeof(g_LayerProps));
        if (ret != EOK) {
            TRACE3D_LOGE("%s:%d ERROR: memcpy_s! Error code: %d\n", __FUNCTION__, __LINE__, ret);
        }
        *pPropertyCount = 1;
    } else {
        result = VK_INCOMPLETE;
    }
    return result;
}

VkResult EnumerateDeviceLayerProperties(
    VkPhysicalDevice physicalDevice, uint32_t *pPropertyCount, VkLayerProperties *pProperties)
{
    (void)physicalDevice;
    return EnumerateInstanceLayerProperties(pPropertyCount, pProperties);
}

VkResult EnumerateInstanceExtensionProperties(const char* pLayerName, uint32_t* pPropertyCount,
    VkExtensionProperties* pProperties)
{
    VkResult result = VK_SUCCESS;
    if (pLayerName && strcmp(pLayerName, g_LayerProps.layerName) == 0) {
        if (pPropertyCount != nullptr) {
            *pPropertyCount = 0;
        }
    } else {
        result = VK_ERROR_LAYER_NOT_PRESENT;
    }
    if (result != VK_SUCCESS) {
        TRACE3D_LOGE("%s( pLayerName:%p) --> vkresult:%d\n",
            __FUNCTION__, pLayerName, result);
    }
    return result;
}

typedef const void *DispatchKey;

static inline DispatchKey GetDispatchKey(const void *handle)
{
    const DispatchKey *dispatchKey = reinterpret_cast<const DispatchKey *>(handle);
    return (*dispatchKey);
}

struct InstanceInfo {
    VkInstance instance{nullptr};
    PFN_vkGetInstanceProcAddr getInstanceProcAddr{nullptr};
    PFN_vkEnumerateDeviceExtensionProperties enumerateDeviceExtensionProperties{nullptr};
    PFN_vkDestroyInstance destroyInstance{nullptr};
};

struct DeviceInfo {
    VkDevice device{nullptr};
    PFN_vkGetDeviceProcAddr getDeviceProcAddr{nullptr};
    PFN_vkDestroyDevice destroyDevice{nullptr};
};

SafeObject< std::unordered_map<DispatchKey, InstanceInfo> > g_InstanceStore;
SafeObject< std::unordered_map<DispatchKey, DeviceInfo> > g_DeviceStore;

void InstanceStoreWrite(DispatchKey key, const InstanceInfo& info)
{
    auto lock = g_InstanceStore.LockWrite();
    auto &storeMap = lock.second;

    storeMap[key] = info;
}

InstanceInfo InstanceStoreRead(DispatchKey key)
{
    auto lock = g_InstanceStore.LockRead();
    const auto &storeMap = lock.second;

    InstanceInfo info{};
    if (auto it = storeMap.find(key); it != storeMap.end()) {
        info = it->second;
    }
    return info;
}

InstanceInfo InstanceStoreErase(DispatchKey key)
{
    auto lock = g_InstanceStore.LockWrite();
    auto &storeMap = lock.second;

    InstanceInfo info{};
    if (auto it = storeMap.find(key); it != storeMap.end()) {
        info = it->second;
        storeMap.erase(it);
    }
    return info;
}

void DeviceStoreWrite(DispatchKey key, const DeviceInfo& info)
{
    auto lock = g_DeviceStore.LockWrite();
    auto &storeMap = lock.second;

    storeMap[key] = info;
}

DeviceInfo DeviceStoreRead(DispatchKey key)
{
    auto lock = g_DeviceStore.LockRead();
    const auto &storeMap = lock.second;

    DeviceInfo info{};
    if (auto it = storeMap.find(key); it != storeMap.end()) {
        info = it->second;
    }
    return info;
}

DeviceInfo DeviceStoreErase(DispatchKey key)
{
    auto lock = g_DeviceStore.LockWrite();
    auto &storeMap = lock.second;

    DeviceInfo info{};
    if (auto it = storeMap.find(key); it != storeMap.end()) {
        info = it->second;
        storeMap.erase(it);
    }
    return info;
}

VkResult EnumerateDeviceExtensionProperties(
    VkPhysicalDevice physicalDevice, const char *pLayerName,
    uint32_t *pPropertyCount, VkExtensionProperties *pProperties)
{
    VkResult result = VK_ERROR_LAYER_NOT_PRESENT;

    if (pLayerName && strcmp(pLayerName, g_LayerProps.layerName) == 0) {
        if (pPropertyCount != nullptr) {
            *pPropertyCount = 0;
        }
        result = VK_SUCCESS;
    } else {
        if (physicalDevice == VK_NULL_HANDLE) {
            return VK_ERROR_INITIALIZATION_FAILED;
        }
        DispatchKey physKey = GetDispatchKey(physicalDevice);
        const InstanceInfo instInfo = InstanceStoreRead(physKey);
        if (instInfo.enumerateDeviceExtensionProperties) {
            result = instInfo.enumerateDeviceExtensionProperties(physicalDevice, nullptr,
                pPropertyCount, pProperties);
        }
    }

    if (result != VK_SUCCESS) {
        TRACE3D_LOGE("%s(physicalDevice:%p, pLayerName:%p) --> vkresult:%d\n",
            __FUNCTION__, physicalDevice, pLayerName, result);
    }
    return result;
}

VkLayerInstanceCreateInfo *GetChainInfo(const VkInstanceCreateInfo *pCreateInfo, VkLayerFunction func)
{
    auto chainInfo = static_cast<const VkLayerInstanceCreateInfo *>(pCreateInfo->pNext);
    while (chainInfo != nullptr) {
        if (chainInfo->sType == VK_STRUCTURE_TYPE_LOADER_INSTANCE_CREATE_INFO && chainInfo->function == func) {
            return const_cast<VkLayerInstanceCreateInfo *>(chainInfo);
        }
        chainInfo = static_cast<const VkLayerInstanceCreateInfo *>(chainInfo->pNext);
    }
    TRACE3D_LOGE("%s", "ERROR: Find VkLayerInstanceCreateInfo Failed");
    return nullptr;
}

VkLayerDeviceCreateInfo *GetChainInfo(const VkDeviceCreateInfo *pCreateInfo, VkLayerFunction func)
{
    auto chainInfo = static_cast<const VkLayerDeviceCreateInfo *>(pCreateInfo->pNext);
    while (chainInfo != nullptr) {
        if (chainInfo->sType == VK_STRUCTURE_TYPE_LOADER_DEVICE_CREATE_INFO && chainInfo->function == func) {
            return const_cast<VkLayerDeviceCreateInfo *>(chainInfo);
        }
        chainInfo = static_cast<const VkLayerDeviceCreateInfo *>(chainInfo->pNext);
    }
    TRACE3D_LOGE("%s", "ERROR: Find VkLayerDeviceCreateInfo Failed");
    return nullptr;
}

VkResult CreateInstance(const VkInstanceCreateInfo *pCreateInfo,
    const VkAllocationCallbacks *pAllocator, VkInstance *pInstance)
{
    VkResult result = VK_ERROR_INITIALIZATION_FAILED;
    VkLayerInstanceCreateInfo *chainInfo = GetChainInfo(pCreateInfo, VK_LAYER_LINK_INFO);
    if (chainInfo == nullptr || chainInfo->u.pLayerInfo == nullptr) {
        TRACE3D_LOGE("%s:%d() --> vkresult:%d\n", __FUNCTION__, __LINE__, result);
        return result;
    }
    auto fpGetInstanceProcAddr = chainInfo->u.pLayerInfo->pfnNextGetInstanceProcAddr;
    auto fpCreateInstance = (PFN_vkCreateInstance)fpGetInstanceProcAddr(nullptr, "vkCreateInstance");
    if (!fpCreateInstance) {
        TRACE3D_LOGE("%s:%d() --> vkresult:%d\n", __FUNCTION__, __LINE__, result);
        return result;
    }

    chainInfo->u.pLayerInfo = chainInfo->u.pLayerInfo->pNext;

    result = fpCreateInstance(pCreateInfo, pAllocator, pInstance);
    if (result != VK_SUCCESS) {
        return result;
    }
    VkInstance instance = *pInstance;
    DispatchKey instanceKey = GetDispatchKey(instance);

    auto fpEnumerateDeviceExtensionProperties = (PFN_vkEnumerateDeviceExtensionProperties)fpGetInstanceProcAddr(
        instance, "vkEnumerateDeviceExtensionProperties");
    auto fpDestroyInstance = (PFN_vkDestroyInstance)fpGetInstanceProcAddr(
        instance, "vkDestroyInstance");

    InstanceStoreWrite(instanceKey, InstanceInfo{
        instance,
        fpGetInstanceProcAddr,
        fpEnumerateDeviceExtensionProperties,
        fpDestroyInstance });

    return result;
}

void DestroyInstance(VkInstance instance, const VkAllocationCallbacks* pAllocator)
{
    DispatchKey instanceKey = GetDispatchKey(instance);
    InstanceInfo instInfo = InstanceStoreErase(instanceKey);
    if (instInfo.destroyInstance) {
        instInfo.destroyInstance(instance, pAllocator);
    }
}

VkResult CreateDevice(VkPhysicalDevice physDev, const VkDeviceCreateInfo *pCreateInfo,
    const VkAllocationCallbacks *pAllocator, VkDevice *pDevice)
{
    VkResult result = VK_ERROR_INITIALIZATION_FAILED;

    const DispatchKey physKey = GetDispatchKey(physDev);
    const InstanceInfo instanceInfo = InstanceStoreRead(physKey);
    const VkInstance instance = instanceInfo.instance;

    VkLayerDeviceCreateInfo *linkInfo = GetChainInfo(pCreateInfo, VK_LAYER_LINK_INFO);

    if (linkInfo == nullptr || linkInfo->u.pLayerInfo == nullptr || instance == nullptr) {
        TRACE3D_LOGE("%s:%d(physDev:%p) physKey:%p --> vkresult:%d\n",
            __FUNCTION__, __LINE__, physDev, physKey, result);
        return result;
    }
    PFN_vkGetInstanceProcAddr fpGetInstanceProcAddr = linkInfo->u.pLayerInfo->pfnNextGetInstanceProcAddr;
    PFN_vkGetDeviceProcAddr fpGetDeviceProcAddr = linkInfo->u.pLayerInfo->pfnNextGetDeviceProcAddr;
    PFN_vkCreateDevice fpCreateDevice =
        (PFN_vkCreateDevice)fpGetInstanceProcAddr(instance, "vkCreateDevice");
    if (!fpCreateDevice) {
        TRACE3D_LOGE("%s:%d(physDev:%p) physKey:%p, instance:%p --> vkresult:%d\n",
            __FUNCTION__, __LINE__, physDev, physKey, instance, result);
        return result;
    }

    linkInfo->u.pLayerInfo = linkInfo->u.pLayerInfo->pNext;

    result = fpCreateDevice(physDev, pCreateInfo, pAllocator, pDevice);
    if (result != VK_SUCCESS) {
        TRACE3D_LOGE("%s:%d(physDev:%p) physKey:%p, instance:%p --> device:%p, vkresult:%d\n",
            __FUNCTION__, __LINE__, physDev, physKey, instance, *pDevice, result);
        return result;
    }
    VkDevice device = *pDevice;
    DispatchKey deviceKey = GetDispatchKey(device);

    PFN_vkDestroyDevice fpDestroyDevice = (PFN_vkDestroyDevice)fpGetDeviceProcAddr(device, "vkDestroyDevice");

    DeviceStoreWrite(deviceKey, DeviceInfo{
        device,
        fpGetDeviceProcAddr,
        fpDestroyDevice });

    return result;
}

void DestroyDevice(VkDevice device, const VkAllocationCallbacks* pAllocator)
{
    DispatchKey deviceKey = GetDispatchKey(device);
    DeviceInfo devInfo = DeviceStoreErase(deviceKey);
    if (devInfo.destroyDevice) {
        devInfo.destroyDevice(device, pAllocator);
    }
}

} // namespace trace3d

extern "C" {
// Vk Layer Entries

VkResult EnumerateInstanceExtensionProperties(const char *pLayerName, uint32_t *pPropertyCount,
    VkExtensionProperties *pProperties)
{
    return trace3d::EnumerateInstanceExtensionProperties(pLayerName, pPropertyCount, pProperties);
}

VkResult EnumerateInstanceLayerProperties(uint32_t* pPropertyCount, VkLayerProperties* pProperties)
{
    return trace3d::EnumerateInstanceLayerProperties(pPropertyCount, pProperties);
}

TRACE3D_LOADER_API
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL VK_LAYER_TRACE3D_LoaderGetInstanceProcAddr(
    VkInstance instance, const char *pName)
{
    PFN_vkVoidFunction procAddr = nullptr;

    if (strcmp("vkGetInstanceProcAddr", pName) == 0) {
        procAddr = (PFN_vkVoidFunction)VK_LAYER_TRACE3D_LoaderGetInstanceProcAddr;
    } else if (strcmp("vkEnumerateInstanceExtensionProperties", pName) == 0) {
        procAddr = reinterpret_cast<PFN_vkVoidFunction>(EnumerateInstanceExtensionProperties);
    } else if (strcmp("vkEnumerateInstanceLayerProperties", pName) == 0) {
        procAddr = reinterpret_cast<PFN_vkVoidFunction>(EnumerateInstanceLayerProperties);
    } else if (strcmp("vkCreateInstance", pName) == 0) {
        procAddr = reinterpret_cast<PFN_vkVoidFunction>(trace3d::CreateInstance);
    } else if (strcmp("vkDestroyInstance", pName) == 0) {
        procAddr = reinterpret_cast<PFN_vkVoidFunction>(trace3d::DestroyInstance);
    } else if (strcmp("vkCreateDevice", pName) == 0) {
        procAddr = reinterpret_cast<PFN_vkVoidFunction>(trace3d::CreateDevice);
    } else if (strcmp("vkEnumerateDeviceExtensionProperties", pName) == 0) {
        procAddr = reinterpret_cast<PFN_vkVoidFunction>(trace3d::EnumerateDeviceExtensionProperties);
    } else {
        if (instance == VK_NULL_HANDLE) {
            TRACE3D_LOGE("%s(instance:%p, pName:'%s') ERROR: instance is null --> %p\n",
                __FUNCTION__, instance, pName, procAddr);
            return procAddr;
        }
        trace3d::DispatchKey instanceKey = trace3d::GetDispatchKey(instance);
        const trace3d::InstanceInfo instInfo = trace3d::InstanceStoreRead(instanceKey);
        if (instInfo.getInstanceProcAddr) {
            procAddr = instInfo.getInstanceProcAddr(instance, pName);
        }
    }
    return procAddr;
}

TRACE3D_LOADER_API
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL VK_LAYER_TRACE3D_LoaderGetDeviceProcAddr(
    VkDevice device, const char *pName)
{
    PFN_vkVoidFunction procAddr = nullptr;

    if (device == VK_NULL_HANDLE) {
        TRACE3D_LOGE("%s(device:%p, pName:'%s') ERROR: device is null--> %p\n", __FUNCTION__, device, pName, procAddr);
        return procAddr;
    }
    if (pName == nullptr) {
        return procAddr;
    }
    if (strcmp("vkGetDeviceProcAddr", pName) == 0) {
        procAddr = (PFN_vkVoidFunction)VK_LAYER_TRACE3D_LoaderGetDeviceProcAddr;
    } else if (strcmp("vkDestroyDevice", pName) == 0) {
        procAddr = (PFN_vkVoidFunction)trace3d::DestroyDevice;
    } else {
        trace3d::DispatchKey deviceKey = trace3d::GetDispatchKey(device);
        const trace3d::DeviceInfo devInfo = trace3d::DeviceStoreRead(deviceKey);
        if (devInfo.getDeviceProcAddr) {
            procAddr = devInfo.getDeviceProcAddr(device, pName);
        }
    }
    return procAddr;
}

TRACE3D_LOADER_API
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vkGetInstanceProcAddr(VkInstance instance, const char *pName)
{
    PFN_vkGetInstanceProcAddr pfnGetInstanceProcAddr = nullptr;

    void *libHandle = trace3d::CaptureInit();
    if (libHandle) {
        pfnGetInstanceProcAddr = (PFN_vkGetInstanceProcAddr)dlsym(libHandle,
            "VK_LAYER_TRACE3D_CaptureGetInstanceProcAddr");
    }
    if (!pfnGetInstanceProcAddr) {
        pfnGetInstanceProcAddr = VK_LAYER_TRACE3D_LoaderGetInstanceProcAddr;
    }
    return pfnGetInstanceProcAddr ? pfnGetInstanceProcAddr(instance, pName) : nullptr;
}

TRACE3D_LOADER_API
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vkGetDeviceProcAddr(VkDevice device, const char *pName)
{
    PFN_vkGetDeviceProcAddr pfnGetDeviceProcAddr = nullptr;

    void *libHandle = trace3d::CaptureInit();
    if (libHandle) {
        pfnGetDeviceProcAddr = (PFN_vkGetDeviceProcAddr)dlsym(libHandle,
            "VK_LAYER_TRACE3D_CaptureGetDeviceProcAddr");
    }
    if (!pfnGetDeviceProcAddr) {
        pfnGetDeviceProcAddr = VK_LAYER_TRACE3D_LoaderGetDeviceProcAddr;
    }
    return pfnGetDeviceProcAddr ? pfnGetDeviceProcAddr(device, pName) : nullptr;
}

TRACE3D_LOADER_API
VKAPI_ATTR VkResult VKAPI_CALL vkEnumerateInstanceLayerProperties(
    uint32_t *pPropertyCount, VkLayerProperties *pProperties)
{
    VkResult vkresult = trace3d::EnumerateInstanceLayerProperties(
        pPropertyCount, pProperties);
    return vkresult;
}

TRACE3D_LOADER_API
VKAPI_ATTR VkResult VKAPI_CALL vkEnumerateDeviceLayerProperties(
    VkPhysicalDevice physicalDevice, uint32_t *pPropertyCount, VkLayerProperties *pProperties)
{
    VkResult vkresult = trace3d::EnumerateDeviceLayerProperties(
        physicalDevice, pPropertyCount, pProperties);
    return vkresult;
}

TRACE3D_LOADER_API
VKAPI_ATTR VkResult VKAPI_CALL vkEnumerateInstanceExtensionProperties(
    const char *pLayerName, uint32_t *pPropertyCount, VkExtensionProperties *pProperties)
{
    VkResult vkresult = trace3d::EnumerateInstanceExtensionProperties(
        pLayerName, pPropertyCount, pProperties);
    return vkresult;
}

TRACE3D_LOADER_API
VKAPI_ATTR VkResult VKAPI_CALL vkEnumerateDeviceExtensionProperties(
    VkPhysicalDevice physicalDevice, const char *pLayerName,
    uint32_t *pPropertyCount, VkExtensionProperties *pProperties)
{
    VkResult vkresult = trace3d::EnumerateDeviceExtensionProperties(
        physicalDevice, pLayerName, pPropertyCount, pProperties);
    return vkresult;
}

// GLES Layer Entries

typedef void (*eglMustCastToProperFunctionPointerType)(void);

typedef eglMustCastToProperFunctionPointerType(*PFNEGLGETNEXTLAYERPROCADDRESSPROC)(void *, const char *funcName);

typedef void*(*PFNEGLGETNEXTLAYERPROCADDRESSPROCOHOS)(void *, const char *funcName);

typedef void* (* DebugLayerInitializeType)(const void *funcTable, PFNEGLGETNEXTLAYERPROCADDRESSPROCOHOS next);
typedef void* (* DebugLayerGetProcAddrType)(const char *funcName, eglMustCastToProperFunctionPointerType next);

struct DebugLayerPtrs {
    DebugLayerInitializeType initialize = nullptr;
    DebugLayerGetProcAddrType getProcAddr = nullptr;
};

static trace3d::SafeObject<DebugLayerPtrs> g_debugLayerPtrs;

TRACE3D_LOADER_API
void* DebugLayerInitialize(const void *funcTable, PFNEGLGETNEXTLAYERPROCADDRESSPROCOHOS next)
{
    void *ret = nullptr;
    void *libHandle = trace3d::CaptureInit();

    if (libHandle) {
        auto lockPtrs = g_debugLayerPtrs.LockWrite();
        auto &debugLayerPtrs = lockPtrs.second;

        if (!debugLayerPtrs.initialize) {
            debugLayerPtrs.initialize = (DebugLayerInitializeType)dlsym(libHandle, "DebugLayerInitialize");
        }
        if (debugLayerPtrs.initialize && !debugLayerPtrs.getProcAddr) {
            debugLayerPtrs.getProcAddr = (DebugLayerGetProcAddrType)dlsym(libHandle, "DebugLayerGetProcAddr");
            if (!debugLayerPtrs.getProcAddr) {
                debugLayerPtrs.initialize = nullptr;
            } else {
                TRACE3D_LOGI("%s:%d init:%p, getProcAddr:%p\n", __FUNCTION__, __LINE__,
                    debugLayerPtrs.initialize, debugLayerPtrs.getProcAddr);
            }
        }

        if (debugLayerPtrs.initialize) {
            ret = debugLayerPtrs.initialize(funcTable, next);
        }
    }
    TRACE3D_LOGI("%s:%d funcTable:%p next:%p libHandle:%p\n", __FUNCTION__, __LINE__, funcTable, next, libHandle);
    return ret;
}

TRACE3D_LOADER_API
void* DebugLayerGetProcAddr(const char *funcName, eglMustCastToProperFunctionPointerType next)
{
    void *ptr = reinterpret_cast<void *>(next);
    auto lockPtrs = g_debugLayerPtrs.LockRead();
    const auto& debugLayerPtrs = lockPtrs.second;

    if (debugLayerPtrs.getProcAddr) {
        ptr = debugLayerPtrs.getProcAddr(funcName, next);
    }
    return static_cast<void *>(ptr);
}

} // extern "C"
