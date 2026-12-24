/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "fontcollectionmgr_fuzzer.h"

#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>
#include <limits>
#include <memory>
#include <string>

#include "text_fuzz_common.h"

namespace OHOS::Rosen {
namespace {
constexpr uint32_t ENV_ID_COUNT = 8;
constexpr size_t MAX_HAP_PATH_LEN = 6;

void SharedCollections(FuzzedDataProvider& fdp)
{
    FontCollectionMgr& mgr = FontCollectionMgr::GetInstance();
    int key = static_cast<int>(TextFuzz::Pick(fdp, ENV_ID_COUNT));
    std::shared_ptr<FontCollection> collection = FontCollection::Create();
    // Insert twice: the second insert hits the duplicate path. Remove twice: the second hits erase miss.
    mgr.InsertSharedFontColleciton(&key, collection);
    mgr.InsertSharedFontColleciton(&key, collection);
    (void)mgr.FindSharedFontColleciton(&key);
    int missKey = key + 1;
    (void)mgr.FindSharedFontColleciton(&missKey);
    (void)mgr.FindSharedFontColleciton(nullptr);
    (void)mgr.RemoveSharedFontColleciton(&key);
    (void)mgr.RemoveSharedFontColleciton(&key);
    (void)mgr.RemoveSharedFontColleciton(nullptr);

    (void)mgr.GetEnvByFontCollection(collection.get());
    std::unique_ptr<FontCollection> standalone = FontCollection::CreateStandalone();
    (void)mgr.GetEnvByFontCollection(standalone.get());
    (void)mgr.GetEnvByFontCollection(nullptr);
}

void LocalInstances(FuzzedDataProvider& fdp)
{
    FontCollectionMgr& mgr = FontCollectionMgr::GetInstance();
    uint64_t envId = TextFuzz::Pick(fdp, ENV_ID_COUNT);
    std::shared_ptr<FontCollection> collection = FontCollection::Create();
    mgr.InsertLocalInstance(envId, collection);
    (void)mgr.GetLocalInstance(envId);
    (void)mgr.GetLocalInstance(envId + 1);
    // A non-local instance returns early, an unknown env id and nullptr are rejected too.
    (void)mgr.CheckInstanceIsValid(envId, collection);
    (void)mgr.CheckInstanceIsValid(envId, nullptr);
    (void)mgr.CheckInstanceIsValid(envId + 1, collection);

    // EnableGlobalFontMgr makes IsLocalFontCollection() true, which reaches the local
    // consistency checks instead of the early return.
    std::shared_ptr<FontCollection> local(FontCollection::CreateStandalone().release());
    if (local == nullptr) {
        return;
    }
    local->EnableGlobalFontMgr();
    uint64_t localEnvId = envId + 1;
    mgr.InsertLocalInstance(localEnvId, local);
    (void)mgr.CheckInstanceIsValid(localEnvId, local);
    (void)mgr.CheckInstanceIsValid(envId, local);
    (void)mgr.GetEnvByFontCollection(local.get());

    mgr.DestroyLocalInstance(envId);
    mgr.DestroyLocalInstance(envId);
    mgr.DestroyLocalInstance(localEnvId);
    mgr.DestroyLocalInstance(envId + 1);
    (void)mgr.GetLocalFontCollectionMaxSize();
    mgr.SetLocalFontCollectionMaxSize(fdp.ConsumeIntegral<uint64_t>());
    mgr.SetLocalFontCollectionMaxSize(std::numeric_limits<uint64_t>::max());
}

void HapPaths(FuzzedDataProvider& fdp)
{
    FontCollectionMgr& mgr = FontCollectionMgr::GetInstance();
    std::string bundle = fdp.ConsumeRandomLengthString(MAX_HAP_PATH_LEN);
    std::string module = fdp.ConsumeRandomLengthString(MAX_HAP_PATH_LEN);
    std::string path = fdp.ConsumeRandomLengthString(MAX_HAP_PATH_LEN);
    // Empty bundle or module returns early; both are rejected by InsertHapPath.
    (void)mgr.InsertHapPath("", module, path);
    (void)mgr.InsertHapPath(bundle, "", path);
    (void)mgr.InsertHapPath(bundle, module, path);
    (void)mgr.GetHapPath(bundle, module);
    (void)mgr.GetHapPath(bundle, module + "x");
    (void)mgr.GetHapPath("", "");
    mgr.DestroyHapPath(bundle, module);
    // Second destroy covers the whole-bundle erase when the module map is already empty.
    mgr.DestroyHapPath(bundle, module);
    mgr.DestroyHapPath(bundle + "x", module);
}

void FontCollectionMgrFuzzTest(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    SharedCollections(fdp);
    LocalInstances(fdp);
    HapPaths(fdp);
}
} // namespace

void RunFontCollectionMgrFuzzTest(const uint8_t* data, size_t size)
{
    FontCollectionMgrFuzzTest(data, size);
}
} // namespace OHOS::Rosen

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    OHOS::Rosen::RunFontCollectionMgrFuzzTest(data, size);
    return 0;
}
