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

#include "ndkfontcollection_fuzzer.h"

#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>

#include "text_fuzz_common.h"

namespace OHOS::Rosen::Drawing {
namespace {
constexpr uint8_t MAX_STEPS = 3;
constexpr uint8_t INSTANCE_KIND_COUNT = 3;
constexpr uint8_t INSTANCE_KIND_STANDALONE = 0;
constexpr uint8_t INSTANCE_KIND_SHARED = 1;
constexpr uint8_t INSTANCE_KIND_GLOBAL = 2;
constexpr uint8_t ACTION_COUNT = 4;
constexpr uint8_t ACTION_DISABLE_FALLBACK = 0;
constexpr uint8_t ACTION_DISABLE_SYSTEM_FONT = 1;
constexpr uint8_t ACTION_CLEAR_CACHES = 2;
constexpr uint8_t ACTION_DESTROY = 3;

OH_Drawing_FontCollection* CreateCollection(uint8_t kind)
{
    switch (kind % INSTANCE_KIND_COUNT) {
        case INSTANCE_KIND_STANDALONE:
            return OH_Drawing_CreateFontCollection();
        case INSTANCE_KIND_SHARED:
            return OH_Drawing_CreateSharedFontCollection();
        default:
            return OH_Drawing_GetFontCollectionGlobalInstance();
    }
}

void ApplyAction(OH_Drawing_FontCollection* collection, uint8_t action, bool& destroyed)
{
    switch (action % ACTION_COUNT) {
        case ACTION_DISABLE_FALLBACK:
            OH_Drawing_DisableFontCollectionFallback(collection);
            break;
        case ACTION_DISABLE_SYSTEM_FONT:
            OH_Drawing_DisableFontCollectionSystemFont(collection);
            break;
        case ACTION_CLEAR_CACHES:
            OH_Drawing_ClearFontCaches(collection);
            break;
        case ACTION_DESTROY:
            OH_Drawing_DestroyFontCollection(collection);
            destroyed = true;
            break;
        default:
            break;
    }
}

// The null argument path of all four entries.
void NullptrFuzz()
{
    OH_Drawing_DestroyFontCollection(nullptr);
    OH_Drawing_DisableFontCollectionFallback(nullptr);
    OH_Drawing_DisableFontCollectionSystemFont(nullptr);
    OH_Drawing_ClearFontCaches(nullptr);
}

// Every instance kind goes through one action and, when still alive, through its own destroy path:
// shared collections are removed from the shared map, standalone ones from the object manager and
// the global instance is owned by the engine.
void FontCollectionSequence(FuzzedDataProvider& fdp)
{
    for (uint8_t step = 0; step < MAX_STEPS && fdp.remaining_bytes() > 0; step++) {
        const uint8_t kind = TextFuzz::Pick(fdp, INSTANCE_KIND_COUNT);
        OH_Drawing_FontCollection* collection = CreateCollection(kind);
        if (collection == nullptr) {
            continue;
        }
        bool destroyed = false;
        ApplyAction(collection, fdp.ConsumeIntegral<uint8_t>(), destroyed);
        if (!destroyed && kind % INSTANCE_KIND_COUNT != INSTANCE_KIND_GLOBAL) {
            OH_Drawing_DestroyFontCollection(collection);
        }
    }
}

// ClearFontCaches looks the collection up in the shared map before touching it, so calling it on a
// destroyed collection is safe today. DisableFontCollectionFallback/SystemFont have no such guard;
// the stale-pointer case is tracked as a separate defect and is intentionally not fed here.
void DestroyedPointerFuzz()
{
    OH_Drawing_FontCollection* collection = OH_Drawing_CreateSharedFontCollection();
    if (collection == nullptr) {
        return;
    }
    OH_Drawing_DestroyFontCollection(collection);
    OH_Drawing_ClearFontCaches(collection);
}

void FontCollectionFuzzTest(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    NullptrFuzz();
    FontCollectionSequence(fdp);
    DestroyedPointerFuzz();
    OH_Drawing_ClearFontCaches(OH_Drawing_GetFontCollectionGlobalInstance());
}
} // namespace

void RunNdkFontCollectionFuzzTest(const uint8_t* data, size_t size)
{
    FontCollectionFuzzTest(data, size);
}
} // namespace OHOS::Rosen::Drawing

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    OHOS::Rosen::Drawing::RunNdkFontCollectionFuzzTest(data, size);
    return 0;
}
