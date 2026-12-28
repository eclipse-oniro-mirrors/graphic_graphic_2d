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

#include "symbolconfig_fuzzer.h"

#include <cstring>
#include <fstream>
#include <fuzzer/FuzzedDataProvider.h>
#include <string>
#include <vector>

#include "symbol_config_samples.h"
#include "text_fuzz_common.h"

namespace OHOS::Rosen {
namespace {
// Parsed by the unit tests as well, see test/unittest/hm_symbol/default_symbol_config_test.cpp:33.
constexpr char DEVICE_CONFIG_PATH[] = "/system/fonts/hm_symbol_config_next.json";
constexpr char TMP_CONFIG_PATH[] = "/data/local/tmp/fuzz_symbol_config.json";
constexpr char MISSING_CONFIG_PATH[] = "/data/local/tmp/fuzz_symbol_config_missing.json";
constexpr size_t MAX_JSON_LEN = 1024;
// CustomSymbolConfig has no Clear(), so its family map is only bounded by the names we use.
constexpr uint8_t CUSTOM_FAMILY_COUNT = 8;
// DrawingAnimationType has 12 values, DrawingCommonSubType has 2 (DOWN/UP).
// The animation type is consumed raw so out of range values reach the default branch;
// the sub type is bounded so the two valid values are actually picked.
constexpr uint8_t COMMON_SUB_TYPE_COUNT = 2;
constexpr uint16_t GROUP_SUM_MAX = 3;
constexpr uint16_t ANIMATION_MODE_MAX = 2;
constexpr uint16_t SAMPLE_GLYPH_ID = 1001; // native_glyph_id of kValidMinimalJson / kValidWithLayers

// DefaultSymbolConfig: parsing the real device config dominates the runtime (measured ~4 exec/s),
// so it only runs on every DEVICE_PARSE_PERIOD-th input. The remaining inputs query the maps that
// are already loaded, which keeps the mutation budget large enough to reach deep branches.
constexpr uint32_t DEVICE_PARSE_PERIOD = 64;

// DefaultSymbolConfig: load the real device config file.
void ParseDeviceConfig()
{
    auto* config = Symbol::DefaultSymbolConfig::GetInstance();
    if (config == nullptr) {
        return;
    }
    (void)config->ParseConfigOfHmSymbol(DEVICE_CONFIG_PATH);
}

// DefaultSymbolConfig: query both parameter families on the currently loaded maps.
void QueryDefaultConfig(FuzzedDataProvider& fdp)
{
    auto* config = Symbol::DefaultSymbolConfig::GetInstance();
    if (config == nullptr) {
        return;
    }
    (void)config->GetSymbolLayersGroups(fdp.ConsumeIntegral<uint16_t>());
    (void)config->GetGroupParameters(static_cast<Drawing::DrawingAnimationType>(fdp.ConsumeIntegral<uint8_t>()),
        fdp.ConsumeIntegralInRange<uint16_t>(0, GROUP_SUM_MAX),
        fdp.ConsumeIntegralInRange<uint16_t>(0, ANIMATION_MODE_MAX),
        static_cast<Drawing::DrawingCommonSubType>(TextFuzz::Pick(fdp, COMMON_SUB_TYPE_COUNT)));
}

// DefaultSymbolConfig: the file entry, covering the nullptr path, an empty path, a missing file,
// fuzz bytes as file content, and the successful parse that Clear() rolls back for the next run.
void ParseDefaultConfigFromBytes(FuzzedDataProvider& fdp)
{
    auto* config = Symbol::DefaultSymbolConfig::GetInstance();
    if (config == nullptr) {
        return;
    }
    (void)config->ParseConfigOfHmSymbol(nullptr);
    (void)config->ParseConfigOfHmSymbol("");
    (void)config->ParseConfigOfHmSymbol(MISSING_CONFIG_PATH);

    {
        std::ofstream ofs(TMP_CONFIG_PATH, std::ios::trunc);
        if (ofs.good()) {
            ofs << fdp.ConsumeRandomLengthString(MAX_JSON_LEN);
        }
    }
    (void)config->ParseConfigOfHmSymbol(TMP_CONFIG_PATH);
    (void)config->GetSymbolLayersGroups(fdp.ConsumeIntegral<uint16_t>());
    config->Clear();
}

// CustomSymbolConfig: nullptr data, fuzz bytes, a duplicate family (early SUCCESS), the minimal
// sample, and the layered sample on a different family so its layer branches are reached too.
void QueryCustomConfig(FuzzedDataProvider& fdp)
{
    auto* config = Symbol::CustomSymbolConfig::GetInstance();
    if (config == nullptr) {
        return;
    }
    const std::string family = "fuzz_family_" + std::to_string(TextFuzz::Pick(fdp, CUSTOM_FAMILY_COUNT));
    std::vector<uint8_t> json = fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, MAX_JSON_LEN));
    (void)config->ParseConfig(family, nullptr, 0);
    (void)config->ParseConfig(family, json.data(), json.size());
    (void)config->ParseConfig(
        family, reinterpret_cast<const uint8_t*>(TextFuzz::kValidMinimalJson), strlen(TextFuzz::kValidMinimalJson));
    const std::string layersFamily = family + "_layers";
    (void)config->ParseConfig(layersFamily,
        reinterpret_cast<const uint8_t*>(TextFuzz::kValidWithLayers), strlen(TextFuzz::kValidWithLayers));
    (void)config->ParseConfig("fuzz_family_mismatch", reinterpret_cast<const uint8_t*>(TextFuzz::kTypeMismatchJson),
        strlen(TextFuzz::kTypeMismatchJson));
    (void)config->ParseConfig("fuzz_family_syntax", reinterpret_cast<const uint8_t*>(TextFuzz::kSyntaxErrorJson),
        strlen(TextFuzz::kSyntaxErrorJson));
    (void)config->GetSymbolLayersGroups(family, fdp.ConsumeIntegral<uint16_t>());
    (void)config->GetSymbolLayersGroups("fuzz_family_" + std::to_string(CUSTOM_FAMILY_COUNT - 1), SAMPLE_GLYPH_ID);
}

void SymbolConfigFuzzTest(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    // Count every input so the expensive device config parse keeps a fixed share of the budget.
    static uint32_t inputCount = 0;
    inputCount++;
    if (inputCount % DEVICE_PARSE_PERIOD == 1) {
        // The byte path clears the singleton, so the device config is loaded after it.
        ParseDefaultConfigFromBytes(fdp);
        ParseDeviceConfig();
    }
    QueryDefaultConfig(fdp);
    QueryCustomConfig(fdp);
}
} // namespace

void RunSymbolConfigFuzzTest(const uint8_t* data, size_t size)
{
    SymbolConfigFuzzTest(data, size);
}
} // namespace OHOS::Rosen

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    OHOS::Rosen::RunSymbolConfigFuzzTest(data, size);
    return 0;
}
