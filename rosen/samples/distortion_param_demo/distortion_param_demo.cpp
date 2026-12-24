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

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "transaction/rs_interfaces.h"

using namespace OHOS;
using namespace OHOS::Rosen;

namespace {
constexpr int32_t DEMO_SUCCESS = 0;
constexpr int32_t DEMO_FAIL = -1;
constexpr size_t MAX_POST_PROCESSING_SHADER_SIZE = 8 * 1024;
constexpr int HEX_RADIX = 16;
constexpr size_t HEX_CHARS_PER_BYTE = 2;
constexpr const char* HEX_PREFIX = "0x";
constexpr size_t HEX_PREFIX_LEN = 2;
constexpr char SCREEN_ID_SEPARATOR = ':';
constexpr int MIN_ARG_COUNT = 2;
constexpr int ARG_COUNT_WITH_SCREEN_ID = 3;

bool IsHexDigit(char ch)
{
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

// Space, '-' and '\t' are ignored in the hex stream; ':' is reserved for "<screenId>:<hex>"
bool NormalizeHexString(const std::string& input, std::string& normalized)
{
    normalized.clear();
    size_t start = 0;
    if (input.size() > HEX_PREFIX_LEN && input.compare(0, HEX_PREFIX_LEN, HEX_PREFIX) == 0) {
        start = HEX_PREFIX_LEN;
    }
    for (size_t i = start; i < input.size(); i++) {
        const char ch = input[i];
        if (ch == ' ' || ch == '-' || ch == '\t') {
            continue;
        }
        if (!IsHexDigit(ch)) {
            return false;
        }
        normalized.push_back(ch);
    }
    return !normalized.empty() && (normalized.size() % HEX_CHARS_PER_BYTE) == 0;
}

bool ParseHexParam(const std::string& input, std::vector<uint8_t>& param)
{
    std::string hex;
    if (!NormalizeHexString(input, hex)) {
        printf("ERROR: invalid hex string: %s\n", input.c_str());
        return false;
    }
    param.clear();
    param.reserve(hex.size() / HEX_CHARS_PER_BYTE);
    for (size_t i = 0; i + 1 < hex.size(); i += HEX_CHARS_PER_BYTE) {
        const std::string byteStr = hex.substr(i, HEX_CHARS_PER_BYTE);
        param.push_back(static_cast<uint8_t>(std::strtoul(byteStr.c_str(), nullptr, HEX_RADIX)));
    }
    if (param.size() > MAX_POST_PROCESSING_SHADER_SIZE) {
        printf("ERROR: param size %zu exceeds limit %zu\n", param.size(), MAX_POST_PROCESSING_SHADER_SIZE);
        return false;
    }
    return true;
}

void PrintUsage(const char* argv0)
{
    printf("Usage:\n");
    printf("  %s list                      - list all screen ids\n", argv0);
    printf("  %s <hex>                     - set post processing shader on default screen\n", argv0);
    printf("  %s <screenId> <hex>          - set post processing shader on the given screen\n", argv0);
    printf("  %s <screenId>:<hex>          - same as above, matches the param value format\n", argv0);
    printf("\n");
    printf("  <hex> is a hex byte stream, e.g. \"0102030a0b0c\"; separators ' ' '-' '\\t' are ignored.\n");
    printf("  param must be non-empty and no larger than %zu bytes.\n", MAX_POST_PROCESSING_SHADER_SIZE);
    printf("  Example: %s 0 0102030a0b0c\n", argv0);
}

bool ParseScreenId(const char* str, ScreenId& screenId)
{
    if (str == nullptr || str[0] == '\0') {
        return false;
    }
    if (strchr(str, 'x') != nullptr || strchr(str, 'X') != nullptr) {
        return false;
    }
    char* end = nullptr;
    const unsigned long long value = std::strtoull(str, &end, 10);
    if (end == nullptr || *end != '\0') {
        return false;
    }
    screenId = static_cast<ScreenId>(value);
    return true;
}

// Accepts a single "<screenId>:<hex>" argument, same as the param value format
bool SplitScreenIdAndHex(const std::string& input, ScreenId& screenId, std::string& hex)
{
    const auto sepPos = input.find(SCREEN_ID_SEPARATOR);
    if (sepPos == std::string::npos || sepPos == 0 || sepPos + 1 >= input.size()) {
        return false;
    }
    const std::string idStr = input.substr(0, sepPos);
    if (idStr.find_first_not_of("0123456789") != std::string::npos) {
        return false;
    }
    if (!ParseScreenId(idStr.c_str(), screenId)) {
        return false;
    }
    hex = input.substr(sepPos + 1);
    return true;
}

void ListScreens()
{
    auto& interfaces = RSInterfaces::GetInstance();
    const std::vector<ScreenId> ids = interfaces.GetAllScreenIds();
    printf("Default screen id: %llu\n", static_cast<unsigned long long>(interfaces.GetDefaultScreenId()));
    printf("All screen ids (%zu):\n", ids.size());
    for (const auto id : ids) {
        printf("  %llu\n", static_cast<unsigned long long>(id));
    }
}

int32_t SetShader(ScreenId screenId, const std::vector<uint8_t>& param)
{
    printf("SetPostProcessingShader: screenId=%llu, paramSize=%zu\n",
        static_cast<unsigned long long>(screenId), param.size());
    const int32_t ret = RSInterfaces::GetInstance().SetPostProcessingShader(screenId, param);
    printf("SetPostProcessingShader ret=%d (%s)\n", ret, ret == DEMO_SUCCESS ? "success" : "failed");
    return ret == DEMO_SUCCESS ? DEMO_SUCCESS : DEMO_FAIL;
}
} // namespace

int main(int argc, char* argv[])
{
    if (argc < MIN_ARG_COUNT) {
        PrintUsage(argv[0]);
        return DEMO_FAIL;
    }
    if (strcmp(argv[1], "list") == 0) {
        ListScreens();
        return DEMO_SUCCESS;
    }

    ScreenId screenId = RSInterfaces::GetInstance().GetDefaultScreenId();
    std::string hexInput;
    if (argc == MIN_ARG_COUNT) {
        // "<screenId>:<hex>" form, matching the param set value format
        ScreenId parsedId = INVALID_SCREEN_ID;
        if (SplitScreenIdAndHex(argv[1], parsedId, hexInput)) {
            screenId = parsedId;
        } else {
            hexInput = argv[1];
        }
    } else if (argc == ARG_COUNT_WITH_SCREEN_ID) {
        if (!ParseScreenId(argv[1], screenId)) {
            printf("ERROR: invalid screen id: %s\n", argv[1]);
            PrintUsage(argv[0]);
            return DEMO_FAIL;
        }
        hexInput = argv[2];
    } else {
        PrintUsage(argv[0]);
        return DEMO_FAIL;
    }

    std::vector<uint8_t> param;
    if (!ParseHexParam(hexInput, param)) {
        return DEMO_FAIL;
    }
    return SetShader(screenId, param);
}
