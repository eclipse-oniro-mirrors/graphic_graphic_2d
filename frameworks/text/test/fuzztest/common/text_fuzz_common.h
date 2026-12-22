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

// Shared input helpers for the text engine fuzz targets.
// They only turn fuzz bytes into values with a known semantic; no business logic belongs here.

#ifndef TEXT_FUZZTEST_COMMON_TEXT_FUZZ_COMMON_H
#define TEXT_FUZZTEST_COMMON_TEXT_FUZZ_COMMON_H

#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>
#include <string>

namespace OHOS::Rosen::TextFuzz {

constexpr size_t DEFAULT_TEXT_CAP = 64;
constexpr size_t DEFAULT_U16_CAP = 32;
constexpr uint8_t ALPHABET_SIZE = 26;

// Returns a value in [0, range). Use it for enum-like parameters whose valid domain is small,
// instead of feeding a fully random 32-bit value (most of them fall into the default branch).
inline uint32_t Pick(FuzzedDataProvider& fdp, uint32_t range)
{
    if (range == 0) {
        return 0;
    }
    return fdp.ConsumeIntegral<uint32_t>() % range;
}

// Returns printable ASCII text, so the string is always valid UTF-8 and can reach layout code.
// Random bytes fed to the UTF-8 entry directly are usually rejected and the paragraph stays empty.
inline std::string MakeAsciiText(FuzzedDataProvider& fdp, size_t cap = DEFAULT_TEXT_CAP)
{
    std::string text = fdp.ConsumeBytesAsString(cap);
    for (char& c : text) {
        c = static_cast<char>('a' + static_cast<uint8_t>(c) % ALPHABET_SIZE);
    }
    if (text.empty()) {
        text = "fuzz";
    }
    return text;
}

// Returns UTF-16 text: every two fuzz bytes become one code unit.
// Use it with the C++ Typography::AppendText(std::u16string) path, or
// with the C API OH_Drawing_TypographyHandlerAddEncodedText(...,
// TEXT_ENCODING_UTF16).
inline std::u16string MakeU16Text(FuzzedDataProvider& fdp, size_t cap = DEFAULT_U16_CAP)
{
    std::u16string text;
    for (size_t i = 0; i < cap && fdp.remaining_bytes() >= sizeof(char16_t); ++i) {
        text.push_back(static_cast<char16_t>(fdp.ConsumeIntegral<uint16_t>()));
    }
    if (text.empty()) {
        text = u"fuzz";
    }
    return text;
}

} // namespace OHOS::Rosen::TextFuzz

#endif // TEXT_FUZZTEST_COMMON_TEXT_FUZZ_COMMON_H
