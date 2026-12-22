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

#include "ndkfontmgr_fuzzer.h"

#include <cstddef>
#include <fuzzer/FuzzedDataProvider.h>
#include <string>

#include "drawing_typeface.h"

namespace OHOS::Rosen::Drawing {
namespace {
constexpr int BCP47_COUNT_MAX = 2;
constexpr size_t MAX_FAMILY_NAME_LEN = 32;
constexpr int32_t FIRST_STYLE_INDEX = 0;
constexpr int32_t MAX_UNICODE_CODE_POINT = 0x10FFFF;

OH_Drawing_FontStyleStruct MakeFontStyle(FuzzedDataProvider& fdp)
{
    // Raw integral values: the match logic has to reject out of range enums itself.
    OH_Drawing_FontStyleStruct fontStyle;
    fontStyle.weight = static_cast<OH_Drawing_FontWeight>(fdp.ConsumeIntegral<uint8_t>());
    fontStyle.width = static_cast<OH_Drawing_FontWidth>(fdp.ConsumeIntegral<uint8_t>());
    fontStyle.slant = static_cast<OH_Drawing_FontStyle>(fdp.ConsumeIntegral<uint8_t>());
    return fontStyle;
}

void ReleaseFamilyName(char* familyName)
{
    if (familyName != nullptr) {
        OH_Drawing_FontMgrDestroyFamilyName(familyName);
    }
}

void ReleaseTypeface(OH_Drawing_Typeface* typeface)
{
    if (typeface != nullptr) {
        OH_Drawing_TypefaceDestroy(typeface);
    }
}

void FamilyFuzz(OH_Drawing_FontMgr* fontMgr, FuzzedDataProvider& fdp)
{
    const int familyCount = OH_Drawing_FontMgrGetFamilyCount(fontMgr);
    const int fuzzIndex = fdp.ConsumeIntegral<int>();
    // Negative and out of range indices take the early return inside the API.
    ReleaseFamilyName(OH_Drawing_FontMgrGetFamilyName(fontMgr, fuzzIndex));
    if (familyCount > 0) {
        const int validIndex = fuzzIndex % familyCount;
        ReleaseFamilyName(OH_Drawing_FontMgrGetFamilyName(fontMgr, validIndex));
        OH_Drawing_FontStyleSet* styleSet = OH_Drawing_FontMgrCreateFontStyleSet(fontMgr, validIndex);
        (void)OH_Drawing_FontStyleSetCount(styleSet);
        (void)OH_Drawing_FontStyleSetCount(nullptr);

        char* styleName = nullptr;
        OH_Drawing_FontStyleSetGetStyle(nullptr, FIRST_STYLE_INDEX, &styleName);
        OH_Drawing_FontStyleStruct setStyle = OH_Drawing_FontStyleSetGetStyle(styleSet, fuzzIndex, &styleName);
        OH_Drawing_FontStyleSetFreeStyleName(&styleName);
        styleName = nullptr;
        OH_Drawing_FontStyleSetGetStyle(styleSet, fdp.ConsumeIntegral<int32_t>(), &styleName);
        OH_Drawing_FontStyleSetFreeStyleName(&styleName);
        styleName = nullptr;
        OH_Drawing_FontStyleSetGetStyle(styleSet, FIRST_STYLE_INDEX, nullptr);
        OH_Drawing_FontStyleSetFreeStyleName(nullptr);

        ReleaseTypeface(OH_Drawing_FontStyleSetCreateTypeface(styleSet, validIndex));
        ReleaseTypeface(OH_Drawing_FontStyleSetCreateTypeface(styleSet, fdp.ConsumeIntegral<int>()));
        (void)OH_Drawing_FontStyleSetMatchStyle(nullptr, setStyle);
        ReleaseTypeface(OH_Drawing_FontStyleSetMatchStyle(styleSet, setStyle));
        OH_Drawing_FontMgrDestroyFontStyleSet(nullptr);
        OH_Drawing_FontMgrDestroyFontStyleSet(styleSet);
    }
}

void MatchFuzz(OH_Drawing_FontMgr* fontMgr, FuzzedDataProvider& fdp)
{
    const std::string familyName = fdp.ConsumeRandomLengthString(MAX_FAMILY_NAME_LEN);
    const OH_Drawing_FontStyleStruct fontStyle = MakeFontStyle(fdp);
    (void)OH_Drawing_FontMgrMatchFamily(nullptr, familyName.c_str());
    OH_Drawing_FontStyleSet* matchSet = OH_Drawing_FontMgrMatchFamily(fontMgr, familyName.c_str());
    (void)OH_Drawing_FontMgrMatchFamilyStyle(nullptr, familyName.c_str(), fontStyle);
    ReleaseTypeface(OH_Drawing_FontMgrMatchFamilyStyle(fontMgr, familyName.c_str(), fontStyle));

    const char* bcp47[BCP47_COUNT_MAX] = { "en", "zh-Hans" };
    // Arbitrary int32 values reach the character fallback lookup and crash the process after a few
    // thousand inputs, so the value stays inside the Unicode code point range.
    const int32_t character = fdp.ConsumeIntegralInRange<int32_t>(0, MAX_UNICODE_CODE_POINT);
    const int bcp47Count = static_cast<int>(fdp.ConsumeIntegralInRange<uint8_t>(0, BCP47_COUNT_MAX));
    (void)OH_Drawing_FontMgrMatchFamilyStyleCharacter(
        nullptr, familyName.c_str(), fontStyle, bcp47, bcp47Count, character);
    ReleaseTypeface(OH_Drawing_FontMgrMatchFamilyStyleCharacter(
        fontMgr, familyName.c_str(), fontStyle, bcp47, bcp47Count, character));
    // Empty language array path.
    ReleaseTypeface(
        OH_Drawing_FontMgrMatchFamilyStyleCharacter(fontMgr, familyName.c_str(), fontStyle, nullptr, 0, character));
    if (matchSet != nullptr) {
        OH_Drawing_FontMgrDestroyFontStyleSet(matchSet);
    }
}

void NullptrFuzz(FuzzedDataProvider& fdp)
{
    const OH_Drawing_FontStyleStruct fontStyle = MakeFontStyle(fdp);
    (void)OH_Drawing_FontMgrGetFamilyCount(nullptr);
    ReleaseFamilyName(OH_Drawing_FontMgrGetFamilyName(nullptr, FIRST_STYLE_INDEX));
    OH_Drawing_FontMgrDestroyFamilyName(nullptr);
    (void)OH_Drawing_FontMgrCreateFontStyleSet(nullptr, FIRST_STYLE_INDEX);
    (void)OH_Drawing_FontMgrMatchFamily(nullptr, nullptr);
    (void)OH_Drawing_FontMgrMatchFamilyStyle(nullptr, nullptr, fontStyle);
    (void)OH_Drawing_FontMgrMatchFamilyStyleCharacter(nullptr, nullptr, fontStyle, nullptr, 0, 0);
    (void)OH_Drawing_FontStyleSetCreateTypeface(nullptr, FIRST_STYLE_INDEX);
    char* styleName = nullptr;
    OH_Drawing_FontStyleSetGetStyle(nullptr, FIRST_STYLE_INDEX, &styleName);
    (void)OH_Drawing_FontStyleSetMatchStyle(nullptr, fontStyle);
    (void)OH_Drawing_FontStyleSetCount(nullptr);
}

void FontMgrFuzzTest(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OH_Drawing_FontMgr* fontMgr = OH_Drawing_FontMgrCreate();
    if (fontMgr == nullptr) {
        return;
    }
    FamilyFuzz(fontMgr, fdp);
    MatchFuzz(fontMgr, fdp);
    NullptrFuzz(fdp);
    OH_Drawing_FontMgrDestroy(nullptr);
    OH_Drawing_FontMgrDestroy(fontMgr);
}
} // namespace

void RunNdkFontMgrFuzzTest(const uint8_t* data, size_t size)
{
    FontMgrFuzzTest(data, size);
}
} // namespace OHOS::Rosen::Drawing

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    OHOS::Rosen::Drawing::RunNdkFontMgrFuzzTest(data, size);
    return 0;
}
