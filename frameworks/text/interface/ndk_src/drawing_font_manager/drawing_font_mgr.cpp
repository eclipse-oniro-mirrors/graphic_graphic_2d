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

#include "drawing_typeface.h"
#include "drawing_font_mgr.h"
#include <mutex>
#include <unordered_map>
#include <securec.h>

#include "text/font_mgr.h"
#include "text/typeface.h"
#include "utils/object_mgr.h"
#include "utils/text_log.h"

using namespace OHOS;
using namespace Rosen;
using namespace Drawing;

static std::mutex g_fontMgrLockMutex;
static std::mutex g_fontStyleSetLockMutex;
static std::unordered_map<void*, std::shared_ptr<FontMgr>> g_fontMgrMap;
static std::unordered_map<void*, std::shared_ptr<FontStyleSet>> g_fontStyleSetMap;

static FontMgr* CastToFontMgr(OH_Drawing_FontMgr* drawingFontMgr)
{
    if (drawingFontMgr == nullptr) {
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(g_fontMgrLockMutex);
    FontMgr* fontMgr = reinterpret_cast<FontMgr*>(drawingFontMgr);
    auto it = g_fontMgrMap.find(fontMgr);
    if (it != g_fontMgrMap.end()) {
        return it->second.get();
    }
    return nullptr;
}

OH_Drawing_FontMgr* OH_Drawing_FontMgrCreate()
{
    std::shared_ptr<FontMgr> fontMgr = FontMgr::CreateDefaultFontMgr();
    std::lock_guard<std::mutex> lock(g_fontMgrLockMutex);
    g_fontMgrMap.insert({ fontMgr.get(), fontMgr });
    return (OH_Drawing_FontMgr*)fontMgr.get();
}

static std::shared_ptr<FontStyleSet> CastToFontStyleSet(OH_Drawing_FontStyleSet* drawingFontStyleSet)
{
    if (drawingFontStyleSet == nullptr) {
        TEXT_LOGE("Invalid font style set");
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(g_fontStyleSetLockMutex);
    auto it = g_fontStyleSetMap.find(drawingFontStyleSet);
    if (it != g_fontStyleSetMap.end()) {
        // Hand out a strong reference: it keeps the object alive for the whole call even if another
        // thread destroys the handle right after this lock is released.
        return it->second;
    }
    return nullptr;
}

void OH_Drawing_FontMgrDestroy(OH_Drawing_FontMgr* drawingFontMgr)
{
    if (drawingFontMgr == nullptr) {
        TEXT_LOGE("OH_Drawing_FontMgrDestroy failed: drawingFontMgr is nullptr");
        return;
    }
    std::lock_guard<std::mutex> lock(g_fontMgrLockMutex);
    g_fontMgrMap.erase(drawingFontMgr);
}

int OH_Drawing_FontMgrGetFamilyCount(OH_Drawing_FontMgr* drawingFontMgr)
{
    FontMgr* fontMgr = CastToFontMgr(drawingFontMgr);
    if (fontMgr == nullptr) {
        return 0;
    }
    return fontMgr->CountFamilies();
}

static bool CopyStrData(char** destination, const std::string& source)
{
    if (source.empty()) {
        return false;
    }
    size_t destinationSize = source.size() + 1;
    *destination = new (std::nothrow) char[destinationSize];
    if (*destination == nullptr) {
        return false;
    }
    auto retCopy = strcpy_s(*destination, destinationSize, source.c_str());
    if (retCopy != 0) {
        delete[] *destination;
        *destination = nullptr;
        return false;
    }
    return true;
}

char* OH_Drawing_FontMgrGetFamilyName(OH_Drawing_FontMgr* drawingFontMgr, int index)
{
    FontMgr* fontMgr = CastToFontMgr(drawingFontMgr);
    if (fontMgr == nullptr || index < 0) {
        TEXT_LOGE("OH_Drawing_FontMgrGetFamilyName failed: fontMgr is nullptr or index is invalid");
        return nullptr;
    }
    std::string strFamilyName = "";
    fontMgr->GetFamilyName(index, strFamilyName);
    char* familyName = nullptr;
    auto ret = CopyStrData(&familyName, strFamilyName);
    if (!ret) {
        TEXT_LOGE("OH_Drawing_FontMgrGetFamilyName failed: failed to get family name");
        return nullptr;
    }
    return familyName;
}

void OH_Drawing_FontMgrDestroyFamilyName(char* familyName)
{
    if (familyName == nullptr) {
        TEXT_LOGE("OH_Drawing_FontMgrDestroyFamilyName failed: familyName is nullptr");
        return;
    }
    delete[] familyName;
}

OH_Drawing_FontStyleSet* OH_Drawing_FontMgrCreateFontStyleSet(OH_Drawing_FontMgr* drawingFontMgr, int index)
{
    FontMgr* fontMgr = CastToFontMgr(drawingFontMgr);
    if (fontMgr == nullptr || index < 0) {
        TEXT_LOGE("OH_Drawing_FontMgrCreateFontStyleSet failed: fontMgr is nullptr or index is invalid");
        return nullptr;
    }
    // index comes from the caller; CreateStyleSet would be asked for a family that does not exist.
    if (index >= fontMgr->CountFamilies()) {
        TEXT_LOGE("Font family index %{public}d out of range", index);
        return nullptr;
    }
    FontStyleSet* fontStyleSet = fontMgr->CreateStyleSet(index);
    if (fontStyleSet == nullptr) {
        TEXT_LOGE("OH_Drawing_FontMgrCreateFontStyleSet failed: fontStyleSet is nullptr");
        return nullptr;
    }
    std::shared_ptr<FontStyleSet> sharedFontStyleSet(fontStyleSet);
    std::lock_guard<std::mutex> lock(g_fontStyleSetLockMutex);
    g_fontStyleSetMap.insert({ sharedFontStyleSet.get(), sharedFontStyleSet });
    return (OH_Drawing_FontStyleSet*)sharedFontStyleSet.get();
}

void OH_Drawing_FontMgrDestroyFontStyleSet(OH_Drawing_FontStyleSet* drawingFontStyleSet)
{
    if (drawingFontStyleSet == nullptr) {
        TEXT_LOGE("OH_Drawing_FontMgrDestroyFontStyleSet failed: drawingFontStyleSet is nullptr");
        return;
    }
    std::lock_guard<std::mutex> lock(g_fontStyleSetLockMutex);
    g_fontStyleSetMap.erase(drawingFontStyleSet);
}

OH_Drawing_FontStyleSet* OH_Drawing_FontMgrMatchFamily(OH_Drawing_FontMgr* drawingFontMgr, const char* familyName)
{
    if (familyName == nullptr) {
        TEXT_LOGE("OH_Drawing_FontMgrMatchFamily failed: familyName is nullptr");
        return nullptr;
    }
    FontMgr* fontMgr = CastToFontMgr(drawingFontMgr);
    if (fontMgr == nullptr) {
        TEXT_LOGE("OH_Drawing_FontMgrMatchFamily failed: fontMgr is nullptr");
        return nullptr;
    }
    FontStyleSet* fontStyleSet = fontMgr->MatchFamily(familyName);
    if (fontStyleSet == nullptr) {
        TEXT_LOGE("OH_Drawing_FontMgrMatchFamily failed: fontStyleSet is nullptr");
        return nullptr;
    }
    std::shared_ptr<FontStyleSet> sharedFontStyleSet(fontStyleSet);
    std::lock_guard<std::mutex> lock(g_fontStyleSetLockMutex);
    g_fontStyleSetMap.insert({ sharedFontStyleSet.get(), sharedFontStyleSet });
    return (OH_Drawing_FontStyleSet*)sharedFontStyleSet.get();
}

OH_Drawing_Typeface* OH_Drawing_FontMgrMatchFamilyStyle(
    OH_Drawing_FontMgr* drawingFontMgr, const char* familyName, OH_Drawing_FontStyleStruct fontStyle)
{
    FontMgr* fontMgr = CastToFontMgr(drawingFontMgr);
    if (fontMgr == nullptr) {
        TEXT_LOGE("OH_Drawing_FontMgrMatchFamilyStyle failed: fontMgr is nullptr");
        return nullptr;
    }
    Typeface* typeface = fontMgr->MatchFamilyStyle(
        familyName, FontStyle(fontStyle.weight, fontStyle.width, static_cast<FontStyle::Slant>(fontStyle.slant)));
    if (typeface == nullptr) {
        TEXT_LOGE("OH_Drawing_FontMgrMatchFamilyStyle failed: typeface is nullptr");
        return nullptr;
    }
    std::shared_ptr<Typeface> sharedTypeface(typeface);
    OH_Drawing_Typeface* drawingTypeface = reinterpret_cast<OH_Drawing_Typeface*>(sharedTypeface.get());
    TypefaceMgr::GetInstance().Insert(drawingTypeface, sharedTypeface);
    return drawingTypeface;
}

OH_Drawing_Typeface* OH_Drawing_FontMgrMatchFamilyStyleCharacter(OH_Drawing_FontMgr* drawingFontMgr,
    const char* familyName, OH_Drawing_FontStyleStruct fontStyle, const char* bcp47[], int bcp47Count,
    int32_t character)
{
    FontMgr* fontMgr = CastToFontMgr(drawingFontMgr);
    if (fontMgr == nullptr) {
        TEXT_LOGE("OH_Drawing_FontMgrMatchFamilyStyleCharacter failed: fontMgr is nullptr");
        return nullptr;
    }
    Typeface* typeface = fontMgr->MatchFamilyStyleCharacter(familyName,
        FontStyle(fontStyle.weight, fontStyle.width, static_cast<FontStyle::Slant>(fontStyle.slant)), bcp47, bcp47Count,
        character);
    if (typeface == nullptr) {
        TEXT_LOGE("OH_Drawing_FontMgrMatchFamilyStyleCharacter failed: typeface is nullptr");
        return nullptr;
    }
    std::shared_ptr<Typeface> sharedTypeface(typeface);
    OH_Drawing_Typeface* drawingTypeface = reinterpret_cast<OH_Drawing_Typeface*>(sharedTypeface.get());
    TypefaceMgr::GetInstance().Insert(drawingTypeface, sharedTypeface);
    return drawingTypeface;
}

OH_Drawing_Typeface* OH_Drawing_FontStyleSetCreateTypeface(OH_Drawing_FontStyleSet* fontStyleSet, int index)
{
    if (fontStyleSet == nullptr || index < 0) {
        TEXT_LOGE("OH_Drawing_FontStyleSetCreateTypeface failed: fontStyleSet is nullptr or index is invalid");
        return nullptr;
    }
    std::shared_ptr<FontStyleSet> converFontStyleSet = CastToFontStyleSet(fontStyleSet);
    if (converFontStyleSet == nullptr) {
        TEXT_LOGE("OH_Drawing_FontStyleSetCreateTypeface failed: fontStyleSet is nullptr");
        return nullptr;
    }
    auto drawingTypeface = converFontStyleSet->CreateTypeface(index);
    if (!drawingTypeface) {
        TEXT_LOGE("OH_Drawing_FontStyleSetCreateTypeface failed: typeface is nullptr");
        return nullptr;
    }
    std::shared_ptr<Typeface> typeface(drawingTypeface);
    TypefaceMgr::GetInstance().Insert(drawingTypeface, typeface);
    return reinterpret_cast<OH_Drawing_Typeface*>(drawingTypeface);
}

OH_Drawing_FontStyleStruct OH_Drawing_FontStyleSetGetStyle(
    OH_Drawing_FontStyleSet* fontStyleSet, int32_t index, char** styleName)
{
    OH_Drawing_FontStyleStruct fontStyleStruct;
    fontStyleStruct.weight = FONT_WEIGHT_400;
    fontStyleStruct.width = FONT_WIDTH_NORMAL;
    fontStyleStruct.slant = FONT_STYLE_NORMAL;
    // The out parameter must be cleared on every failure path, including the argument check below.
    if (styleName != nullptr) {
        *styleName = nullptr;
    }
    if (styleName == nullptr || fontStyleSet == nullptr || index < 0) {
        return fontStyleStruct;
    }
    std::shared_ptr<FontStyleSet> converFontStyleSet = CastToFontStyleSet(fontStyleSet);
    if (converFontStyleSet == nullptr) {
        return fontStyleStruct;
    }
    FontStyle tempFontStyle;
    std::string tempStringPtr;
    converFontStyleSet->GetStyle(index, &tempFontStyle, &tempStringPtr);
    size_t len = tempStringPtr.length() + 1;
    char* allocatedMemoryForStyleName = (char*)(malloc(len * sizeof(char)));
    if (allocatedMemoryForStyleName != nullptr) {
        auto retCopy = strcpy_s(allocatedMemoryForStyleName, len, tempStringPtr.c_str());
        if (retCopy != 0) {
            free(allocatedMemoryForStyleName);
            allocatedMemoryForStyleName = nullptr;
            *styleName = nullptr;
            return fontStyleStruct;
        }
    } else {
        *styleName = nullptr;
        return fontStyleStruct;
    }
    *styleName = allocatedMemoryForStyleName;
    fontStyleStruct.weight = static_cast<OH_Drawing_FontWeight>(tempFontStyle.GetWeight());
    fontStyleStruct.width = static_cast<OH_Drawing_FontWidth>(tempFontStyle.GetWidth());
    fontStyleStruct.slant = static_cast<OH_Drawing_FontStyle>(tempFontStyle.GetSlant());
    return fontStyleStruct;
}

void OH_Drawing_FontStyleSetFreeStyleName(char** styleName)
{
    if (styleName == nullptr) {
        TEXT_LOGE("OH_Drawing_FontStyleSetFreeStyleName failed: styleName is nullptr");
        return;
    }
    if (*styleName != nullptr) {
        free(*styleName);
        *styleName = nullptr;
    }
    return;
}

OH_Drawing_Typeface* OH_Drawing_FontStyleSetMatchStyle(
    OH_Drawing_FontStyleSet* fontStyleSet, OH_Drawing_FontStyleStruct fontStyleStruct)
{
    // Validate the handle against the registry instead of trusting the raw pointer, otherwise a
    // caller-controlled value (or an already destroyed set) is dereferenced as a FontStyleSet.
    std::shared_ptr<FontStyleSet> converFontStyleSet = CastToFontStyleSet(fontStyleSet);
    if (converFontStyleSet == nullptr) {
        TEXT_LOGE("OH_Drawing_FontStyleSetMatchStyle failed: fontStyleSet is nullptr");
        return nullptr;
    }
    auto drawingTypeface = converFontStyleSet->MatchStyle(
        FontStyle(fontStyleStruct.weight, fontStyleStruct.width, static_cast<FontStyle::Slant>(fontStyleStruct.slant)));
    if (!drawingTypeface) {
        TEXT_LOGE("OH_Drawing_FontStyleSetMatchStyle failed: typeface is nullptr");
        return nullptr;
    }
    std::shared_ptr<Typeface> typeface(drawingTypeface);
    TypefaceMgr::GetInstance().Insert(drawingTypeface, typeface);
    return reinterpret_cast<OH_Drawing_Typeface*>(drawingTypeface);
}

int OH_Drawing_FontStyleSetCount(OH_Drawing_FontStyleSet* fontStyleSet)
{
    std::shared_ptr<FontStyleSet> converFontStyleSet = CastToFontStyleSet(fontStyleSet);
    if (converFontStyleSet == nullptr) {
        return 0;
    }
    return converFontStyleSet->Count();
}
