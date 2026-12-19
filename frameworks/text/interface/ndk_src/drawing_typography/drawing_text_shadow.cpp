/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "drawing_text_typography.h"

#include <cstddef>
#include <new>
#include <vector>

#include "rosen_text/text_style.h"
#include "utils/text_log.h"

using namespace OHOS::Rosen;

OH_Drawing_TextShadow* OH_Drawing_CreateTextShadow(void)
{
    return reinterpret_cast<OH_Drawing_TextShadow*>(new (std::nothrow) TextShadow);
}

void OH_Drawing_DestroyTextShadow(OH_Drawing_TextShadow* shadow)
{
    if (shadow == nullptr) {
        TEXT_LOGE("OH_Drawing_DestroyTextShadow failed: shadow is nullptr");
        return;
    }
    delete reinterpret_cast<TextShadow*>(shadow);
}

int OH_Drawing_TextStyleGetShadowCount(OH_Drawing_TextStyle* style)
{
    if (style == nullptr) {
        return 0;
    }
    return reinterpret_cast<TextStyle*>(style)->shadows.size();
}

OH_Drawing_TextShadow* OH_Drawing_TextStyleGetShadows(OH_Drawing_TextStyle* style)
{
    if (style == nullptr) {
        return nullptr;
    }
    auto* shadows = new (std::nothrow) std::vector<TextShadow>;
    if (shadows == nullptr) {
        TEXT_LOGE("Null text shadow vector");
        return nullptr;
    }
    *shadows = reinterpret_cast<TextStyle*>(style)->shadows;
    return reinterpret_cast<OH_Drawing_TextShadow*>(shadows);
}

void OH_Drawing_SetTextShadow(
    OH_Drawing_TextShadow* shadow, uint32_t color, OH_Drawing_Point* offset, double blurRadius)
{
    if (!shadow || !offset) {
        TEXT_LOGE("OH_Drawing_SetTextShadow failed: shadow or offset is nullptr");
        return;
    }
    auto* tailoredShadow = reinterpret_cast<TextShadow*>(shadow);
    tailoredShadow->blurRadius = blurRadius;
    tailoredShadow->color = Drawing::Color(color);
    tailoredShadow->offset = *reinterpret_cast<Drawing::Point*>(offset);
}

void OH_Drawing_TextStyleAddShadow(OH_Drawing_TextStyle* style, OH_Drawing_TextShadow* shadow)
{
    if (shadow == nullptr || style == nullptr) {
        TEXT_LOGE("OH_Drawing_TextStyleAddShadow failed: shadow or style is nullptr");
        return;
    }
    reinterpret_cast<TextStyle*>(style)->shadows.emplace_back(*reinterpret_cast<TextShadow*>(shadow));
}

void OH_Drawing_TextStyleClearShadows(OH_Drawing_TextStyle* style)
{
    if (style != nullptr) {
        reinterpret_cast<TextStyle*>(style)->shadows.clear();
    }
}

OH_Drawing_TextShadow* OH_Drawing_TextStyleGetShadowWithIndex(OH_Drawing_TextStyle* style, int index)
{
    if (style == nullptr || index < 0) {
        return nullptr;
    }
    auto* shadows = &reinterpret_cast<TextStyle*>(style)->shadows;
    if (static_cast<size_t>(index) >= shadows->size()) {
        return nullptr;
    }
    return reinterpret_cast<OH_Drawing_TextShadow*>(&shadows->at(index));
}

void OH_Drawing_DestroyTextShadows(OH_Drawing_TextShadow* shadow)
{
    if (shadow == nullptr) {
        return;
    }
    delete reinterpret_cast<std::vector<TextShadow>*>(shadow);
}
