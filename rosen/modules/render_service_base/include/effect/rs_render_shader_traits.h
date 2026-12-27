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

#ifndef RENDER_SERVICE_BASE_EFFECT_RS_RENDER_SHADER_TRAITS_H
#define RENDER_SERVICE_BASE_EFFECT_RS_RENDER_SHADER_TRAITS_H

#include <memory>
#include "effect/rs_render_property_tag.h"

namespace OHOS {
namespace Rosen {

class RSNGRenderShaderBase;

template<RSNGEffectType Type>
class RSNGRenderShaderTraits {
public:
    static bool IsParamsValid(const std::shared_ptr<const RSNGRenderShaderBase>& shader) { return true; }
};

template<>
RSB_EXPORT bool RSNGRenderShaderTraits<RSNGEffectType::POINT_LIGHT>::IsParamsValid(
    const std::shared_ptr<const RSNGRenderShaderBase>& shader);
} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_EFFECT_RS_RENDER_SHADER_TRAITS_H
