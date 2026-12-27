/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "ui_effect/property/include/rs_ui_color_gradient_filter.h"

#include "platform/common/rs_log.h"

namespace OHOS {
namespace Rosen {

#undef LOG_TAG
#define LOG_TAG "RSNGColorGradientFilter"

void RSNGColorGradientFilter::SetColors(const std::vector<float>& colors)
{
    Setter<ColorGradientColorsTag>(colors);
}

void RSNGColorGradientFilter::SetPositions(const std::vector<float>& positions)
{
    Setter<ColorGradientPositionsTag>(positions);
}

void RSNGColorGradientFilter::SetStrengths(const std::vector<float>& strengths)
{
    Setter<ColorGradientStrengthsTag>(strengths);
}

} // namespace Rosen
} // namespace OHOS