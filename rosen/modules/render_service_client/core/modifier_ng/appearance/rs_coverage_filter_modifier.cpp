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

#include "modifier_ng/appearance/rs_coverage_filter_modifier.h"

namespace OHOS::Rosen::ModifierNG {
void RSCoverageFilterModifier::SetCoverageNGFilter(std::shared_ptr<RSNGFilterBase> filter)
{
    Setter<RSProperty>(RSPropertyType::COVERAGE_NG_FILTER, filter);
}

std::shared_ptr<RSNGFilterBase> RSCoverageFilterModifier::GetCoverageNGFilter() const
{
    return Getter<std::shared_ptr<RSNGFilterBase>>(RSPropertyType::COVERAGE_NG_FILTER, nullptr);
}
} // namespace OHOS::Rosen::ModifierNG
