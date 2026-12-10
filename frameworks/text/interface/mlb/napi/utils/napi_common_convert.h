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

#ifndef OHOS_NAPI_COMMON_CONVERT_H
#define OHOS_NAPI_COMMON_CONVERT_H

#include <cstdint>
#include <string>

namespace OHOS {
namespace Rosen {
// Converts a JS number to an enum value. Callers historically passed raw numbers and the value was
// cast unconditionally, so anything inside [minValue, maxValue] is taken as-is and anything outside
// is clamped instead of rejected: rejecting would break callers that relied on the old behaviour,
// while clamping keeps the stored enumerator inside the declared range.
template <typename EnumType>
bool ConvertEnumFromJsValueInRange(
    napi_env env, napi_value value, uint32_t minValue, uint32_t maxValue, EnumType& out)
{
    uint32_t raw = 0;
    if (value == nullptr || napi_get_value_uint32(env, value, &raw) != napi_ok) {
        TEXT_LOGW("Failed to read the enum value from JS");
        return false;
    }
    if (raw < minValue || raw > maxValue) {
        TEXT_LOGW("Enum value %{public}u out of range [%{public}u, %{public}u], clamped",
            raw, minValue, maxValue);
        raw = raw < minValue ? minValue : maxValue;
    }
    out = static_cast<EnumType>(raw);
    return true;
}

template <typename EnumType>
bool ConvertEnumFromJsValue(napi_env env, napi_value value, uint32_t maxValue, EnumType& out)
{
    return ConvertEnumFromJsValueInRange(env, value, 0, maxValue, out);
}

// Bounded variant: an out-of-range value keeps the previous enum value instead of storing an
// enumerator that does not exist.
template <typename EnumType>
void SetEnumValueInRangeFromJS(napi_env env, napi_value argValue, const std::string str, uint32_t maxValue,
    EnumType& typeValue)
{
    napi_value propertyValue = nullptr;
    if (!GetNamePropertyFromJS(env, argValue, str, propertyValue)) {
        TEXT_LOGW("Failed to read the enum property %{public}s", str.c_str());
        return;
    }

    if (!ConvertEnumFromJsValue(env, propertyValue, maxValue, typeValue)) {
        TEXT_LOGW("Invalid enum property %{public}s", str.c_str());
    }
}

template <typename Type>
void SetEnumValueFromJS(napi_env env, napi_value argValue, const std::string str, Type& typeValue)
{
    napi_value propertyValue = nullptr;
    if (!GetNamePropertyFromJS(env, argValue, str, propertyValue)) {
        TEXT_LOGW("Failed to read the enum property %{public}s", str.c_str());
        return;
    }

    if (!ConvertFromJsValue(env, propertyValue, typeValue)) {
        TEXT_LOGW("Failed to convert enum property %{public}s", str.c_str());
    }
}
} // namespace Rosen
} // namespace OHOS
#endif // OHOS_NAPI_COMMON_CONVERT_H
