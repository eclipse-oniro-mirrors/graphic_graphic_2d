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

#include "rs_multi_display_feature_param_parse.h"

#include <charconv>
#include <system_error>

#include "platform/common/rs_log.h"

namespace OHOS::Rosen {
namespace {
constexpr uint32_t XML_STRING_MAX_LENGTH = 20;
constexpr const char* ULLONG_MAX_STRING = "18446744073709551615";

template<typename T>
bool ParseUnsignedNumber(const std::string& str, T& value)
{
    auto [ptr, ec] = std::from_chars(str.data(), str.data() + str.size(), value);
    return ec == std::errc() && ptr == str.data() + str.size();
}
}

InterpolationFeature RSMultiDisplayFeatureParamParse::ParseInterpolationFeature(xmlNode &featureNode)
{
    RS_LOGI("RSMultiDisplayFeature %{public}s XML parse InterpolationFeature", __func__);
    xmlNodePtr featureNodePtr = &featureNode;
    InterpolationFeature featureConfig;
    // Parse Feature Switch
    auto name = ExtractPropertyValue("name", *featureNodePtr);
    auto value = ExtractPropertyValue("value", *featureNodePtr);
    if (name == "switch") {
        featureConfig.enabled = (value == "true") ? true : false;
    }
    // Parse Feature Params
    for (xmlNodePtr node = featureNodePtr->xmlChildrenNode; node; node = node->next) {
        if (node->type != XML_ELEMENT_NODE) {
            continue;
        }
        if (xmlStrcmp(node->name, reinterpret_cast<const xmlChar*>("params")) == 0) {
            auto displayId = ExtractPropertyValue("displayId", *node);
            auto realWidth = ExtractPropertyValue("realWidth", *node);
            auto realHeight = ExtractPropertyValue("realHeight", *node);
            auto paramA = ExtractPropertyValue("paramA", *node);
            auto paramN = ExtractPropertyValue("paramN", *node);
            InterpolationParams param;
            if (IsNumber(displayId) && IsNumber(realWidth) && IsNumber(realHeight) &&
                IsNumber(paramA) && IsNumber(paramN) &&
                ParseUnsignedNumber(displayId, param.displayId) &&
                ParseUnsignedNumber(realWidth, param.realWidth) &&
                ParseUnsignedNumber(realHeight, param.realHeight) &&
                ParseUnsignedNumber(paramA, param.paramA) &&
                ParseUnsignedNumber(paramN, param.paramN)) {
                featureConfig.params[param.displayId] = param;
            } else {
                RS_LOGW("RSMultiDisplayFeature %{public}s InterpolationFeature param is invalid.", __func__);
            }
        }
    }
    return featureConfig;
}

CrossDomainFeature RSMultiDisplayFeatureParamParse::ParseCrossDomainFeature(xmlNode &featureNode)
{
    RS_LOGI("RSMultiDisplayFeature %{public}s XML parse CrossDomainFeature", __func__);
    xmlNodePtr featureNodePtr = &featureNode;
    CrossDomainFeature featureConfig;
    // Parse Feature Switch
    auto name = ExtractPropertyValue("name", *featureNodePtr);
    auto value = ExtractPropertyValue("value", *featureNodePtr);
    if (name == "switch") {
        featureConfig.enabled = (value == "true") ? true : false;
    }
    // Parse Feature Params
    for (xmlNodePtr node = featureNodePtr->xmlChildrenNode; node; node = node->next) {
        if (node->type != XML_ELEMENT_NODE) {
            continue;
        }
        if (xmlStrcmp(node->name, reinterpret_cast<const xmlChar*>("params")) == 0) {
            auto displayId = ExtractPropertyValue("displayId", *node);
            ScreenId displayIdValue = 0;
            if (IsNumber(displayId) && ParseUnsignedNumber(displayId, displayIdValue)) {
                featureConfig.params.insert(displayIdValue);
            } else {
                RS_LOGW("RSMultiDisplayFeature %{public}s CrossDomainFeature param is invalid.", __func__);
            }
        }
    }
    return featureConfig;
}

std::string RSMultiDisplayFeatureParamParse::ExtractPropertyValue(const std::string &propName, xmlNode &node)
{
    RS_LOGD("RSMultiDisplayFeature extracting value : %{public}s", propName.c_str());
    std::string propValue = "";
    xmlChar *tempValue = nullptr;

    if (xmlHasProp(&node, reinterpret_cast<const xmlChar*>(propName.c_str()))) {
        tempValue = xmlGetProp(&node, reinterpret_cast<const xmlChar*>(propName.c_str()));
    }

    if (tempValue != nullptr) {
        RS_LOGD("RSMultiDisplayFeature not a empty tempValue");
        propValue = reinterpret_cast<const char*>(tempValue);
        xmlFree(tempValue);
        tempValue = nullptr;
    }

    return propValue;
}

bool RSMultiDisplayFeatureParamParse::IsNumber(const std::string& str)
{
    if (str.length() == 0 || str.length() > XML_STRING_MAX_LENGTH) {
        return false;
    }
    auto number = static_cast<uint32_t>(std::count_if(str.begin(), str.end(), [](unsigned char c) {
        return std::isdigit(c);
    }));
    if (number != str.length()) {
        return false;
    }
    if (str.length() == XML_STRING_MAX_LENGTH && str > ULLONG_MAX_STRING) {
        return false;
    }
    return true;
}
} // namespace OHOS::Rosen