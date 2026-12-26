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

#include "mem_param_parse.h"

#include <charconv>
#include <system_error>

namespace OHOS::Rosen {
namespace {
bool ParseInt(const std::string& str, int& value)
{
    auto [ptr, ec] = std::from_chars(str.data(), str.data() + str.size(), value);
    return ec == std::errc() && ptr == str.data() + str.size();
}
}

int32_t MEMParamParse::ParseFeatureParam(FeatureParamMapType &featureMap, xmlNode &node)
{
    RS_LOGI("MEMParamParse start");
    xmlNode *currNode = &node;
    if (currNode == nullptr || currNode->xmlChildrenNode == nullptr) {
        RS_LOGD("MEMParamParse stop parsing, no nodes");
        return PARSE_GET_CHILD_FAIL;
    }

    currNode = currNode->xmlChildrenNode;
    for (; currNode; currNode = currNode->next) {
        if (currNode->type != XML_ELEMENT_NODE) {
            continue;
        }

        if (ParseMemInternal(featureMap, *currNode) != PARSE_EXEC_SUCCESS) {
            RS_LOGD("MEMParamParse stop parsing, parse internal fail");
            return PARSE_INTERNAL_FAIL;
        }
    }

    return PARSE_EXEC_SUCCESS;
}

int32_t MEMParamParse::ParseMemInternal(FeatureParamMapType &featureMap, xmlNode &node)
{
    xmlNode *currNode = &node;

    auto iter = featureMap.find(FEATURE_CONFIGS[MEM]);
    if (iter != featureMap.end()) {
        memParam_ = std::static_pointer_cast<MEMParam>(iter->second);
    } else {
        RS_LOGD("MEMParamParse stop parsing, no initializing param map");
        return PARSE_NO_PARAM;
    }

    // Start Parse Feature Params
    int xmlParamType = GetXmlNodeAsInt(*currNode);
    auto name = ExtractPropertyValue("name", *currNode);
    auto val = ExtractPropertyValue("value", *currNode);
    if (xmlParamType == PARSE_XML_FEATURE_SINGLEPARAM) {
        if (name == "RsWatchPoint") {
            memParam_->SetRSWatchPoint(val);
            RS_LOGI("MEMParamParse parse RSWatchPoint %{public}s", memParam_->GetRSWatchPoint().c_str());
        } else if (name == "RSCacheLimitsResourceSize" && IsNumber(val)) {
            int num = 0;
            if (ParseInt(val, num)) {
                memParam_->SetRSCacheLimitsResourceSize(num);
                RS_LOGI("RSCacheLimitsResourceSize %{public}d", memParam_->GetRSCacheLimitsResourceSize());
            }
        } else if (name == "MaxUniRenderSize" && IsNumber(val)) {
            int num = 0;
            if (ParseInt(val, num)) {
                ShaderCache::Instance().SetMaxUniRenderSize(num);
                RS_LOGI("MaxUniRenderSize %{public}d", ShaderCache::Instance().GetMaxUniRenderSize());
            }
        } else if (name == "KernelReportAvailableMemLimit" && IsNumber(val)) {
            int num = 0;
            if (ParseInt(val, num)) {
                MEMParam::SetKernelReportAvailableMemLimit(num);
                RS_LOGI("KernelReportAvailableMemLimit %{public}d", MEMParam::GetKernelReportAvailableMemLimit());
            }
        } else if (name == "KernelReportMemInterval" && IsNumber(val)) {
            int num = 0;
            if (ParseInt(val, num)) {
                MEMParam::SetKernelReportMemInterval(num);
                RS_LOGI("KernelReportMemInterval %{public}d", MEMParam::GetKernelReportMemInterval());
            }
        }
    } else if (xmlParamType == PARSE_XML_FEATURE_SWITCH) {
        bool isEnabled = ParseFeatureSwitch(val);
        if (name == "ReclaimEnabled") {
            memParam_->SetReclaimEnabled(isEnabled);
            RS_LOGI("MEMParamParse parse ReclaimEnabled %{public}d", memParam_->IsReclaimEnabled());
        } else if (name == "KillScbEnabled") {
            MEMParam::SetKillScbEnabled(isEnabled);
            RS_LOGI("MEMParamParse parse KillScbEnabled %{public}d", MEMParam::IsKillScbEnabled());
        } else if (name == "KernelReportEnabled") {
            MEMParam::SetKernelReportEnabled(isEnabled);
            RS_LOGI("MEMParamParse parse KernelReportEnabled %{public}d", MEMParam::IsKernelReportEnabled());
        }
    }

    return PARSE_EXEC_SUCCESS;
}
} // namespace OHOS::Rosen