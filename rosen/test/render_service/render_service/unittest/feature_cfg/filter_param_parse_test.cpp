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

#include <gtest/gtest.h>

#include "feature/filter_cache_manager/rs_filter_cache_memory_controller.h"
#include "filter_param.h"
#include "filter_param_parse.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class FilterParamParseTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void FilterParamParseTest::SetUpTestCase() {}
void FilterParamParseTest::TearDownTestCase() {}
void FilterParamParseTest::SetUp() {}
void FilterParamParseTest::TearDown()
{
    // XML parsing writes FilterParam and FilterCCMInit dispatches to the controller singleton,
    // both are process-global state and must be restored for the following test cases.
    FilterParam::SetFilterCacheSizeThresold(0);
    RSFilterCacheMemoryController::SetFilterCacheSizeThresholdByCCM(0);
    auto& controller = RSFilterCacheMemoryController::Instance();
    controller.cacheMem_ = 0;
    controller.cacheCount_ = 0;
    controller.SetScreenRectInfo(Drawing::RectI(0, 0, 0, 0));
}

namespace {
int32_t ParseParamNode(FilterParamParse& paramParse, const std::string& nodeType,
    const std::string& name, const std::string& value)
{
    FeatureParamMapType featureParam;
    xmlNode child = {};
    child.type = xmlElementType::XML_ELEMENT_NODE;
    child.name = reinterpret_cast<const xmlChar*>(nodeType.c_str());
    xmlSetProp(&child, (const xmlChar*)("name"), (const xmlChar*)(name.c_str()));
    xmlSetProp(&child, (const xmlChar*)("value"), (const xmlChar*)(value.c_str()));
    xmlNode parent = {};
    parent.xmlChildrenNode = &child;
    return paramParse.ParseFeatureParam(featureParam, parent);
}

int32_t ParseSingleParamNode(FilterParamParse& paramParse, const std::string& name, const std::string& value)
{
    return ParseParamNode(paramParse, "FeatureSingleParam", name, value);
}

int32_t ParseFilterCacheNode(FilterParamParse& paramParse, const std::string& value)
{
    return ParseSingleParamNode(paramParse, "FilterCacheSizeThreshold", value);
}
} // namespace

/**
 * @tc.name: ParseFilterCacheInternalTest001
 * @tc.desc: Verify ParseFilterCacheInternal covers the four FilterCacheSizeThreshold branches:
 *           matched name with number value, matched name with invalid value,
 *           unmatched name with number value and unmatched name with invalid value
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(FilterParamParseTest, ParseFilterCacheInternalTest001, TestSize.Level1)
{
    FilterParamParse paramParse;
    FeatureParamMapType featureParam;
    std::string nodeTypeName = "FeatureSingleParam";

    // Branch 1: name matched and value is a number, threshold is set
    xmlNode numberNode = {};
    numberNode.type = xmlElementType::XML_ELEMENT_NODE;
    numberNode.name = reinterpret_cast<const xmlChar*>(nodeTypeName.c_str());
    xmlSetProp(&numberNode, (const xmlChar*)("name"), (const xmlChar*)("FilterCacheSizeThreshold"));
    xmlSetProp(&numberNode, (const xmlChar*)("value"), (const xmlChar*)("12345"));

    // Branch 2: name matched but value is not a number, threshold keeps unchanged
    xmlNode invalidValueNode = {};
    invalidValueNode.type = xmlElementType::XML_ELEMENT_NODE;
    invalidValueNode.name = reinterpret_cast<const xmlChar*>(nodeTypeName.c_str());
    numberNode.next = &invalidValueNode;
    xmlSetProp(&invalidValueNode, (const xmlChar*)("name"), (const xmlChar*)("FilterCacheSizeThreshold"));
    xmlSetProp(&invalidValueNode, (const xmlChar*)("value"), (const xmlChar*)("abc"));

    // Branch 3: name unmatched and value is a number, threshold keeps unchanged
    xmlNode unknownNameNode = {};
    unknownNameNode.type = xmlElementType::XML_ELEMENT_NODE;
    unknownNameNode.name = reinterpret_cast<const xmlChar*>(nodeTypeName.c_str());
    invalidValueNode.next = &unknownNameNode;
    xmlSetProp(&unknownNameNode, (const xmlChar*)("name"), (const xmlChar*)("UnknownFeature"));
    xmlSetProp(&unknownNameNode, (const xmlChar*)("value"), (const xmlChar*)("54321"));

    // Branch 4: name unmatched and value is not a number, threshold keeps unchanged
    xmlNode unknownNameInvalidNode = {};
    unknownNameInvalidNode.type = xmlElementType::XML_ELEMENT_NODE;
    unknownNameInvalidNode.name = reinterpret_cast<const xmlChar*>(nodeTypeName.c_str());
    unknownNameNode.next = &unknownNameInvalidNode;
    xmlSetProp(&unknownNameInvalidNode, (const xmlChar*)("name"), (const xmlChar*)("UnknownFeature"));
    xmlSetProp(&unknownNameInvalidNode, (const xmlChar*)("value"), (const xmlChar*)("notanumber"));

    xmlNode node = {};
    node.xmlChildrenNode = &numberNode;
    auto res = paramParse.ParseFeatureParam(featureParam, node);
    EXPECT_EQ(res, ParseErrCode::PARSE_EXEC_SUCCESS);
    // Only branch 1 sets the threshold, the other three branches keep it unchanged
    EXPECT_EQ(FilterParam::GetFilterCacheSizeThresold(), 12345);
}

/**
 * @tc.name: ParseFilterCacheInternalTest002
 * @tc.desc: Verify boundary FilterCacheSizeThreshold values do not interrupt parsing: a lone '-'
 *           and a partially numeric value are rejected by IsNumber, while an out-of-int-range
 *           number passes IsNumber but fails the stream extraction, keeping the previous threshold
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(FilterParamParseTest, ParseFilterCacheInternalTest002, TestSize.Level1)
{
    FilterParamParse paramParse;
    FilterParam::SetFilterCacheSizeThresold(12345);

    // A lone '-' and a partially numeric value are rejected by IsNumber; an out-of-range number
    // passes IsNumber but fails istringstream extraction; parsing still succeeds and keeps the threshold.
    EXPECT_EQ(ParseFilterCacheNode(paramParse, "-"), ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(FilterParam::GetFilterCacheSizeThresold(), 12345);
    EXPECT_EQ(ParseFilterCacheNode(paramParse, "99999999999999"), ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(FilterParam::GetFilterCacheSizeThresold(), 12345);
    EXPECT_EQ(ParseFilterCacheNode(paramParse, "123abc"), ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(FilterParam::GetFilterCacheSizeThresold(), 12345);
}

/**
 * @tc.name: ParseSimplifiedMesaModeTest
 * @tc.desc: Verify SimplifiedMesaMode accepts in-range values and ignores malformed or out-of-range values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(FilterParamParseTest, ParseSimplifiedMesaModeTest, TestSize.Level1)
{
    FilterParamParse paramParse;
    EXPECT_EQ(ParseSingleParamNode(paramParse, "SimplifiedMesaMode", "2"), ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(FilterParam::GetSimplifiedMesaMode(), 2);

    EXPECT_EQ(ParseSingleParamNode(paramParse, "SimplifiedMesaMode", "99999999999999"),
        ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(FilterParam::GetSimplifiedMesaMode(), 2);

    EXPECT_EQ(ParseSingleParamNode(paramParse, "SimplifiedMesaMode", "abc"), ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(FilterParam::GetSimplifiedMesaMode(), 2);

    EXPECT_EQ(ParseSingleParamNode(paramParse, "SimplifiedMesaMode", "0"), ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(FilterParam::GetSimplifiedMesaMode(), 0);
}

/**
 * @tc.name: ParseFilterSwitchParamsTest
 * @tc.desc: Verify FilterCache switch params and unknown node type are handled
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(FilterParamParseTest, ParseFilterSwitchParamsTest, TestSize.Level1)
{
    FilterParamParse paramParse;
    EXPECT_EQ(ParseParamNode(paramParse, "FeatureSwitch", "FilterCacheEnabled", "false"),
        ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_FALSE(FilterParam::IsFilterCacheEnable());
    EXPECT_EQ(ParseParamNode(paramParse, "FeatureSwitch", "EffectMergeEnabled", "false"),
        ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_FALSE(FilterParam::IsEffectMergeEnable());
    EXPECT_EQ(ParseParamNode(paramParse, "FeatureSwitch", "BlurAdaptiveAdjust", "true"),
        ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_TRUE(FilterParam::IsBlurAdaptiveAdjust());
    EXPECT_EQ(ParseParamNode(paramParse, "FeatureSwitch", "MesablurAllEnabled", "true"),
        ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_TRUE(FilterParam::IsMesablurAllEnable());
    EXPECT_EQ(ParseParamNode(paramParse, "FeatureSwitch", "UnknownSwitch", "true"),
        ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(ParseParamNode(paramParse, "UnknownType", "FilterCacheEnabled", "true"),
        ParseErrCode::PARSE_EXEC_SUCCESS);

    EXPECT_EQ(ParseParamNode(paramParse, "FeatureSwitch", "FilterCacheEnabled", "true"),
        ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(ParseParamNode(paramParse, "FeatureSwitch", "EffectMergeEnabled", "true"),
        ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(ParseParamNode(paramParse, "FeatureSwitch", "BlurAdaptiveAdjust", "false"),
        ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(ParseParamNode(paramParse, "FeatureSwitch", "MesablurAllEnabled", "false"),
        ParseErrCode::PARSE_EXEC_SUCCESS);
}

/**
 * @tc.name: FilterCCMInitDispatchTest001
 * @tc.desc: Verify the parsed FilterCacheSizeThreshold is dispatched to the memory controller
 *           through FilterCCMInit and limits the accumulated cache area at and below threshold
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(FilterParamParseTest, FilterCCMInitDispatchTest001, TestSize.Level1)
{
    FilterParamParse paramParse;
    EXPECT_EQ(ParseFilterCacheNode(paramParse, "12345"), ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(FilterParam::GetFilterCacheSizeThresold(), 12345);

    auto& controller = RSFilterCacheMemoryController::Instance();
    // The screen based fallback (1920 * 1080 * 4.5) is far above 12345, so the exceed cases below
    // can only pass when the CCM dispatch actually took effect.
    controller.SetScreenRectInfo(Drawing::RectI(0, 0, 1920, 1080));
    controller.cacheMem_ = 0;
    controller.cacheCount_ = 0;
    controller.ReplaceFilterCacheMem(0, 12345);
    EXPECT_TRUE(controller.IsFilterCacheMemExceedThreshold());
    controller.ReplaceFilterCacheMem(12345, 1234);
    EXPECT_FALSE(controller.IsFilterCacheMemExceedThreshold());
}
} // namespace OHOS::Rosen
