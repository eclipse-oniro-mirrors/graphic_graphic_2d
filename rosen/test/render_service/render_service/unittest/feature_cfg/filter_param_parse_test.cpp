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
void FilterParamParseTest::TearDown() {}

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
} // namespace OHOS::Rosen
