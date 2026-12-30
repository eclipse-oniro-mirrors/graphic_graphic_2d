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

#include <gtest/gtest.h>
#include "gpu_cache_param_parse.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {

namespace {
int32_t ParseGpuCacheSingleParam(GpuCacheParamParse& paramParse, const std::string& name,
    const std::string& value)
{
    FeatureParamMapType paramMapType;
    xmlNode node = {};
    xmlNode child = {};
    child.type = xmlElementType::XML_ELEMENT_NODE;
    child.name = reinterpret_cast<const xmlChar*>("FeatureSingleParam");
    xmlSetProp(&child, (const xmlChar*)("name"), (const xmlChar*)(name.c_str()));
    xmlSetProp(&child, (const xmlChar*)("value"), (const xmlChar*)(value.c_str()));
    node.xmlChildrenNode = &child;
    return paramParse.ParseFeatureParam(paramMapType, node);
}
} // namespace

class GpuCacheParamParseTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void GpuCacheParamParseTest::SetUpTestCase() {}
void GpuCacheParamParseTest::TearDownTestCase() {}
void GpuCacheParamParseTest::SetUp() {}
void GpuCacheParamParseTest::TearDown() {}

/**
 * @tc.name: ParseFeatureParamTest
 * @tc.desc: Test ParseFeatureParam
 * @tc.type: FUNC
 * @tc.require: issue#IBZZ8D
 */
HWTEST_F(GpuCacheParamParseTest, ParseFeatureParamTest, TestSize.Level1)
{
    GpuCacheParamParse paramParse;
    FeatureParamMapType paramMapType;
    xmlNode node;
    auto res = paramParse.ParseFeatureParam(paramMapType, node);
    ASSERT_EQ(res, ParseErrCode::PARSE_GET_CHILD_FAIL);

    xmlNode childNode;
    childNode.type = xmlElementType::XML_ATTRIBUTE_NODE;
    node.xmlChildrenNode = &childNode;
    res = paramParse.ParseFeatureParam(paramMapType, node);
    ASSERT_EQ(res, ParseErrCode::PARSE_EXEC_SUCCESS);

    xmlNode nextNode;
    nextNode.type = xmlElementType::XML_ELEMENT_NODE;
    string name = "FeatureSwitch";
    nextNode.name = reinterpret_cast<const xmlChar*>(name.c_str());
    node.xmlChildrenNode->next = &nextNode;
    res = paramParse.ParseFeatureParam(paramMapType, node);
    ASSERT_EQ(res, ParseErrCode::PARSE_EXEC_SUCCESS);

    xmlSetProp(&nextNode, (const xmlChar*)("name"), (const xmlChar*)("GpuCacheConfigEnable"));
    xmlSetProp(&nextNode, (const xmlChar*)("value"), (const xmlChar*)("true"));
    res = paramParse.ParseFeatureParam(paramMapType, node);
    ASSERT_EQ(res, ParseErrCode::PARSE_EXEC_SUCCESS);

    name = "FeatureSingleParam";
    nextNode.name = reinterpret_cast<const xmlChar*>(name.c_str());
    node.xmlChildrenNode->next = &nextNode;
    res = paramParse.ParseFeatureParam(paramMapType, node);
    ASSERT_EQ(res, ParseErrCode::PARSE_EXEC_SUCCESS);

    xmlSetProp(&nextNode, (const xmlChar*)("name"), (const xmlChar*)("MaxGpuCacheSize"));
    xmlSetProp(&nextNode, (const xmlChar*)("value"), (const xmlChar*)("100"));
    res = paramParse.ParseFeatureParam(paramMapType, node);
    ASSERT_EQ(res, ParseErrCode::PARSE_EXEC_SUCCESS);

    name = "FeatureParam0";
    nextNode.name = reinterpret_cast<const xmlChar*>(name.c_str());
    node.xmlChildrenNode->next = &nextNode;
    res = paramParse.ParseFeatureParam(paramMapType, node);
    ASSERT_EQ(res, ParseErrCode::PARSE_EXEC_SUCCESS);
}

/**
 * @tc.name: ParseMaxGpuCacheSizeInvalidTest
 * @tc.desc: Verify MaxGpuCacheSize is updated for in-range numbers and keeps the previous value for
 *           malformed or out-of-int-range values
 * @tc.type: FUNC
 * @tc.require: issue#IBZZ8D
 */
HWTEST_F(GpuCacheParamParseTest, ParseMaxGpuCacheSizeInvalidTest, TestSize.Level1)
{
    GpuCacheParamParse paramParse;
    const int originalSize = GpuCacheParam::GetRSGpuCacheSize();
    GpuCacheParam::SetRSGpuCacheSize(100);

    EXPECT_EQ(ParseGpuCacheSingleParam(paramParse, "MaxGpuCacheSize", "200"), ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(GpuCacheParam::GetRSGpuCacheSize(), 200);
    EXPECT_EQ(ParseGpuCacheSingleParam(paramParse, "MaxGpuCacheSize", "2147483648"),
        ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(GpuCacheParam::GetRSGpuCacheSize(), 200);

    EXPECT_EQ(ParseGpuCacheSingleParam(paramParse, "MaxGpuCacheSize", "abc"), ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(GpuCacheParam::GetRSGpuCacheSize(), 200);

    EXPECT_EQ(ParseGpuCacheSingleParam(paramParse, "UnknownFeature", "300"), ParseErrCode::PARSE_EXEC_SUCCESS);
    EXPECT_EQ(GpuCacheParam::GetRSGpuCacheSize(), 200);

    GpuCacheParam::SetRSGpuCacheSize(originalSize);
}

}