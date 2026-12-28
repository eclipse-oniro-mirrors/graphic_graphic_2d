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
#include <test_header.h>
#include <memory>

#include "node_mem_release_param_parse.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS {
namespace Rosen {

class NodeMemReleaseParamParseTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void NodeMemReleaseParamParseTest::SetUpTestCase() {}
void NodeMemReleaseParamParseTest::TearDownTestCase() {}
void NodeMemReleaseParamParseTest::SetUp() {}
void NodeMemReleaseParamParseTest::TearDown() {}

/**
 * @tc.name: ParseFeatureParamTest
 * @tc.desc: Test ParseFeatureParam
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NodeMemReleaseParamParseTest, ParseFeatureParamTest, TestSize.Level1)
{
    FeatureParamMapType featureParam;
    xmlNode node;
    node.xmlChildrenNode = nullptr;
    NodeMemReleaseParamParse nodeMemReleaseParamParse;
    int32_t result = nodeMemReleaseParamParse.ParseFeatureParam(featureParam, node);
    ASSERT_EQ(result, PARSE_GET_CHILD_FAIL);

    xmlNode attributeNode;
    attributeNode.type = xmlElementType::XML_ATTRIBUTE_NODE;
    node.xmlChildrenNode = &attributeNode;
    result = nodeMemReleaseParamParse.ParseFeatureParam(featureParam, node);
    ASSERT_EQ(result, PARSE_EXEC_SUCCESS);

    xmlNode childNode;
    childNode.type = xmlElementType::XML_ELEMENT_NODE;
    std::string name = "FeatureSingleParam";
    childNode.name = reinterpret_cast<const xmlChar*>(name.c_str());
    node.xmlChildrenNode = &childNode;
    result = nodeMemReleaseParamParse.ParseFeatureParam(featureParam, node);
    ASSERT_EQ(result, PARSE_INTERNAL_FAIL);

    name = "FeatureSwitch";
    childNode.name = reinterpret_cast<const xmlChar*>(name.c_str());
    xmlSetProp(&childNode, (const xmlChar*)("name"), (const xmlChar*)("NodeOffTreeMemReleaseEnabled"));
    xmlSetProp(&childNode, (const xmlChar*)("value"), (const xmlChar*)("false"));
    result = nodeMemReleaseParamParse.ParseFeatureParam(featureParam, node);
    ASSERT_EQ(result, PARSE_EXEC_SUCCESS);

    xmlSetProp(&childNode, (const xmlChar*)("name"), (const xmlChar*)("CanvasDrawingNodeDMAMemEnabled"));
    xmlSetProp(&childNode, (const xmlChar*)("value"), (const xmlChar*)("false"));
    result = nodeMemReleaseParamParse.ParseFeatureParam(featureParam, node);
    ASSERT_EQ(result, PARSE_EXEC_SUCCESS);

    xmlSetProp(&childNode, (const xmlChar*)("name"), (const xmlChar*)("RsRenderNodeGCMemReleaseEnabled"));
    xmlSetProp(&childNode, (const xmlChar*)("value"), (const xmlChar*)("false"));
    result = nodeMemReleaseParamParse.ParseFeatureParam(featureParam, node);
    ASSERT_EQ(result, PARSE_EXEC_SUCCESS);

    xmlSetProp(&childNode, (const xmlChar*)("name"), (const xmlChar*)("Other"));
    xmlSetProp(&childNode, (const xmlChar*)("value"), (const xmlChar*)("false"));
    result = nodeMemReleaseParamParse.ParseFeatureParam(featureParam, node);
    ASSERT_EQ(result, PARSE_INTERNAL_FAIL);
}
namespace {
constexpr const char* MULTI_PARAM_NODE_NAME = "FeatureMultiParam";
constexpr const char* BLACKLIST_PARAM_NAME = "CanvasDrawingNodeBufferBlacklist";
constexpr const char* OTHER_MULTI_PARAM_NAME = "OtherMultiParam";
constexpr const char* CHILD_NODE_NAME = "item";
constexpr const char* NAME_PROP = "name";
constexpr const char* VALUE_PROP = "value";
constexpr const char* DISABLED_APP_NAME = "com.test.blacklisted.app";
constexpr const char* NON_NUMERIC_VALUE_APP_NAME = "com.test.non.numeric.value.app";
// Never added by any case, so "still enabled" checks do not depend on the case order.
constexpr const char* NOT_PARSED_APP_NAME = "com.test.not.parsed.app";
constexpr const char* DISABLED_VALUE = "1";
constexpr const char* NON_NUMERIC_VALUE = "abc";
constexpr const char* TEXT_NODE_CONTENT = "text";

using XmlNodePtr = std::unique_ptr<xmlNode, decltype(&xmlFreeNode)>;

const xmlChar* ToXmlChar(const char* str)
{
    return reinterpret_cast<const xmlChar*>(str);
}

XmlNodePtr CreateMultiParamNode(const char* paramName)
{
    XmlNodePtr node(xmlNewNode(nullptr, ToXmlChar(MULTI_PARAM_NODE_NAME)), xmlFreeNode);
    if (node != nullptr) {
        xmlSetProp(node.get(), ToXmlChar(NAME_PROP), ToXmlChar(paramName));
    }
    return node;
}

void AddChildWithProps(const XmlNodePtr& node, const char* childName, const char* childValue)
{
    xmlNodePtr child = xmlNewChild(node.get(), nullptr, ToXmlChar(CHILD_NODE_NAME), nullptr);
    if (child == nullptr) {
        return;
    }
    xmlSetProp(child, ToXmlChar(NAME_PROP), ToXmlChar(childName));
    xmlSetProp(child, ToXmlChar(VALUE_PROP), ToXmlChar(childValue));
}

// Parses one FeatureMultiParam node through the public entry, same as parsing the configuration file.
int32_t ParseAsFeatureParam(const XmlNodePtr& paramNode)
{
    xmlNode root = {};
    root.xmlChildrenNode = paramNode.get();
    FeatureParamMapType featureParam;
    NodeMemReleaseParamParse nodeMemReleaseParamParse;
    return nodeMemReleaseParamParse.ParseFeatureParam(featureParam, root);
}
} // namespace

/**
 * @tc.name: ParseCanvasDrawingNodeBufferBlacklistTest
 * @tc.desc: ParseFeatureParam parses CanvasDrawingNodeBufferBlacklist with mixed children, skipping text children
 *           and children whose value is not a number, and succeeds without adding to the blacklist when the
 *           FeatureMultiParam name is not CanvasDrawingNodeBufferBlacklist or the blacklist node has no children
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NodeMemReleaseParamParseTest, ParseCanvasDrawingNodeBufferBlacklistTest, TestSize.Level1)
{
    // Blacklist node with mixed children: text and non-numeric value children are skipped, valid one is added.
    XmlNodePtr paramNode = CreateMultiParamNode(BLACKLIST_PARAM_NAME);
    ASSERT_NE(paramNode, nullptr);
    ASSERT_NE(xmlAddChild(paramNode.get(), xmlNewText(ToXmlChar(TEXT_NODE_CONTENT))), nullptr);
    AddChildWithProps(paramNode, NON_NUMERIC_VALUE_APP_NAME, NON_NUMERIC_VALUE);
    AddChildWithProps(paramNode, DISABLED_APP_NAME, DISABLED_VALUE);
    EXPECT_EQ(ParseAsFeatureParam(paramNode), PARSE_EXEC_SUCCESS);
    // The child after the skipped ones is still reached, and only the valid child is added.
    EXPECT_FALSE(NodeMemReleaseParam::IsCanvasBufferEnabled(DISABLED_APP_NAME));
    EXPECT_TRUE(NodeMemReleaseParam::IsCanvasBufferEnabled(NON_NUMERIC_VALUE_APP_NAME));

    // Other multiparam name: its child entries are not parsed.
    XmlNodePtr otherNode = CreateMultiParamNode(OTHER_MULTI_PARAM_NAME);
    ASSERT_NE(otherNode, nullptr);
    AddChildWithProps(otherNode, NOT_PARSED_APP_NAME, DISABLED_VALUE);
    EXPECT_EQ(ParseAsFeatureParam(otherNode), PARSE_EXEC_SUCCESS);
    EXPECT_TRUE(NodeMemReleaseParam::IsCanvasBufferEnabled(NOT_PARSED_APP_NAME));

    // Blacklist without children.
    XmlNodePtr emptyNode = CreateMultiParamNode(BLACKLIST_PARAM_NAME);
    ASSERT_NE(emptyNode, nullptr);
    EXPECT_EQ(ParseAsFeatureParam(emptyNode), PARSE_EXEC_SUCCESS);
}

} // namespace Rosen
} // namespace OHOS