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

#include <cstdint>
#include <gtest/gtest.h>
#include <string>
#include <test_header.h>

#include "xml_parser_base.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
class XmlParserBaseTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

    std::string graphicConfigPath = "etc/graphic/graphic_config.xml";
    std::string invalidConfig = "/sys_prod/etc/graphic/invalid_config.xml";
};

void XmlParserBaseTest::SetUpTestCase() {}
void XmlParserBaseTest::TearDownTestCase() {}
void XmlParserBaseTest::SetUp() {}
void XmlParserBaseTest::TearDown() {}

/**
 * @tc.name: LoadGraphicConfiguration
 * @tc.desc: Verify the result of LoadGraphicConfiguration function
 * @tc.type: FUNC
 * @tc.require: #IBIE4T
 */
HWTEST_F(XmlParserBaseTest, LoadGraphicConfiguration, Function | SmallTest | Level1)
{
    std::unique_ptr<XMLParserBase> parser = std::make_unique<XMLParserBase>();

    PART("CaseDescription") {
        STEP("1. get an graphic xml parser") {
            STEP_ASSERT_NE(parser, nullptr);
        }
        STEP("2. check the result of configuration") {
            int32_t load = parser->LoadGraphicConfiguration(invalidConfig);
            STEP_ASSERT_EQ(load, static_cast<int32_t>(PARSE_SYS_FILE_LOAD_FAIL));
            STEP_ASSERT_EQ(parser->xmlSysDocument_, nullptr);
            STEP_ASSERT_EQ(parser->xmlProdDocument_, nullptr);
            STEP_ASSERT_EQ(parser->ParseSysDoc(), static_cast<int32_t>(PARSE_SYS_FILE_LOAD_FAIL));
            load = parser->LoadGraphicConfiguration(graphicConfigPath);
            STEP_ASSERT_GE(load, 0);
        }
    }
}

/**
 * @tc.name: IsNumber
 * @tc.desc: Verify IsNumber accepts well-formed numeric strings within the length limit and rejects malformed ones
 * @tc.type: FUNC
 */
HWTEST_F(XmlParserBaseTest, IsNumber, Function | SmallTest | Level1)
{
    constexpr int32_t MAX_INT32 = 2147483647;
    constexpr int32_t MIN_INT32 = -2147483648;
    constexpr size_t MAX_LENGTH = 21;

    EXPECT_TRUE(XMLParserBase::IsNumber("0"));
    EXPECT_TRUE(XMLParserBase::IsNumber("123"));
    EXPECT_TRUE(XMLParserBase::IsNumber("-123"));
    EXPECT_TRUE(XMLParserBase::IsNumber(std::to_string(MAX_INT32)));
    EXPECT_TRUE(XMLParserBase::IsNumber(std::to_string(MIN_INT32)));
    // IsNumber only validates the format; the int32 range is checked by ParseInt.
    EXPECT_TRUE(XMLParserBase::IsNumber("2147483648"));
    EXPECT_TRUE(XMLParserBase::IsNumber("-2147483649"));
    EXPECT_TRUE(XMLParserBase::IsNumber("99999999999999"));
    EXPECT_FALSE(XMLParserBase::IsNumber(""));
    EXPECT_FALSE(XMLParserBase::IsNumber("-"));
    EXPECT_FALSE(XMLParserBase::IsNumber("-1a"));
    EXPECT_FALSE(XMLParserBase::IsNumber("123abc"));
    EXPECT_FALSE(XMLParserBase::IsNumber(std::string(MAX_LENGTH, '1')));
}

/**
 * @tc.name: ParseInt32
 * @tc.desc: Verify ParseInt32 parses in-range int32 values and rejects malformed or out-of-range strings
 * @tc.type: FUNC
 */
HWTEST_F(XmlParserBaseTest, ParseInt32, Function | SmallTest | Level1)
{
    constexpr int32_t MAX_INT32 = 2147483647;
    constexpr int32_t MIN_INT32 = -2147483648;
    constexpr size_t MAX_LENGTH = 21;
    constexpr int32_t PREVIOUS_VALUE = 123;
    int32_t value = 0;

    EXPECT_TRUE(XMLParserBase::ParseInt32("0", value));
    EXPECT_EQ(value, 0);
    EXPECT_TRUE(XMLParserBase::ParseInt32("123", value));
    EXPECT_EQ(value, 123);
    EXPECT_TRUE(XMLParserBase::ParseInt32("-123", value));
    EXPECT_EQ(value, -123);
    EXPECT_TRUE(XMLParserBase::ParseInt32(std::to_string(MAX_INT32), value));
    EXPECT_EQ(value, MAX_INT32);
    EXPECT_TRUE(XMLParserBase::ParseInt32(std::to_string(MIN_INT32), value));
    EXPECT_EQ(value, MIN_INT32);

    value = PREVIOUS_VALUE;
    EXPECT_FALSE(XMLParserBase::ParseInt32("", value));
    EXPECT_EQ(value, PREVIOUS_VALUE);
    EXPECT_FALSE(XMLParserBase::ParseInt32("-", value));
    EXPECT_EQ(value, PREVIOUS_VALUE);
    EXPECT_FALSE(XMLParserBase::ParseInt32("-1a", value));
    EXPECT_EQ(value, PREVIOUS_VALUE);
    EXPECT_FALSE(XMLParserBase::ParseInt32("123abc", value));
    EXPECT_EQ(value, PREVIOUS_VALUE);
    EXPECT_FALSE(XMLParserBase::ParseInt32("2147483648", value));
    EXPECT_EQ(value, PREVIOUS_VALUE);
    EXPECT_FALSE(XMLParserBase::ParseInt32("-2147483649", value));
    EXPECT_EQ(value, PREVIOUS_VALUE);
    EXPECT_FALSE(XMLParserBase::ParseInt32("99999999999999", value));
    EXPECT_EQ(value, PREVIOUS_VALUE);
    EXPECT_FALSE(XMLParserBase::ParseInt32("99999999999999999999", value));
    EXPECT_EQ(value, PREVIOUS_VALUE);
    EXPECT_FALSE(XMLParserBase::ParseInt32(std::string(MAX_LENGTH, '1'), value));
    EXPECT_EQ(value, PREVIOUS_VALUE);
}

/**
 * @tc.name: Parse
 * @tc.desc: Verify the result of parsing functions
 * @tc.type: FUNC
 * @tc.require: #IBIE4T
 */
HWTEST_F(XmlParserBaseTest, Parse, Function | SmallTest | Level1)
{
    std::unique_ptr<XMLParserBase> parser = std::make_unique<XMLParserBase>();
    parser->LoadGraphicConfiguration(graphicConfigPath);
    int parseSuccess = parser->ParseSysDoc();
    EXPECT_GE(parseSuccess, PARSE_EXEC_SUCCESS);
    parseSuccess = parser->ParseProdDoc();
    EXPECT_GE(parseSuccess, PARSE_EXEC_SUCCESS);
}
} // namespace Rosen
} // namespace OHOS