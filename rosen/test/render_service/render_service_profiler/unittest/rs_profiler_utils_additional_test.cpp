/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include <array>
#include <climits>
#include <limits>
#include <utility>

#include "gtest/gtest.h"
#include "rs_profiler_utils.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSProfilerUtilsAdditionalTest : public testing::Test {};

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsTimeConversionsRoundTripFractionalSeconds, testing::ext::TestSize.Level1)
{
    constexpr uint64_t nanoseconds = 2500000000ULL;

    EXPECT_DOUBLE_EQ(Utils::ToSeconds(nanoseconds), 2.5);
    EXPECT_EQ(Utils::ToNanoseconds(Utils::ToSeconds(nanoseconds)), nanoseconds);
}

HWTEST_F(
    RSProfilerUtilsAdditionalTest, UtilsSplitTreatsTabsAndRepeatedSpacesAsSeparators, testing::ext::TestSize.Level1)
{
    const std::vector<std::string> expected { "first", "second", "third" };

    EXPECT_EQ(Utils::Split(" first\tsecond   third "), expected);
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsSplitReturnsEmptyForWhitespaceOnlyInput, testing::ext::TestSize.Level1)
{
    EXPECT_TRUE(Utils::Split("").empty());
    EXPECT_TRUE(Utils::Split(" \t \n ").empty());
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsByteConversionsUseBinaryUnits, testing::ext::TestSize.Level1)
{
    constexpr size_t oneKilobyte = 1024;
    constexpr size_t oneMegabyte = oneKilobyte * oneKilobyte;
    constexpr size_t oneGigabyte = oneMegabyte * oneKilobyte;

    EXPECT_FLOAT_EQ(Utils::Kilobytes(oneKilobyte), 1.0f);
    EXPECT_FLOAT_EQ(Utils::Megabytes(oneMegabyte), 1.0f);
    EXPECT_FLOAT_EQ(Utils::Gigabytes(oneGigabyte), 1.0f);
    EXPECT_FLOAT_EQ(Utils::Kilobytes(512), 0.5f);
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsFormatHandlesValuesAndNullFormat, testing::ext::TestSize.Level1)
{
    EXPECT_EQ(Utils::Format("node-%u-%s", 42U, "ready"), "node-42-ready");
    EXPECT_TRUE(Utils::Format(nullptr).empty());
    EXPECT_TRUE(Utils::Format("").empty());
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsExtractNumberFindsLeadingNumericRun, testing::ext::TestSize.Level1)
{
    EXPECT_EQ(Utils::ExtractNumber("cpu12-core"), "12");
    EXPECT_EQ(Utils::ExtractNumber("123suffix"), "123");
    EXPECT_EQ(Utils::ExtractNumber("no digits"), "no digits");
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsReplaceRemovesEveryMatchingCharacter, testing::ext::TestSize.Level1)
{
    std::string value = "a:b::c:";

    Utils::Replace(":", value);

    EXPECT_EQ(value, "abc");
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsMemoryMoveSupportsOverlappingRanges, testing::ext::TestSize.Level1)
{
    std::array<char, 6> buffer = { 'a', 'b', 'c', 'd', 'e', '\0' };

    ASSERT_TRUE(Utils::Move(buffer.data() + 1, buffer.size() - 1, buffer.data(), 4));

    EXPECT_EQ(std::string(buffer.data()), "aabcd");
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsMemorySetFillsOnlyRequestedBytes, testing::ext::TestSize.Level1)
{
    std::array<uint8_t, 5> buffer = {};

    ASSERT_TRUE(Utils::Set(buffer.data(), buffer.size(), 0x2A, 3));

    EXPECT_EQ(buffer[0], 0x2A);
    EXPECT_EQ(buffer[1], 0x2A);
    EXPECT_EQ(buffer[2], 0x2A);
    EXPECT_EQ(buffer[3], 0);
    EXPECT_EQ(buffer[4], 0);
}

HWTEST_F(
    RSProfilerUtilsAdditionalTest, UtilsNormalizePathAndMakePathAvoidDuplicateSeparator, testing::ext::TestSize.Level1)
{
    EXPECT_EQ(Utils::NormalizePath("/data/cache"), "/data/cache/");
    EXPECT_EQ(Utils::NormalizePath("/data/cache/"), "/data/cache/");
    EXPECT_EQ(Utils::MakePath("/data/cache", "frame.skp"), "/data/cache/frame.skp");
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsFileNameAndDirectorySplitAtFinalSlash, testing::ext::TestSize.Level1)
{
    EXPECT_EQ(Utils::GetFileName("/data/cache/frame.skp"), "frame.skp");
    EXPECT_EQ(Utils::GetDirectory("/data/cache/frame.skp"), "/data/cache");
    EXPECT_EQ(Utils::GetFileName("frame.skp"), "frame.skp");
    EXPECT_TRUE(Utils::GetDirectory("frame.skp").empty());
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsToInt32RejectsTrailingCharacters, testing::ext::TestSize.Level1)
{
    EXPECT_EQ(Utils::ToInt32("123"), 123);
    EXPECT_EQ(Utils::ToInt32("-123"), -123);
    EXPECT_EQ(Utils::ToInt32("123x"), 0);
    EXPECT_EQ(Utils::ToInt32(""), 0);
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsToUint16ClampsRatherThanWrapping, testing::ext::TestSize.Level1)
{
    EXPECT_EQ(Utils::ToUint16("65535"), std::numeric_limits<uint16_t>::max());
    EXPECT_EQ(Utils::ToUint16("65536"), std::numeric_limits<uint16_t>::max());
    EXPECT_EQ(Utils::ToUint16("12"), 12U);
}

HWTEST_F(
    RSProfilerUtilsAdditionalTest, UtilsIntegerConversionMatrixCoversClampAndRejectCases, testing::ext::TestSize.Level1)
{
    const std::array<std::pair<std::string, int32_t>, 12> signedCases { { { "0", 0 }, { "1", 1 }, { "-1", -1 },
        { "+17", 17 }, { " 23", 23 }, { "2147483647", std::numeric_limits<int32_t>::max() },
        { "-2147483648", std::numeric_limits<int32_t>::min() }, { "2147483648", std::numeric_limits<int32_t>::max() },
        { "-2147483649", std::numeric_limits<int32_t>::min() }, { "", 0 }, { "12tail", 0 }, { "1.0", 0 } } };
    for (const auto& [input, expected] : signedCases) {
        EXPECT_EQ(Utils::ToInt32(input), expected);
    }

    const std::array<std::pair<std::string, uint32_t>, 9> unsignedCases { { { "0", 0u }, { "1", 1u },
        { "4294967295", std::numeric_limits<uint32_t>::max() }, { "4294967296", std::numeric_limits<uint32_t>::max() },
        { "-1", std::numeric_limits<uint32_t>::max() }, { "00042", 42u }, { "", 0u }, { "invalid", 0u },
        { "35tail", 35u } } };
    for (const auto& [input, expected] : unsignedCases) {
        EXPECT_EQ(Utils::ToUint32(input), expected);
    }
    EXPECT_EQ(Utils::ToUint16("65535"), std::numeric_limits<uint16_t>::max());
    EXPECT_EQ(Utils::ToUint16("65536"), std::numeric_limits<uint16_t>::max());
    EXPECT_EQ(Utils::ToUint16("-1"), std::numeric_limits<uint16_t>::max());
    EXPECT_EQ(Utils::ToUint16("65534"), 65534u);
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsFloatingPointConversionMatrixHandlesSignsAndExponents,
    testing::ext::TestSize.Level1)
{
    const std::array<std::pair<std::string, double>, 10> cases { { { "0", 0.0 }, { "-0.0", -0.0 }, { "1.25", 1.25 },
        { "-12.5", -12.5 }, { "1e-3", 0.001 }, { "2.5E+2", 250.0 }, { ".5", 0.5 }, { "5.", 5.0 }, { "", 0.0 },
        { "not-a-number", 0.0 } } };
    for (const auto& [input, expected] : cases) {
        EXPECT_DOUBLE_EQ(Utils::ToFp64(input), expected);
    }
    EXPECT_FLOAT_EQ(Utils::ToFp32("1e-3"), 0.001f);
    EXPECT_FLOAT_EQ(Utils::ToFp32("-12.5"), -12.5f);
    EXPECT_TRUE(std::signbit(Utils::ToFp64("-0.0")));
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsExtractNumberMatrixUsesFirstDigitRun, testing::ext::TestSize.Level1)
{
    const std::array<std::pair<std::string, std::string>, 14> cases { { { "", "" }, { "0", "0" }, { "123", "123" },
        { "frame42", "42" }, { "42frame", "42" }, { "frame-42", "42" }, { "node_001", "001" }, { "a12b34", "12" },
        { "no digits", "no digits" }, { " 7 ", "7" }, { "version9.3", "9" }, { "abc0007xyz", "0007" },
        { "ID2048-tail99", "2048" }, { "9876543210", "9876543210" } } };
    for (const auto& [input, expected] : cases) {
        EXPECT_EQ(Utils::ExtractNumber(input), expected);
    }
}

HWTEST_F(
    RSProfilerUtilsAdditionalTest, UtilsSplitMatrixHandlesWhitespaceWithoutEmptyTokens, testing::ext::TestSize.Level1)
{
    const std::array<std::pair<std::string, std::vector<std::string>>, 8> cases { { { "", {} }, { " ", {} },
        { "\t\n\r", {} }, { "one", { "one" } }, { " one ", { "one" } }, { "one two", { "one", "two" } },
        { "one\t\ntwo\rthree", { "one", "two", "three" } }, { "  a   b\tc  ", { "a", "b", "c" } } } };
    for (const auto& [input, expected] : cases) {
        EXPECT_EQ(Utils::Split(input), expected);
    }
}

HWTEST_F(RSProfilerUtilsAdditionalTest, UtilsToNumberDispatchesEverySupportedNumericType, testing::ext::TestSize.Level1)
{
    int8_t signed8 = 0;
    int16_t signed16 = 0;
    int32_t signed32 = 0;
    int64_t signed64 = 0;
    uint8_t unsigned8 = 0;
    uint16_t unsigned16 = 0;
    uint32_t unsigned32 = 0;
    uint64_t unsigned64 = 0;
    float floatValue = 0.0f;
    double doubleValue = 0.0;
    Utils::ToNumber("-8", signed8);
    Utils::ToNumber("-1600", signed16);
    Utils::ToNumber("32000", signed32);
    Utils::ToNumber("-64000", signed64);
    Utils::ToNumber("255", unsigned8);
    Utils::ToNumber("65000", unsigned16);
    Utils::ToNumber("4000000000", unsigned32);
    Utils::ToNumber("9000000000", unsigned64);
    Utils::ToNumber("0.125", floatValue);
    Utils::ToNumber("-0.0625", doubleValue);
    EXPECT_EQ(signed8, -8);
    EXPECT_EQ(signed16, -1600);
    EXPECT_EQ(signed32, 32000);
    EXPECT_EQ(signed64, -64000);
    EXPECT_EQ(unsigned8, 255);
    EXPECT_EQ(unsigned16, 65000);
    EXPECT_EQ(unsigned32, 4000000000U);
    EXPECT_EQ(unsigned64, 9000000000ULL);
    EXPECT_FLOAT_EQ(floatValue, 0.125f);
    EXPECT_DOUBLE_EQ(doubleValue, -0.0625);
}

} // namespace OHOS::Rosen
